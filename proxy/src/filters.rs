//! Pingora `ProxyHttp` 实现：采集 + 可选判定/阻断。
//!
//! 采集什么（对应工作项 F 与 S4 决策）：
//!   * HTTP 侧：method / path / query / **body** / host / ua / referer / status
//!   * 流级侧：端到端 dur_ms / 上行字节 / 下行字节 / 源 IP·端口
//!     —— 这正是"Proxy 近似做流级采集"（§8.7.5）的落地：同一个上下文里两路都拿到，
//!     不需要第二个采集点（eBPF 在 Windows 不可用，NetFlow 看不到应用层）。
//!
//! 不采集什么：**不打任何 label**。良性/攻击标签由 `python/collect_http_log.py`
//! 按出处（蜜罐路径 / 红队时间窗 / 复核清单）决定。
//!
//! 安全约束：
//!   * body 落盘上限 `body_keep`，缓冲硬上限 `body_limit`（防大文件上传打爆内存）；
//!   * 写盘经有界队列，队列满就丢并计数 —— **采集永不阻塞转发**；
//!   * 阻断由 `--block-mode` 显式开启：`off`（纯采集）/ `dry_run`（只记录）/
//!     `enforce`（命中 block 返回 403）。默认 `off`，绝不静默拦截。
//!
//! ## enforce 的边界
//!
//! 无 body 的请求（GET/HEAD 等）在 `request_filter` 就完成判定，**上游完全收不到请求**。
//! 有 body 的请求必须等 body 收齐（或达到 `body_limit`）才能判定；Pingora 会先发请求头
//! 再流 body，所以 body 类拦截时**上游可能已收到请求头、但收不到 body**。这是反向代理
//! 在流式转发下的固有限制，控制台文档里会写明。
//!
//! 例外（2026-11 起）：`Content-Type` 明确非文本的 body（上传/图片/压缩包）在判定里
//! **等于空串**，因此在请求头阶段就判定 —— 既不会让客户端白等 1MB 的上传，也能在
//! 客户端开始上传前返回 403。判定输入与"等 body 到齐"完全一致。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Instant;

use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use bytes::Bytes;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::prelude::*;
use pingora::proxy::{FailToProxy, ProxyHttp, Session};
use pingora::upstreams::peer::HttpPeer;

use crate::config::{BlockMode, Config, RespBodyMode, Route};
use crate::engine_pool::EnginePool;
use crate::iplist::IpList;
use crate::perf::RoutePerf;
use crate::sink::{BodyOut, Pred, PredTimings, Record, ResponseOut, RulesOut, ScannerOut, Sink};
use waf_ai_proto::scanner::{
    behavior_signals, BehaviorTracker, ScannerAllowlist, ScannerEngine, ScannerSignals,
};

/// 拦截页（简短、不泄露规则细节）。
const BLOCK_BODY: &[u8] =
    b"<!doctype html><meta charset=\"utf-8\"><title>403 Forbidden</title>\
      <h1>403 Forbidden</h1><p>Request blocked by WAF.</p>";

pub struct Ctx {
    start: Option<Instant>,
    body: Vec<u8>,
    body_len: usize,
    truncated: bool,
    req_headers: Vec<(String, String)>,
    req_headers_total: usize,
    req_headers_stored: usize,
    req_headers_truncated: bool,
    req_version: String,
    req_content_type: String,
    resp_headers: Vec<(String, String)>,
    resp_headers_total: usize,
    resp_headers_stored: usize,
    resp_headers_truncated: bool,
    resp_version: String,
    resp_status: u16,
    status: u16,
    resp_captured: bool,
    /// 响应 Content-Type 是否文本（无 CT 时按文本处理，宁可多留证）。
    resp_textual: bool,
    resp_body: Vec<u8>,
    resp_body_len: usize,
    resp_body_truncated: bool,
    bytes_out: u64,
    host: String,
    ua: String,
    referer: String,
    src_ip: String,
    src_port: u16,
    /// IP 黑白名单命中：`whitelist` / `blacklist`（None = 未命中）。
    ip_list: Option<String>,
    /// enforce 阶段提前算好的判定；`logging` 直接复用，避免二次评分。
    decision: Option<Decision>,
    /// 是否已经做过判定（请求头阶段或 body 结束）。
    decided: bool,
    /// 本次请求是否被真实拦截（403）。
    blocked: bool,
    /// enforce 模式下缓冲的 body（最多 `body_limit`）。
    enforce_body: Vec<u8>,
    enforce_body_len: usize,
    enforce_body_truncated: bool,
}

impl Default for Ctx {
    fn default() -> Self {
        Self {
            start: None,
            body: Vec::new(),
            body_len: 0,
            truncated: false,
            req_headers: Vec::new(),
            req_headers_total: 0,
            req_headers_stored: 0,
            req_headers_truncated: false,
            req_version: String::new(),
            req_content_type: String::new(),
            resp_headers: Vec::new(),
            resp_headers_total: 0,
            resp_headers_stored: 0,
            resp_headers_truncated: false,
            resp_version: String::new(),
            resp_status: 0,
            status: 0,
            resp_captured: false,
            resp_textual: false,
            resp_body: Vec::new(),
            resp_body_len: 0,
            resp_body_truncated: false,
            bytes_out: 0,
            host: String::new(),
            ua: String::new(),
            referer: String::new(),
            src_ip: String::new(),
            src_port: 0,
            ip_list: None,
            decision: None,
            decided: false,
            blocked: false,
            enforce_body: Vec::new(),
            enforce_body_len: 0,
            enforce_body_truncated: false,
        }
    }
}

/// 一次判定的完整结果（规则证据 + 模型融合动作）。
struct Decision {
    rules: Option<RulesOut>,
    scanner: Option<ScannerOut>,
    signals: Option<ScannerSignals>,
    pred: Option<Pred>,
    /// 本次判定真正花掉的 CPU 时间（ms）。判定发生在 `logging`（off/dry_run）时
    /// **不体现在 `dur_ms` 里**（那是响应发出前的耗时），所以必须单独留证。
    ms: f64,
}

/// 部署级降级：`supervised_block=false` 时，模型**单独**命中的 `block` 降为 `alert`。
///
/// 规则通道达到阻断线（`rules_flagged`）时保持 `block` —— 降级只放宽模型，
/// 不放宽规则。这样"模型只告警、规则才阻断"的部署既保留模型证据，又不会
/// 让模型的跨分布误报变成业务中断。
fn effective_action<'a>(action: &'a str, rules_flagged: bool, supervised_block: bool) -> &'a str {
    if !supervised_block && action == "block" && !rules_flagged {
        "alert"
    } else {
        action
    }
}

impl Decision {
    /// IP 名单直接给出的动作：不经过模型/规则，分数/证据全部为空。
    fn ip_list(action: &str, enforced: bool) -> Self {
        let pred = Pred {
            action: action.to_string(),
            supervised_score: 0.0,
            supervised_threshold: 0.0,
            supervised_flagged: false,
            zero_day_score: 0.0,
            zero_day_threshold: 0.0,
            zero_day_score_crossed: false,
            zero_day_flagged: false,
            zero_day_enabled: false,
            artifacts: String::new(),
            attack_label: 0,
            shap_topk: Vec::new(),
            timings: None,
            rule_weight: 0.0,
            rule_block_weight: 0.0,
            rules_flagged: false,
            dry_run: action == "block" && !enforced,
            enforced,
        };
        Decision {
            rules: None,
            scanner: None,
            signals: None,
            pred: Some(pred),
            ms: 0.0,
        }
    }

    fn action(&self) -> Option<&str> {
        self.pred.as_ref().map(|p| p.action.as_str())
    }

    fn should_block(&self) -> bool {
        self.action() == Some("block")
    }
}

/// 把解析后的头收集成有序数组，并按 `name: value\r\n` 的规范化字节数截断。
///
/// 只能做到 post-parse 顺序（Pingora 不暴露原始 wire 顺序）；重复头逐个保留。
fn collect_headers(headers: &http::HeaderMap, cap: usize) -> (Vec<(String, String)>, usize, usize, bool) {
    let mut out = Vec::new();
    let mut total = 0usize;
    let mut stored = 0usize;
    let mut truncated = false;
    for (name, value) in headers.iter() {
        let n = name.as_str();
        let v_bytes = value.as_bytes();
        let line_bytes = n.len() + 2 + v_bytes.len() + 2; // ": " + "\r\n"
        total = total.saturating_add(line_bytes);
        if stored.saturating_add(line_bytes) <= cap {
            // JSON 需要字符串；非 UTF-8 头值用 lossy 展示，但计数仍用原始字节。
            out.push((n.to_string(), String::from_utf8_lossy(v_bytes).into_owned()));
            stored += line_bytes;
        } else {
            truncated = true;
        }
    }
    if total > stored {
        truncated = true;
    }
    (out, total, stored, truncated)
}

fn is_textual_content_type(ct: &str) -> bool {
    let ct = ct.to_ascii_lowercase();
    let ct = ct.split(';').next().unwrap_or("").trim();
    ct.starts_with("text/")
        || ct == "application/json"
        || ct == "application/xml"
        || ct == "application/xhtml+xml"
        || ct == "application/javascript"
        || ct == "application/x-javascript"
        || ct == "application/x-www-form-urlencoded"
        || ct == "application/graphql"
        || ct == "application/ld+json"
        || ct.ends_with("+json")
        || ct.ends_with("+xml")
}

/// 文本/二进制双重判断：Content-Type 明确二进制优先；无 CT 时看 UTF-8。
fn body_is_binary(bytes: &[u8], content_type: &str) -> bool {
    let ct = content_type.trim();
    if !ct.is_empty() && !is_textual_content_type(ct) {
        return true;
    }
    std::str::from_utf8(bytes).is_err() || bytes.contains(&0)
}

/// 白名单请求头 → `(cookie 原值, "name: value" 拼串)`。
///
/// 只挑**有注入面**的头：代理链（XFF / X-Real-IP / Forwarded）、鉴权
/// （Authorization / X-Api-Key）、路径改写（X-Original-URL / X-Rewrite-URL）。
/// UA / Referer 已有独立作用域，不在这里重复。
fn header_texts(headers: &[(String, String)]) -> (String, String) {
    const EXTRA: &[&str] = &[
        "x-forwarded-for", "x-real-ip", "x-forwarded-host", "forwarded",
        "x-api-key", "authorization", "x-original-url", "x-rewrite-url",
    ];
    let mut cookie = String::new();
    let mut out = String::new();
    for (name, value) in headers {
        let low = name.to_ascii_lowercase();
        if low == "cookie" {
            if cookie.is_empty() {
                cookie = value.clone();
            }
            continue;
        }
        if !EXTRA.contains(&low.as_str()) || value.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(name);
        out.push_str(": ");
        out.push_str(value);
    }
    (cookie, out)
}

/// multipart/form-data 里能看见的文本：`filename="..."` / `name="..."`。
///
/// multipart 的 body 会被判成二进制（`decision_text` 返回空串），但文件名/字段名
/// 恰恰是上传类注入最常藏 payload 的地方（`filename="1' OR 1=1--.txt"`）。
fn upload_text(bytes: &[u8], content_type: &str) -> String {
    if !content_type.trim().to_ascii_lowercase().starts_with("multipart/") || bytes.is_empty() {
        return String::new();
    }
    let text = String::from_utf8_lossy(bytes);
    let mut out = String::new();
    for key in ["filename=\"", "name=\""] {
        let mut rest: &str = &text;
        while let Some(i) = rest.find(key) {
            rest = &rest[i + key.len()..];
            let end = rest.find('"').unwrap_or(rest.len());
            let val = rest[..end].trim();
            if !val.is_empty() {
                out.push_str(key);
                out.push_str(val);
                out.push_str("\"; ");
            }
            if out.len() >= 4096 {
                return out;
            }
            rest = &rest[end..];
        }
    }
    // 所有文件 part 的内容（有界、文本净化）——report6/8：
    // 双 `uploaded` 字段会各算一个文件 part，PHP 按**最后一个**落盘，
    // 若只取第一个 part 的内容，第二个马内容永远进不了判定。
    let mut idx = 0usize;
    let mut content_total = 0usize;
    while content_total < 2048 {
        let Some(ci) = text[idx..].find("filename=\"") else { break };
        let start = idx + ci;
        let after = &text[start..];
        if let Some(sep) = after.find("\r\n\r\n") {
            let body = &after[sep + 4..];
            let end = body.find("\r\n--").unwrap_or(body.len());
            let take = end.min(2048 - content_total);
            let seg = &body[..take];
            let clean: String = seg
                .chars()
                .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
                .collect();
            if !clean.trim().is_empty() {
                out.push_str(" content=");
                out.push_str(clean.trim());
                content_total += clean.len();
            }
            idx = start + sep + 4 + take;
        } else {
            break;
        }
    }
    if out.len() > 8192 {
        out.truncate(8192);
    }
    out
}

fn content_type(headers: &http::HeaderMap) -> String {
    headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

/// report10 响应侧硬化（纯函数，可单测）：
/// ① `cookie_harden`：给缺失安全属性的 Set-Cookie 幂等追加 `HttpOnly; SameSite=Lax`；
/// ② `csp`：上游未提供 CSP 时注入（尊重上游已给的策略，不覆盖）。
fn apply_response_hardening(
    upstream_response: &mut ResponseHeader,
    cookie_harden: bool,
    csp: Option<&'static str>,
) {
    if cookie_harden {
        let ck: Vec<http::HeaderValue> =
            upstream_response.headers.get_all("set-cookie").iter().cloned().collect();
        if !ck.is_empty() {
            let mut out: Vec<http::HeaderValue> = Vec::with_capacity(ck.len());
            for hv in ck {
                let s = hv.to_str().unwrap_or("");
                let mut v = s.to_string();
                let low = v.to_ascii_lowercase();
                if !low.contains("httponly") {
                    v.push_str("; HttpOnly");
                }
                if !low.contains("samesite") {
                    v.push_str("; SameSite=Lax");
                }
                if let Ok(nv) = http::HeaderValue::from_str(&v) {
                    out.push(nv);
                }
            }
            let _ = upstream_response.remove_header("set-cookie");
            for nv in out {
                let _ = upstream_response.append_header("set-cookie", nv);
            }
        }
    }
    if let Some(csp) = csp {
        if !upstream_response.headers.contains_key("content-security-policy") {
            if let Ok(hv) = http::HeaderValue::from_str(csp) {
                let _ = upstream_response.insert_header("content-security-policy", hv);
            }
        }
    }
}

fn version_str(v: http::Version) -> String {
    format!("{v:?}")
}

fn header_str(h: &RequestHeader, name: &str) -> String {
    h.headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

/// 请求是否可能带 body。GET/HEAD 通常没有；POST/PUT 等即使 content-length=0
/// 也按“无 body”处理（判定可以在请求头阶段完成）。
fn request_has_body(h: &RequestHeader) -> bool {
    if h.headers.contains_key("transfer-encoding") {
        return true;
    }
    h.headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|n| n > 0)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::{
        apply_response_hardening, body_is_binary, collect_headers, effective_action,
        is_textual_content_type,
    };
    use http::{HeaderMap, HeaderValue};
    use pingora::http::ResponseHeader;

    #[test]
    fn supervised_only_block_downgrades_to_alert() {
        // 默认：模型可单独阻断。
        assert_eq!(effective_action("block", false, true), "block");
        // 关闭后：模型单独命中 -> alert；规则命中仍 block。
        assert_eq!(effective_action("block", false, false), "alert");
        assert_eq!(effective_action("block", true, false), "block");
        // 非 block 动作不受开关影响。
        assert_eq!(effective_action("alert", false, false), "alert");
        assert_eq!(effective_action("allow", false, false), "allow");
    }

    #[test]
    fn headers_keep_duplicates_and_count_normalized_bytes() {
        let mut h = HeaderMap::new();
        h.append("x-a", HeaderValue::from_static("one"));
        h.append("x-a", HeaderValue::from_static("two"));
        h.append("x-b", HeaderValue::from_static("three"));
        let (out, total, stored, truncated) = collect_headers(&h, 1024);
        assert!(!truncated);
        assert_eq!(out.len(), 3);
        assert_eq!(out.iter().filter(|(n, _)| n == "x-a").count(), 2);
        let expected: usize = out.iter().map(|(n, v)| n.len() + 2 + v.len() + 2).sum();
        assert_eq!(total, expected);
        assert_eq!(stored, expected);
    }

    #[test]
    fn headers_stop_before_cap_but_keep_total_truth() {
        let mut h = HeaderMap::new();
        h.append("x-a", HeaderValue::from_static("12345"));
        h.append("x-b", HeaderValue::from_static("67890"));
        // 第一条规范化后是 7+2+5+2 = 16 字节；cap=16 只保留第一条。
        let (out, total, stored, truncated) = collect_headers(&h, 16);
        assert_eq!(out.len(), 1);
        assert_eq!(total, 24);
        assert_eq!(stored, 12);
        assert!(truncated);
        assert!(stored <= 16);
    }

    #[test]
    fn textual_content_type_is_case_and_parameter_insensitive() {
        assert!(is_textual_content_type("Application/JSON; charset=utf-8"));
        assert!(is_textual_content_type("text/html; charset=gbk"));
        assert!(is_textual_content_type("application/problem+json"));
        assert!(!is_textual_content_type("image/png"));
        assert!(!is_textual_content_type("application/octet-stream"));
    }

    #[test]
    fn binary_decision_prefers_explicit_nontext_type() {
        assert!(body_is_binary(b"plain ascii", "application/octet-stream"));
        assert!(body_is_binary(b"plain ascii", "image/png"));
        assert!(!body_is_binary("中文".as_bytes(), "text/plain; charset=utf-8"));
        assert!(!body_is_binary(b"{\"ok\":true}", "application/json"));
        assert!(body_is_binary(&[0xff, 0xfe], ""));
        assert!(body_is_binary(b"a\0b", ""));
    }

    #[test]
    fn report10_cookie_harden_adds_missing_flags_and_keeps_existing() {
        let mut h = ResponseHeader::build(200, None).unwrap();
        h.append_header("set-cookie", "PHPSESSID=abc123; Path=/").unwrap();
        // 「已带 HttpOnly 但没 SameSite」「已带 SameSite」 两种都应幂等
        h.append_header("set-cookie", "tok=x; HttpOnly; Secure").unwrap();
        apply_response_hardening(&mut h, true, None);
        let vals: Vec<String> = h.headers.get_all("set-cookie").iter()
            .filter_map(|v| v.to_str().ok().map(String::from)).collect();
        assert_eq!(vals.len(), 2, "两条 Set-Cookie 都要保留");
        assert!(vals[0].contains("; HttpOnly"));
        assert!(vals[0].contains("; SameSite=Lax"));
        assert!(vals[1].contains("; SameSite=Lax"));
        assert_eq!(vals[1].matches("; HttpOnly").count(), 1, "已存在 HttpOnly 时不重复追加");
        // 关闭硬化时原样保留
        let mut g = ResponseHeader::build(200, None).unwrap();
        g.append_header("set-cookie", "a=1").unwrap();
        apply_response_hardening(&mut g, false, None);
        assert_eq!(g.headers.get("set-cookie").unwrap().to_str().unwrap(), "a=1");
    }

    #[test]
    fn report10_csp_injected_unless_upstream_has_one() {
        let mut h = ResponseHeader::build(200, None).unwrap();
        apply_response_hardening(&mut h, false, Some("default-src 'self'; script-src 'self'"));
        assert_eq!(
            h.headers.get("content-security-policy").unwrap().to_str().unwrap(),
            "default-src 'self'; script-src 'self'"
        );
        // 上游已有 CSP -> 尊重，不覆盖
        let mut g = ResponseHeader::build(200, None).unwrap();
        g.insert_header("content-security-policy", "upstream-owned").unwrap();
        apply_response_hardening(&mut g, false, Some("default-src 'self'"));
        assert_eq!(
            g.headers.get("content-security-policy").unwrap().to_str().unwrap(),
            "upstream-owned"
        );
        // csp=None（off）-> 不注入
        let mut k = ResponseHeader::build(200, None).unwrap();
        apply_response_hardening(&mut k, false, None);
        assert!(!k.headers.contains_key("content-security-policy"));
    }
}

/// 判定动作计数（供 `--stats-out` 指标文件暴露给控制台总览页）。
#[derive(Default)]
pub struct ActionCounts {
    pub allow: AtomicU64,
    pub block: AtomicU64,
    pub alert: AtomicU64,
}

impl ActionCounts {
    pub fn bump(&self, action: &str) {
        match action {
            "block" => &self.block,
            "alert" => &self.alert,
            _ => &self.allow,
        }
        .fetch_add(1, Ordering::Relaxed);
    }
}

pub struct Collector {
    pub cfg: Arc<Config>,
    /// 本服务实例负责的路由（监听 → 上游）。
    pub route: Arc<Route>,
    pub sink: Sink,
    /// `block_mode != off` 时才有：上线模型判定器（会话池）。
    ///
    /// 池里每个实例有自己的 `ort::Session`（`run` 需要 `&mut self`，单实例只能串行），
    /// 判定因此可以并行到多个核；池大小见 `--engine-pool`。
    pub scorer: Option<Arc<EnginePool>>,
    /// 判定失败计数（失败只降级为"不记录 pred"，**绝不影响转发**）。
    pub score_errors: Arc<AtomicU64>,
    /// 判定动作计数（指标文件用）。
    pub actions: Arc<ActionCounts>,
    /// 规则通道（第三通道）。`None` = 没有现役规则集。
    ///
    /// 用 `RwLock<Arc<RuleEngine>>` 而不是 `Mutex<RuleEngine>`：读路径是每个请求都要走的，
    /// 要能并发；写路径只有热重载那一条，5 秒一次。热重载**校验通过才替换**这个 `Arc`，
    /// 所以正在处理的请求要么看到旧引擎、要么看到新引擎，**不会看到半个引擎**。
    pub rules: Option<Arc<RwLock<Arc<waf_ai_proto::rules::RuleEngine>>>>,
    /// 扫描器特征规则包（独立于现有规则集，热重载）。
    pub scanner: Option<Arc<RwLock<Arc<ScannerEngine>>>>,
    /// 按源 IP 的行为窗口统计（扫描器弱指纹/行为评分共享）。
    pub behavior: Arc<BehaviorTracker>,
    /// 授权扫描白名单（只豁免扫描器阻断，保留日志/审计；独立于 IP 全局白名单）。
    pub scanner_allowlist: Option<Arc<RwLock<Arc<ScannerAllowlist>>>>,
    /// IP 黑白名单（人工维护；空名单 = 不拦截）。
    pub ip_lists: Option<Arc<RwLock<Arc<IpList>>>>,
    /// 本路由的滑动窗口性能统计（`route_ms` 分位 / 预算判定）。
    pub perf: Arc<RoutePerf>,
}

impl Collector {
    /// 规则 + 模型融合判定。`body` 是**已解码的文本**（二进制体为空串）。
    fn decide(
        &self,
        client_ip: &str,
        method: &str,
        path: &str,
        query: &str,
        body: &str,
        ua: &str,
        referer: &str,
        headers: &[(String, String)],
        upload: &str,
    ) -> Decision {
        let t_decide = Instant::now();
        let t_rules = Instant::now();
        // Cookie 单独一个作用域；其余白名单头拼成 `name: value` 文本。
        // 目的：SQLi 藏在 Cookie / X-Forwarded-For / X-Real-IP 这类字段里时，
        // 原来整个判定链根本看不到（规则/模型输入都没有这些字段）。
        let (cookie, headers_text) = header_texts(headers);
        // 全部头文本（扫描器 header_contains / 缺浏览器头行为信号使用）。
        let headers_all: String = headers
            .iter()
            .map(|(n, v)| format!("{n}: {v}"))
            .collect::<Vec<_>>()
            .join("\n");
        let rule_input = waf_ai_proto::rules::RuleInput {
            method: method.to_string(),
            path: path.to_string(),
            query: query.to_string(),
            body: body.to_string(),
            ua: ua.to_string(),
            referer: referer.to_string(),
            cookie: cookie.clone(),
            headers: headers_text.clone(),
            upload: upload.to_string(),
        };
        // ---- 规则通道（第三通道，独立于模型）----
        //
        // 顺序刻意放在 `pred` **之前**：融合是"监督命中 或 规则达阻断线 ⇒ block"，
        // 规则证据必须先算出来喂给判定器。否则记录里的 `action` 只反映模型，而线上
        // 是融合的 —— 那 dry-run 就在验证一个不存在的语义。
        //
        // 与 `pred` 分开落盘：规则命中是**证据**，不是"模型判的"。
        // 规则跑在**解码后**文本上（解码在 Rust 引擎里做，与标定/回放同一份实现）。
        let (rules, rule_ev) = match self.rules.as_ref() {
            None => (None, waf_ai_proto::decision::RuleEvidence::default()),
            Some(slot) => {
                let eng = match slot.read() {
                    Ok(g) => g.clone(),
                    Err(p) => p.into_inner().clone(),
                };
                let sha = eng.sha1_16.clone();
                let hits = if eng.n_rules() == 0 {
                    Vec::new()
                } else {
                    eng.evaluate(&rule_input)
                };
                if hits.is_empty() {
                    // 无命中也要给**真指纹**：否则"这次没命中"与"规则集指纹不符"
                    // 在记录里长得一模一样，事后分不清是没打中还是通道被旁路了。
                    // 权重 0 ⇒ 对动作没有任何影响，只是把语义写清楚。
                    // 也不落 `rules` 块：绝大多数请求没有命中，每行塞一个 sha1
                    // 只会把原始记录撑大。命中才留证。
                    (
                        None,
                        waf_ai_proto::decision::RuleEvidence {
                            weight: 0.0,
                            block_weight: 0.0,
                            ruleset_sha1_16: sha,
                        },
                    )
                } else {
                    let weight = waf_ai_proto::rules::RuleEngine::weight_of(&hits);
                    let block_weight = waf_ai_proto::rules::RuleEngine::block_weight_of(&hits);
                    let block = eng.blocks(&hits);
                    self.sink
                        .stats
                        .rule_hit_lines
                        .fetch_add(1, Ordering::Relaxed);
                    self.sink
                        .stats
                        .rule_hits
                        .fetch_add(hits.len() as u64, Ordering::Relaxed);
                    if block {
                        self.sink
                            .stats
                            .rule_block_lines
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    (
                        Some(RulesOut {
                            rule_set_sha1_16: sha.clone(),
                            hits,
                            weight,
                            block_weight,
                            block,
                        }),
                        waf_ai_proto::decision::RuleEvidence {
                            weight,
                            block_weight,
                            ruleset_sha1_16: sha,
                        },
                    )
                }
            }
        };
        let rules_ms = t_rules.elapsed().as_secs_f64() * 1000.0;

        // ---- 扫描器特征 + 行为评分（独立规则包，与现有规则/模型并列融合）----
        let snap = self.behavior.snapshot(client_ip);
        let signals: Option<ScannerSignals> = if self.cfg.scanner_signals && self.scanner.is_some() {
            Some(behavior_signals(&rule_input, &headers_all, &snap))
        } else {
            None
        };
        let scanner: Option<ScannerOut> = match self.scanner.as_ref() {
            None => None,
            Some(slot) => {
                let eng = match slot.read() {
                    Ok(g) => g.clone(),
                    Err(p) => p.into_inner().clone(),
                };
                let mut res = eng.evaluate(&rule_input, &headers_all, &snap);
                if let Some(al_slot) = self.scanner_allowlist.as_ref() {
                    let allow = match al_slot.read() {
                        Ok(g) => g.clone(),
                        Err(p) => p.into_inner().clone(),
                    };
                    res.apply_allowlist(&allow, client_ip, &rule_input);
                }
                if res.hits.is_empty() && res.weight == 0.0 {
                    None
                } else {
                    Some(ScannerOut::from(res))
                }
            }
        };

        let pred = self.scorer.as_ref().and_then(|pool| {
            let req = waf_ai_proto::features::Request {
                method: method.to_string(),
                path: path.to_string(),
                query: query.to_string(),
                body: body.to_string(),
                // Phase B：AI 通道补齐头部注入面（Cookie / UA / Referer / 白名单头）。
                // cookie 与 headers_text 在本函数上文由 header_texts() 得到。
                cookie: cookie.clone(),
                ua: ua.to_string(),
                referer: referer.to_string(),
                headers: headers_text.clone(),
            };
            // 池里每个引擎一把锁：worker 之间不再排同一个 `Mutex`。
            let (mut pred, lock_ms) = pool.with(|eng| match eng.score_with_rules(&req, &rule_ev) {
                Ok(sc) => {
                    let v = &sc.verdict;
                    let pol = eng.policy();
                    let mut action = v.action.as_str().to_string();
                    // 部署级降级（`--no-supervised-block`）：模型单独命中只告警，
                    // 规则通道仍可阻断。**只在规则未达阻断线时降级** —— 规则说
                    // block 的请求不会因为这里放宽；模型的分数/穿阈证据照常落盘。
                    action = effective_action(&action, v.rules_flagged,
                                              self.cfg.supervised_block).to_string();
                    let enforced =
                        self.cfg.block_mode == BlockMode::Enforce && action == "block";
                    Some(Pred {
                        action,
                        supervised_score: v.supervised_score,
                        supervised_threshold: pol.supervised.threshold,
                        supervised_flagged: v.supervised_flagged,
                        zero_day_score: v.zero_day_score,
                        zero_day_threshold: pol.zero_day.threshold,
                        zero_day_score_crossed: v.zero_day_score_crossed,
                        zero_day_flagged: v.zero_day_flagged,
                        zero_day_enabled: pol.zero_day_enabled,
                        artifacts: eng.artifacts.display().to_string(),
                        attack_label: v.label,
                        shap_topk: sc.shap_topk.clone(),
                        timings: if self.cfg.perf_detail {
                            Some(PredTimings {
                                rules_ms: rules_ms as f32,
                                lock_ms: 0.0,
                                feature_ms: sc.timings.feature_ms,
                                xgb_ms: sc.timings.xgb_ms,
                                iforest_ms: sc.timings.iforest_ms,
                                shap_ms: sc.timings.shap_ms,
                            })
                        } else {
                            None
                        },
                        rule_weight: v.rule_weight,
                        rule_block_weight: v.rule_block_weight,
                        rules_flagged: v.rules_flagged,
                        dry_run: self.cfg.block_mode != BlockMode::Enforce,
                        enforced,
                    })
                }
                Err(e) => {
                    // 判定失败**只降级为不记录 pred**，绝不影响转发；限流打日志
                    let n = self.score_errors.fetch_add(1, Ordering::Relaxed) + 1;
                    if n <= 3 || n % 10_000 == 0 {
                        eprintln!("[score] 判定失败 {n} 次（已降级为仅采集）：{e:#}");
                    }
                    None
                }
            });
            // 等锁时间由池返回（分段计时里看不到它，但它会计入 decide/route）。
            if let Some(p) = pred.as_mut() {
                if let Some(t) = p.timings.as_mut() {
                    t.lock_ms = lock_ms as f32;
                }
            }
            pred
        });

        // ---- 扫描器动作融合 ----
        // 强指纹/OOB（block, 100）或弱指纹+行为（score 累计 >= 100）达到阻断线时，
        // 无论模型是否命中都按 `block` 处理；观察模式/未达线只留证。
        let mut pred = pred;
        let scanner_effective = scanner
            .as_ref()
            .map(|s| s.hits.iter().any(|h| h.effective_action != "log"))
            .unwrap_or(false);
        let scanner_block = scanner.as_ref().map(|s| s.block).unwrap_or(false);
        let scanner_hit = scanner
            .as_ref()
            .map(|s| !s.hits.is_empty())
            .unwrap_or(false);
        if scanner_block || (scanner_hit && scanner_effective) {
            match pred.as_mut() {
                Some(p) => {
                    if scanner_block && p.action != "block" {
                        p.action = "block".to_string();
                        p.enforced = self.cfg.block_mode == BlockMode::Enforce;
                        p.dry_run = self.cfg.block_mode != BlockMode::Enforce;
                    } else if p.action == "allow" && scanner_effective && !scanner_block {
                        // 弱指纹/行为未达阻断线：记录为 alert（不阻断），便于运营观察。
                        p.action = "alert".to_string();
                        p.enforced = false;
                        p.dry_run = self.cfg.block_mode != BlockMode::Enforce;
                    }
                }
                None => {
                    // 模型通道未加载（dry_run 降级）或未启用模型时，扫描器仍可给出动作。
                    let action = if scanner_block { "block" } else { "alert" };
                    let enforced = self.cfg.block_mode == BlockMode::Enforce && scanner_block;
                    pred = Some(Pred {
                        action: action.to_string(),
                        supervised_score: 0.0,
                        supervised_threshold: 0.0,
                        supervised_flagged: false,
                        zero_day_score: 0.0,
                        zero_day_threshold: 0.0,
                        zero_day_score_crossed: false,
                        zero_day_flagged: false,
                        zero_day_enabled: false,
                        artifacts: "scanner".to_string(),
                        attack_label: 0,
                        shap_topk: Vec::new(),
                        timings: None,
                        rule_weight: 0.0,
                        rule_block_weight: 0.0,
                        rules_flagged: false,
                        dry_run: self.cfg.block_mode != BlockMode::Enforce,
                        enforced,
                    });
                }
            }
        }

        Decision {
            rules,
            scanner,
            signals,
            pred,
            ms: t_decide.elapsed().as_secs_f64() * 1000.0,
        }
    }

    /// 判定用的 body 文本：二进制体按空串处理（与落盘字段语义一致）。
    fn decision_text(&self, bytes: &[u8], ct: &str) -> String {
        if body_is_binary(bytes, ct) {
            String::new()
        } else {
            String::from_utf8_lossy(bytes).into_owned()
        }
    }
}

#[async_trait]
impl ProxyHttp for Collector {
    type CTX = Ctx;

    fn new_ctx(&self) -> Self::CTX {
        Ctx::default()
    }

    /// 请求头阶段：把 HTTP 侧字段与流级起点记进 ctx；
    /// enforce 模式下，**无 body 的请求在这里完成判定并可直接返回 403**。
    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        ctx.start = Some(Instant::now());
        self.perf.enter();
        {
            let req = session.req_header();
            ctx.host = header_str(req, "host");
            ctx.ua = header_str(req, "user-agent");
            ctx.referer = header_str(req, "referer");
            ctx.req_version = version_str(req.version);
            ctx.req_content_type = content_type(&req.headers);
            let (headers, total, stored, truncated) =
                collect_headers(&req.headers, self.cfg.headers_keep);
            ctx.req_headers = headers;
            ctx.req_headers_total = total;
            ctx.req_headers_stored = stored;
            ctx.req_headers_truncated = truncated;
        }
        // pingora 的 SocketAddr 是**枚举**（支持 Unix socket），要先 as_inet()
        if let Some(addr) = session.client_addr() {
            if let Some(sa) = addr.as_inet() {
                ctx.src_ip = sa.ip().to_string();
                ctx.src_port = sa.port();
            }
        }

        // ---- IP 黑白名单（人工维护，独立于模型/规则）----
        // off = 纯采集，不应用名单；dry_run = 只记录；enforce 才真的 403。
        if self.cfg.block_mode != BlockMode::Off {
            if let Some(slot) = self.ip_lists.as_ref() {
                let lists = match slot.read() {
                    Ok(g) => g.clone(),
                    Err(p) => p.into_inner().clone(),
                };
                let kind = if lists.is_whitelisted(&ctx.src_ip) {
                    Some("whitelist")
                } else if lists.is_blacklisted(&ctx.src_ip) {
                    Some("blacklist")
                } else {
                    None
                };
                if let Some(k) = kind {
                    ctx.ip_list = Some(k.to_string());
                    ctx.decided = true;
                    if k == "whitelist" {
                        // 白名单：跳过模型/规则，直接放行（仍写事件）。
                        ctx.decision = Some(Decision::ip_list("allow", false));
                        return Ok(false);
                    }
                    let enforce = self.cfg.block_mode == BlockMode::Enforce;
                    ctx.decision = Some(Decision::ip_list("block", enforce));
                    if enforce {
                        ctx.blocked = true;
                        self.sink.stats.blocked.fetch_add(1, Ordering::Relaxed);
                        session
                            .respond_error_with_body(403, Bytes::from_static(BLOCK_BODY))
                            .await?;
                        return Ok(true);
                    }
                    // dry_run：只记录 block 证据，不拦截。
                    return Ok(false);
                }
            }
        }

        if self.cfg.block_mode == BlockMode::Enforce {
            let (has_body, method, path, query) = {
                let req = session.req_header();
                (
                    request_has_body(req),
                    req.method.to_string(),
                    req.uri.path().to_string(),
                    req.uri.query().unwrap_or("").to_string(),
                )
            };
            // 二进制 body（上传/图片/压缩包）在判定里**等于空串**（`decision_text` 的语义），
            // 所以为它扣住最多 `body_limit`（默认 1MB）纯属让客户端白等：
            // 判定输入与"现在立刻判"完全相同。CT 明确非文本时直接在这里判，
            // 命中就在客户端上传之前返回 403，未命中则 body 原样流式转发。
            let binary_ct = !ctx.req_content_type.is_empty()
                && !is_textual_content_type(&ctx.req_content_type);
            if !has_body || binary_ct {
                let decision = self.decide(&ctx.src_ip, &method, &path, &query, "", &ctx.ua,
                                               &ctx.referer, &ctx.req_headers, "");
                let block = decision.should_block();
                ctx.decision = Some(decision);
                if block {
                    ctx.blocked = true;
                    self.sink.stats.blocked.fetch_add(1, Ordering::Relaxed);
                    session
                        .respond_error_with_body(403, Bytes::from_static(BLOCK_BODY))
                        .await?;
                    return Ok(true);
                }
                // 二进制请求体（multipart 上传等）：头部判完未命中时**不要立即定案**——
                // 否则 request_body_filter 会因 `ctx.decided` 短路，永远看不到上传内容里的
                // webshell（report6）。交给 body 缓冲阶段按 `upload_text`（含文件内容）终判。
                // 无 body 的请求没有内容可看，才在此定案。
                if !has_body {
                    ctx.decided = true;
                }
            }
        }
        Ok(false) // false = 继续走后续阶段
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        _ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        let mut peer = HttpPeer::new(
            self.route.upstream.clone(),
            self.route.upstream_tls,
            self.route.host_hint().to_string(),
        );
        // pingora 0.9 的 PeerOptions 是**公开字段**，没有 set_*_timeout（0.4 时代的方法已移除）。
        // 显式设超时：不给慢速连接无限占用采集进程的机会。
        peer.options.connection_timeout = Some(std::time::Duration::from_secs(10));
        peer.options.read_timeout = Some(std::time::Duration::from_secs(60));
        peer.options.write_timeout = Some(std::time::Duration::from_secs(60));
        Ok(Box::new(peer))
    }

    /// **请求体采集**（选 Pingora 的核心理由，工作项 F 第一约束的解药）。
    ///
    /// enforce 模式下先缓冲 body（最多 `body_limit`），在 `end_of_stream` 时判定：
    /// 命中 block 就返回 `HTTPStatus(403)`，由 `fail_to_proxy` 写 403 页面；
    /// 未命中则把完整缓冲体作为最后一块交给上游。
    async fn request_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        if let Some(b) = body.as_ref() {
            ctx.body_len += b.len();
            if self.cfg.collect_body {
                let room = self.cfg.body_keep.saturating_sub(ctx.body.len());
                if room > 0 {
                    let take = room.min(b.len());
                    ctx.body.extend_from_slice(&b[..take]);
                }
                // 落盘上限之外的都算截断（哪怕还没到硬上限）
                if ctx.body_len > self.cfg.body_keep {
                    ctx.truncated = true;
                }
            }
        }

        if self.cfg.block_mode != BlockMode::Enforce || ctx.decided {
            return Ok(());
        }

        // ---- enforce：缓冲请求体，等 body 结束（或超过硬上限）再判定 ----
        //
        // 只缓冲副本、**不改动 `body` 本身**：否则超过 `--body-limit` 时会把要转发的
        // 字节一起清掉，等于静默截断上传（采集不能改变客户端/上游看到的内容）。
        let mut copied_from_current = 0usize;
        if let Some(b) = body.as_ref() {
            let room = self.cfg.body_limit.saturating_sub(ctx.enforce_body.len());
            if room > 0 {
                let take = room.min(b.len());
                ctx.enforce_body.extend_from_slice(&b[..take]);
                copied_from_current = take;
            }
            ctx.enforce_body_len += b.len();
            if ctx.enforce_body_len > self.cfg.body_limit {
                ctx.enforce_body_truncated = true;
            }
        }
        let over_limit = ctx.enforce_body_len > self.cfg.body_limit;
        if !end_of_stream && !over_limit {
            // 先扣住，不发给上游；`Some(空)` 不会被当成 body 结束。
            *body = Some(Bytes::new());
            return Ok(());
        }

        let (method, path, query) = {
            let req = session.req_header();
            (
                req.method.to_string(),
                req.uri.path().to_string(),
                req.uri.query().unwrap_or("").to_string(),
            )
        };
        let text = self.decision_text(&ctx.enforce_body, &ctx.req_content_type);
        let decision = self.decide(&ctx.src_ip, &method, &path, &query, &text, &ctx.ua,
                                   &ctx.referer, &ctx.req_headers,
                                   &upload_text(&ctx.enforce_body, &ctx.req_content_type));
        let block = decision.should_block();
        ctx.decision = Some(decision);
        ctx.decided = true;

        if block {
            ctx.blocked = true;
            self.sink.stats.blocked.fetch_add(1, Ordering::Relaxed);
            return Err(Error::explain(HTTPStatus(403), "waf: blocked by policy"));
        }

        // 放行：把之前扣住的缓冲体 + 当前块里**尚未缓冲**的尾部一起交给上游。
        // 这样无论是否超过 body_limit，转发字节都不会丢/不会重复。
        let mut out = std::mem::take(&mut ctx.enforce_body);
        if let Some(b) = body.as_ref() {
            if copied_from_current < b.len() {
                out.extend_from_slice(&b[copied_from_current..]);
            }
        }
        if out.is_empty() && end_of_stream {
            *body = None;
        } else {
            *body = Some(Bytes::from(out));
        }
        Ok(())
    }

    async fn response_filter(
        &self,
        _session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        ctx.resp_status = upstream_response.status.as_u16();
        ctx.status = ctx.resp_status;
        ctx.resp_captured = true;
        ctx.resp_textual = {
            let ct = content_type(&upstream_response.headers);
            ct.is_empty() || is_textual_content_type(&ct)
        };
        ctx.resp_version = version_str(upstream_response.version);
        let (headers, total, stored, truncated) =
            collect_headers(&upstream_response.headers, self.cfg.headers_keep);
        ctx.resp_headers = headers;
        ctx.resp_headers_total = total;
        ctx.resp_headers_stored = stored;
        ctx.resp_headers_truncated = truncated;

        // report10：DOM XSS（含 fragment 投递）的缓解——
        // ① 会话 Cookie 硬化：HttpOnly + SameSite，阻止 `document.cookie` 窃取会话；
        // ② CSP 注入：按策略把内联脚本执行 / 出网目的地封死（浏览器侧拦截外联 beacon）。
        apply_response_hardening(
            upstream_response,
            self.cfg.cookie_harden,
            self.cfg.csp_policy.header(),
        );
        Ok(())
    }

    /// 注意：trait 里这个方法是**同步** fn（0.9 中只有它是非 async），别写成 async。
    fn response_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        _end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<Option<std::time::Duration>>
    where
        Self::CTX: Send + Sync,
    {
        if let Some(b) = body {
            ctx.bytes_out += b.len() as u64;
            ctx.resp_body_len += b.len();
            // 只有**可能被采样**时才值得付这份拷贝：
            //   * `all`：按配置全采；
            //   * `alert` / `off`：只有启用判定时才可能被采样（`alert` 要看最终 action，
            //     `off` 只在评分失败时破例留证）。`off` 模式（纯采集）一律不缓冲 ——
            //     旧逻辑在这里恒真，白拷 64KB/响应，连图片都拷。
            // 另外只缓冲文本：二进制（图片/字体/压缩体）没有证据价值，还会把 64KB 拷贝
            // 乘以每个页面资源的请求数。
            let should_buffer = ctx.resp_textual
                && match self.cfg.resp_body_mode {
                    RespBodyMode::All => true,
                    _ => self.cfg.block_mode.score_enabled(),
                };
            if should_buffer {
                let room = self.cfg.resp_body_keep.saturating_sub(ctx.resp_body.len());
                if room > 0 {
                    let take = room.min(b.len());
                    ctx.resp_body.extend_from_slice(&b[..take]);
                }
                if ctx.resp_body_len > self.cfg.resp_body_keep {
                    ctx.resp_body_truncated = true;
                }
            }
        }
        Ok(None)
    }

    /// 拦截时的统一错误响应（简短 403 页面，带 `X-WAF-Action`）。
    async fn fail_to_proxy(
        &self,
        session: &mut Session,
        e: &Error,
        ctx: &mut Self::CTX,
    ) -> FailToProxy {
        let code = match e.etype() {
            HTTPStatus(code) => *code,
            _ => match e.esource() {
                ErrorSource::Upstream => 502,
                ErrorSource::Downstream => match e.etype() {
                    WriteError | ReadError | ConnectionClosed => 0,
                    _ => 400,
                },
                ErrorSource::Internal | ErrorSource::Unset => 500,
            },
        };
        if code > 0 {
            if ctx.blocked && code == 403 {
                if let Err(err) = session
                    .respond_error_with_body(403, Bytes::from_static(BLOCK_BODY))
                    .await
                {
                    eprintln!("[block] 写 403 响应失败：{err}");
                }
            } else if let Err(err) = session.respond_error(code).await {
                eprintln!("[proxy] 写错误响应 {code} 失败：{err}");
            }
        }
        FailToProxy {
            error_code: code,
            can_reuse_downstream: false,
        }
    }

    /// 收尾：把这一条请求落进采集队列（**不写 label**）。
    async fn logging(&self, session: &mut Session, _e: Option<&pingora::Error>, ctx: &mut Self::CTX) {
        let dur_ms = ctx
            .start
            .map(|t| t.elapsed().as_secs_f64() * 1000.0)
            .unwrap_or(0.0);
        let (method, path, query) = {
            let req = session.req_header();
            (
                req.method.to_string(),
                req.uri.path().to_string(),
                req.uri.query().unwrap_or("").to_string(),
            )
        };
        // 顶层 body 只放文本（训练管线兼容）；二进制必须读 body_b64。
        let req_binary = if self.cfg.collect_body {
            body_is_binary(&ctx.body, &ctx.req_content_type)
        } else {
            false
        };
        let body = if self.cfg.collect_body && !req_binary {
            String::from_utf8(ctx.body.clone()).unwrap_or_default()
        } else {
            String::new()
        };
        let body_b64 = if self.cfg.collect_body {
            Some(B64.encode(&ctx.body))
        } else {
            None
        };
        let body_reason = if self.cfg.collect_body {
            "sampled"
        } else {
            "collect_body_off"
        };

        // enforce 模式下判定已经在请求路径上算过，直接复用；off/dry_run 仍在这里补算
        // （`logging` 在响应发出之后，不给真实业务加延迟；但它占用 worker 线程，
        //  所以 off 模式**完全不判定**，dry_run 才补算）。
        let decision = match ctx.decision.take() {
            Some(d) => d,
            None if self.cfg.block_mode.score_enabled() => {
                self.decide(&ctx.src_ip, &method, &path, &query, &body, &ctx.ua, &ctx.referer,
                           &ctx.req_headers,
                           &upload_text(&ctx.body, &ctx.req_content_type))
            }
            // off = 纯采集：不跑模型、不跑规则、不留 pred。规则通道在 `main.rs` 也不会加载。
            None => Decision {
                rules: None,
                scanner: None,
                signals: None,
                pred: None,
                ms: 0.0,
            },
        };
        let decide_ms = decision.ms;
        let rules = decision.rules;
        let scanner = decision.scanner;
        let scanner_signals = decision.signals;
        let pred = decision.pred;
        // 行为窗口在判定之后更新：本次判定看到的是"本次请求之前"的窗口；
        // 404 等状态码只有拿到上游响应后才计入（enforce 下天然滞后一次请求）。
        if self.cfg.block_mode != BlockMode::Off && ctx.ip_list.is_none() {
            self.behavior.observe(
                &ctx.src_ip,
                &path,
                if ctx.blocked { 403 } else { ctx.status },
            );
        }
        if let Some(p) = &pred {
            self.actions.bump(&p.action);
        }

        // ---- 响应体采样：必须在最终 action 已知之后决定 ----
        //
        // 响应体在 response_body_filter 里已经缓冲（最多 64KB）；这里 action 已定，
        // 再按策略决定是否放进 Record。评分失败时即使 --resp-body=off 也留证，
        // 但会打警告并计数，避免运维误以为 off 绝对不落盘。
        let action = pred.as_ref().map(|p| p.action.as_str());
        let score_failed = self.scorer.is_some() && pred.is_none();
        let sampled = ctx.resp_captured
            && match self.cfg.resp_body_mode {
                RespBodyMode::All => true,
                RespBodyMode::Alert => matches!(action, Some("alert") | Some("block")),
                RespBodyMode::Off => score_failed,
            };
        let resp_body_reason = if !ctx.resp_captured {
            "no_response"
        } else if sampled {
            if score_failed && self.cfg.resp_body_mode == RespBodyMode::Off {
                self.sink
                    .stats
                    .resp_body_off_overrides
                    .fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "[score] 判定失败，--resp-body=off 已临时突破，采样响应体留证（body_reason=score_unavailable）"
                );
                "score_unavailable"
            } else {
                "sampled"
            }
        } else if self.cfg.resp_body_mode == RespBodyMode::Off {
            "off"
        } else if action == Some("allow") {
            "action_allow"
        } else {
            "no_action"
        };
        let resp_body = if sampled {
            Some(BodyOut {
                b64: B64.encode(&ctx.resp_body),
                wire_bytes: ctx.resp_body_len,
                stored_bytes: ctx.resp_body.len(),
                truncated: ctx.resp_body_truncated,
            })
        } else {
            None
        };
        let response = if ctx.resp_captured {
            Some(ResponseOut {
                captured: true,
                http_version: std::mem::take(&mut ctx.resp_version),
                status: ctx.resp_status,
                headers: std::mem::take(&mut ctx.resp_headers),
                headers_total_bytes: ctx.resp_headers_total,
                headers_stored_bytes: ctx.resp_headers_stored,
                headers_truncated: ctx.resp_headers_truncated,
                sampling_mode: self.cfg.resp_body_mode.as_str().to_string(),
                body_sampled: sampled,
                body: resp_body,
                body_reason: resp_body_reason.to_string(),
                body_wire_bytes: ctx.resp_body_len,
                body_truncated: sampled && ctx.resp_body_truncated,
            })
        } else {
            None
        };

        // 容量口径：判定/取证都做完了才算"请求在路由内停留了多久"。
        // `dry_run` 下客户端早已收到回包，但 worker/连接要到这一刻才释放。
        let route_ms = ctx
            .start
            .map(|t| t.elapsed().as_secs_f64() * 1000.0)
            .unwrap_or(0.0);
        let rec = Record {
            ts: now_ms(),
            src_ip: ctx.src_ip.clone(),
            src_port: ctx.src_port,
            ip_list: ctx.ip_list.take(),
            host: std::mem::take(&mut ctx.host),
            route: self.route.name.clone(),
            method,
            path,
            query,
            http_version: std::mem::take(&mut ctx.req_version),
            headers: std::mem::take(&mut ctx.req_headers),
            headers_total_bytes: ctx.req_headers_total,
            headers_stored_bytes: ctx.req_headers_stored,
            headers_truncated: ctx.req_headers_truncated,
            body,
            body_b64,
            body_is_binary: req_binary,
            body_sampled: self.cfg.collect_body,
            body_reason: body_reason.to_string(),
            body_len: ctx.body_len,
            body_truncated: ctx.truncated,
            ua: std::mem::take(&mut ctx.ua),
            referer: std::mem::take(&mut ctx.referer),
            status: if ctx.blocked { 403 } else { ctx.status },
            dur_ms,
            // 判定真正花掉的 CPU（ms）。`off` 模式恒为 0；`enforce` 下它已计入
            // `dur_ms`，`dry_run` 下只在这里可见 —— 这是验证降级是否生效的唯一口径。
            decide_ms,
            // 进入路由 → logging 结束（含回包后的判定/入队）。站点预算比的就是它。
            route_ms,
            bytes_in: ctx.body_len as u64,
            bytes_out: ctx.bytes_out,
            src_kind: "pingora-proxy",
            pred,
            rules,
            scanner,
            scanner_signals,
            response,
        };
        self.sink.try_emit(rec);
        // 统计口径与记录里的 `route_ms` 一致（含回包后的判定；不含最后的通道交接）。
        self.perf.leave();
        self.perf.record(route_ms);
    }
}

/// epoch 毫秒（不引 chrono；下游 `parse_ts` 认这个形态并按本地时间解析）
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
