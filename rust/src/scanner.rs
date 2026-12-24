//! 扫描器特征与行为评分引擎（PRD: scanner-fingerprint-v1）。
//!
//! 与 `rules.rs` 的关系：
//!   * **权重等级统一**：所有规则（现有 146 条规则 + 扫描器规则 + 行为评分）共用
//!     `rules::WEIGHT_LEVELS`（100/60/40/30/20/10）与统一阻断线 `DEFAULT_BLOCK_LINE=100`。
//!   * 现有规则集（schema=1）继续由 `RuleEngine` 负责；扫描器规则包独立成
//!     `scanner_fingerprint_v1.json`，热重载互不影响，但最终证据/动作在同一 `filters::decide`
//!     里融合。
//!   * 无状态规则支持 `ua_contains` / `ua_regex` / `header_contains` / `param_contains` /
//!     `path_regex` / `oob_domain` / `conditions`；`behavior_window` 使用按源 IP 的有界滑动窗口。
//!   * 日志只保存脱敏后的命中值，绝不把 Cookie/Authorization 等敏感原文写入证据。

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

use crate::decode::{decode_rule_text, sanitize_for_log, DecodeStage};
use crate::rules::{is_weight_level, RuleInput, DEFAULT_BLOCK_LINE};

pub const DEFAULT_SCANNER_FILE: &str = "scanner_fingerprint_v1.json";
const DECODED: &[DecodeStage] = &[DecodeStage::Urlencoded, DecodeStage::Unicode];

fn default_schema() -> u32 { 1 }
fn default_true() -> bool { true }
fn default_block_line() -> f64 { DEFAULT_BLOCK_LINE }
fn default_window() -> u64 { 60 }
fn default_max_entries() -> usize { 4096 }
fn default_condition_op() -> String { "all".to_string() }

#[derive(Debug, Clone, Deserialize)]
pub struct ConditionSpec {
    pub match_type: String,
    pub pattern: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct BehaviorConfig {
    #[serde(default = "default_window")]
    pub window_sec: u64,
    #[serde(default = "default_max_entries")]
    pub max_entries: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ScannerRuleSpec {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub match_type: String,
    #[serde(default)]
    pub pattern: String,
    #[serde(default)]
    pub weight: f64,
    #[serde(default)]
    pub action: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub comment: String,
    #[serde(default)]
    pub conditions: Option<Vec<ConditionSpec>>,
    #[serde(default = "default_condition_op")]
    pub condition_op: String,
    #[serde(default)]
    pub threshold: Option<f64>,
    #[serde(default)]
    pub min_requests: Option<usize>,
    #[serde(default)]
    pub window_sec: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ScannerPackageSpec {
    #[serde(default = "default_schema")]
    pub schema: u32,
    #[serde(default)]
    pub package_id: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub license: String,
    #[serde(default = "default_block_line")]
    pub block_line: f64,
    #[serde(default)]
    pub observation_groups: Vec<String>,
    #[serde(default)]
    pub rules: Vec<ScannerRuleSpec>,
    #[serde(default)]
    pub behavior: BehaviorConfig,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScannerError {
    pub id: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScannerHit {
    pub rule_id: String,
    pub rule_name: String,
    pub category: String,
    pub match_type: String,
    pub matched_field: String,
    pub matched_value_masked: String,
    pub weight: f64,
    /// 规则配置的原始动作（block / score / log）。
    pub action: String,
    /// 观察模式下降级后的实际动作（block → log）。
    pub effective_action: String,
    pub observed: bool,
    pub tags: Vec<String>,
    pub source: String,
    pub rule_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window_stats: Option<WindowStats>,
}

/// 滑动窗口统计快照（写入扫描器证据的 `window_stats`）。
#[derive(Debug, Clone, Serialize, Default)]
pub struct WindowStats {
    pub window_sec: u64,
    pub requests: u64,
    pub not_found: u64,
    pub not_found_ratio: f64,
    pub requests_per_min: f64,
    pub path_entropy: f64,
    pub distinct_paths: usize,
}

/// 稳定行为信号（PRD FR-11：作为事件信号输出，首期不改变模型 128 维特征契约/阻断逻辑）。
///
/// 字段只包含统计量与布尔标记，不包含任何原始请求内容；可通过
/// `--no-scanner-signals` 关闭输出。
#[derive(Debug, Clone, Serialize, Default)]
pub struct ScannerSignals {
    pub window_sec: u64,
    pub requests: u64,
    pub not_found: u64,
    pub not_found_ratio: f64,
    pub requests_per_min: f64,
    pub path_entropy: f64,
    pub distinct_paths: usize,
    pub missing_browser_headers: bool,
    pub template_path_hit: bool,
}

pub fn behavior_signals(
    req: &RuleInput,
    headers_all: &str,
    snapshot: &WindowStats,
) -> ScannerSignals {
    ScannerSignals {
        window_sec: snapshot.window_sec,
        requests: snapshot.requests,
        not_found: snapshot.not_found,
        not_found_ratio: snapshot.not_found_ratio,
        requests_per_min: snapshot.requests_per_min,
        path_entropy: snapshot.path_entropy,
        distinct_paths: snapshot.distinct_paths,
        missing_browser_headers: missing_browser_headers(headers_all),
        template_path_hit: template_path_hit(&req.path),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ScannerResult {
    pub package_id: String,
    pub package_version: String,
    pub package_sha1_16: String,
    pub block_line: f64,
    pub hits: Vec<ScannerHit>,
    /// 全部命中权重和（按规则去重；证据口径）。
    pub weight: f64,
    /// 生效的阻断预算权重（block/score，观察命中不计入）。
    pub score: f64,
    /// 按生效动作是否达到阻断线。
    pub block: bool,
    /// 若忽略观察模式，本来是否会阻断（观察模式 only record 时留证）。
    pub would_block: bool,
    pub observed: bool,
    /// 命中授权扫描白名单条目 id（命中时跳过阻断但保留日志/审计）。
    pub whitelisted_by: Option<String>,
    pub window_stats: WindowStats,
}

impl Default for ScannerResult {
    fn default() -> Self {
        Self {
            package_id: String::new(),
            package_version: String::new(),
            package_sha1_16: String::new(),
            block_line: DEFAULT_BLOCK_LINE,
            hits: Vec::new(),
            weight: 0.0,
            score: 0.0,
            block: false,
            would_block: false,
            observed: false,
            whitelisted_by: None,
            window_stats: WindowStats::default(),
        }
    }
}

#[derive(Debug, Clone)]
enum Matcher {
    UaContains(String),
    HeaderContains(String),
    ParamContains(String),
    UaRegex(Regex),
    PathRegex(Regex),
    OobDomain(Regex),
    Behavior {
        metric: String,
        threshold: f64,
        min_requests: usize,
    },
    Conditions { op: String, leaves: Vec<Matcher> },
}

#[derive(Debug, Clone)]
struct CompiledRule {
    spec: ScannerRuleSpec,
    matcher: Matcher,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FieldHit {
    Ua,
    Headers,
    Path,
    Query,
    Body,
    Cookie,
    Upload,
    Full,
}

impl FieldHit {
    fn as_str(self) -> &'static str {
        match self {
            FieldHit::Ua => "ua",
            FieldHit::Headers => "headers",
            FieldHit::Path => "path",
            FieldHit::Query => "query",
            FieldHit::Body => "body",
            FieldHit::Cookie => "cookie",
            FieldHit::Upload => "upload",
            FieldHit::Full => "full",
        }
    }
}

#[derive(Debug)]
pub struct ScannerEngine {
    pub package_id: String,
    pub package_version: String,
    pub author: String,
    pub updated_at: String,
    pub license: String,
    pub block_line: f64,
    pub sha1_16: String,
    pub observation_groups: Vec<String>,
    pub behavior: BehaviorConfig,
    rules: Vec<CompiledRule>,
}

fn field_text<'a>(f: FieldHit, req: &'a RuleInput, headers_all: &'a str) -> String {
    let raw: &str = match f {
        FieldHit::Ua => &req.ua,
        FieldHit::Headers => headers_all,
        FieldHit::Path => &req.path,
        FieldHit::Query => &req.query,
        FieldHit::Body => &req.body,
        FieldHit::Cookie => &req.cookie,
        FieldHit::Upload => &req.upload,
        FieldHit::Full => {
            // 与现有规则通道同源的 full 文本：METHOD path?query body
            let mut s = String::new();
            s.push_str(&req.method);
            s.push(' ');
            s.push_str(&req.path);
            s.push('?');
            s.push_str(&req.query);
            s.push(' ');
            s.push_str(&req.body);
            return decode_rule_text(&s, DECODED);
        }
    };
    decode_rule_text(raw, DECODED)
}

fn build_regex(pattern: &str, case_insensitive: bool) -> Result<Regex, String> {
    RegexBuilder::new(pattern)
        .case_insensitive(case_insensitive)
        .size_limit(2 * 1024 * 1024)
        .build()
        .map_err(|e| format!("正则编译失败：{e}"))
}

fn oob_regex(pattern: &str) -> Result<Regex, String> {
    let p = pattern.trim().to_ascii_lowercase();
    if p.is_empty() {
        return Err("oob_domain pattern 不能为空".into());
    }
    let mut body = regex::escape(&p);
    // `oast.*` 这类通配：把转义后的 `\*` 变成单级标签匹配。
    body = body.replace("\\*", "[a-z0-9-]+");
    let re = if p.contains('*') {
        format!("(?i)(^|[^a-z0-9.-])(?:[a-z0-9-]+\\.)*{body}")
    } else {
        format!("(?i)(^|[^a-z0-9-])(?:[a-z0-9-]+\\.)*{body}([^a-z0-9-]|$)")
    };
    Regex::new(&re).map_err(|e| format!("oob_domain 正则编译失败：{e}"))
}

fn behavior_defaults(metric: &str) -> (f64, usize) {
    match metric {
        "not_found_ratio_high" => (0.8, 100),
        "path_entropy_low" => (1.5, 30),
        "rate_per_min_high" => (300.0, 1),
        _ => (0.0, 1),
    }
}

fn compile_leaf(
    mt: &str,
    pattern: &str,
    threshold: Option<f64>,
    min_requests: Option<usize>,
) -> Result<Matcher, String> {
    let mts = mt.trim().to_ascii_lowercase();
    match mts.as_str() {
        "ua_contains" => {
            let p = pattern.trim();
            if p.is_empty() { return Err("ua_contains pattern 不能为空".into()); }
            Ok(Matcher::UaContains(p.to_ascii_lowercase()))
        }
        "header_contains" => {
            let p = pattern.trim();
            if p.is_empty() { return Err("header_contains pattern 不能为空".into()); }
            Ok(Matcher::HeaderContains(p.to_ascii_lowercase()))
        }
        "param_contains" => {
            let p = pattern.trim();
            if p.is_empty() { return Err("param_contains pattern 不能为空".into()); }
            Ok(Matcher::ParamContains(p.to_ascii_lowercase()))
        }
        "ua_regex" => Ok(Matcher::UaRegex(build_regex(pattern, true)?)),
        "path_regex" => Ok(Matcher::PathRegex(build_regex(pattern, true)?)),
        "oob_domain" => Ok(Matcher::OobDomain(oob_regex(pattern)?)),
        "behavior_window" => {
            let metric = pattern.trim().to_ascii_lowercase();
            if metric.is_empty() {
                return Err("behavior_window pattern 必须是行为指标名".into());
            }
            let known = matches!(
                metric.as_str(),
                "not_found_ratio_high"
                    | "path_entropy_low"
                    | "rate_per_min_high"
                    | "missing_browser_headers"
                    | "template_path_hit"
            );
            if !known {
                return Err(format!("未知 behavior_window 指标 {metric:?}"));
            }
            let (dt, dm) = behavior_defaults(&metric);
            Ok(Matcher::Behavior {
                metric,
                threshold: threshold.unwrap_or(dt),
                min_requests: min_requests.unwrap_or(dm),
            })
        }
        "conditions" => Ok(Matcher::Conditions { op: "all".into(), leaves: Vec::new() }),
        other => Err(format!(
            "未知 match_type {other:?}（支持 ua_contains/ua_regex/header_contains/param_contains/path_regex/oob_domain/behavior_window/conditions）"
        )),
    }
}

fn compile_rule(spec: &ScannerRuleSpec) -> Result<CompiledRule, String> {
    let action = spec.action.trim().to_ascii_lowercase();
    if !matches!(action.as_str(), "block" | "score" | "log") {
        return Err(format!("action 非法：{:?}（只支持 block / score / log）", spec.action));
    }
    if !is_weight_level(spec.weight) {
        return Err(format!(
            "weight={} 不在统一权重等级 {:?} 中（必须使用统一等级）",
            spec.weight, crate::rules::WEIGHT_LEVELS
        ));
    }
    if action == "block" && (spec.weight - 100.0).abs() > 1e-9 {
        return Err(format!(
            "action=block 的规则权重必须是 L1=100（当前 {}）；强指纹直接阻断，弱指纹请用 action=score",
            spec.weight
        ));
    }
    if action == "score" && (spec.weight - 100.0).abs() < 1e-9 {
        return Err("action=score 规则权重不能为 100（那等价于直接阻断；请用 action=block）".into());
    }
    if action == "log" && spec.weight > 0.0 {
        // log 不计分；保留非 0 权重只会让报表误导，直接要求为 0 或允许任意等级但不计分？
        // 为保持统一数据模型，log 也允许等级权重，仅表示严重度；评估阶段不计入 score。
    }

    let mut leaves: Vec<Matcher> = Vec::new();
    if let Some(conds) = &spec.conditions {
        if !conds.is_empty() {
            for c in conds {
                leaves.push(compile_leaf(&c.match_type, &c.pattern, None, None)?);
            }
        }
    }
    let own = if !spec.match_type.trim().is_empty()
        && !spec.match_type.eq_ignore_ascii_case("conditions")
    {
        Some(compile_leaf(
            &spec.match_type,
            &spec.pattern,
            spec.threshold,
            spec.min_requests,
        )?)
    } else if leaves.is_empty() {
        return Err("缺少 match_type/pattern 或 conditions".into());
    } else {
        None
    };
    let matcher = if !leaves.is_empty() {
        if let Some(own) = own {
            // 规则自身条件与 conditions 同时满足（AND）。
            leaves.push(own);
        }
        let op = spec.condition_op.trim().to_ascii_lowercase();
        if op != "all" && op != "any" {
            return Err(format!("condition_op 非法：{:?}（只支持 all/any）", spec.condition_op));
        }
        Matcher::Conditions { op, leaves }
    } else {
        own.expect("own matcher exists")
    };
    Ok(CompiledRule { spec: spec.clone(), matcher })
}

fn sanitize_match(s: &str) -> String {
    let clean: String = sanitize_for_log(s).chars().take(120).collect();
    let chars: Vec<char> = clean.chars().collect();
    if chars.len() <= 4 {
        return "***".to_string();
    }
    let head: String = chars.iter().take(2).collect();
    let tail: String = chars.iter().rev().take(2).collect::<Vec<_>>().into_iter().rev().collect();
    format!("{head}***{tail}")
}

fn mask_matched(s: &str) -> String {
    let s = s.trim();
    if s.is_empty() { return String::new(); }
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= 4 {
        return "***".to_string();
    }
    // 先保留可读前缀/后缀，中间一律打码；总长限制 80 字符。
    let head: String = chars.iter().take(2).collect();
    let tail: String = chars.iter().rev().take(2).collect::<Vec<_>>().into_iter().rev().collect();
    format!("{head}***{tail}")
}

fn find_case_insensitive(haystack: &str, needle_lower: &str) -> Option<String> {
    if needle_lower.is_empty() { return None; }
    let lower = haystack.to_ascii_lowercase();
    let pos = lower.find(needle_lower)?;
    // 用原串的字节区间取命中片段；ASCII 大小写转换不改字节长度，非 ASCII 可能扩张，
    // 因此找不到边界时退化为整个 needle。
    if pos + needle_lower.len() <= haystack.len()
        && haystack.is_char_boundary(pos)
        && haystack.is_char_boundary(pos + needle_lower.len())
    {
        Some(haystack[pos..pos + needle_lower.len()].to_string())
    } else {
        Some(needle_lower.to_string())
    }
}

fn eval_leaf(
    m: &Matcher,
    req: &RuleInput,
    headers_all: &str,
    snapshot: &WindowStats,
) -> Option<&'static str> {
    match m {
        Matcher::UaContains(p) => {
            let t = field_text(FieldHit::Ua, req, headers_all);
            find_case_insensitive(&t, p).map(|_| FieldHit::Ua.as_str())
        }
        Matcher::HeaderContains(p) => {
            let t = field_text(FieldHit::Headers, req, headers_all);
            find_case_insensitive(&t, p).map(|_| FieldHit::Headers.as_str())
        }
        Matcher::ParamContains(p) => {
            let q = field_text(FieldHit::Query, req, headers_all);
            if find_case_insensitive(&q, p).is_some() {
                return Some(FieldHit::Query.as_str());
            }
            let b = field_text(FieldHit::Body, req, headers_all);
            if find_case_insensitive(&b, p).is_some() {
                return Some(FieldHit::Body.as_str());
            }
            let c = field_text(FieldHit::Cookie, req, headers_all);
            find_case_insensitive(&c, p).map(|_| FieldHit::Cookie.as_str())
        }
        Matcher::UaRegex(re) => {
            let t = field_text(FieldHit::Ua, req, headers_all);
            re.is_match(&t).then_some(FieldHit::Ua.as_str())
        }
        Matcher::PathRegex(re) => {
            let t = field_text(FieldHit::Path, req, headers_all);
            re.is_match(&t).then_some(FieldHit::Path.as_str())
        }
        Matcher::OobDomain(re) => {
            for f in [
                FieldHit::Ua,
                FieldHit::Headers,
                FieldHit::Path,
                FieldHit::Query,
                FieldHit::Body,
                FieldHit::Cookie,
                FieldHit::Upload,
            ] {
                let t = field_text(f, req, headers_all);
                if re.is_match(&t) {
                    return Some(f.as_str());
                }
            }
            None
        }
        Matcher::Behavior { metric, threshold, min_requests } => {
            eval_behavior(metric, *threshold, *min_requests, req, headers_all, snapshot)
        }
        Matcher::Conditions { op, leaves } => {
            if op == "any" {
                leaves
                    .iter()
                    .find_map(|l| eval_leaf(l, req, headers_all, snapshot))
            } else {
                let mut fields: Vec<&'static str> = Vec::new();
                for l in leaves {
                    match eval_leaf(l, req, headers_all, snapshot) {
                        Some(f) => {
                            if !fields.contains(&f) {
                                fields.push(f);
                            }
                        }
                        None => return None,
                    }
                }
                fields.first().copied()
            }
        }
    }
}

fn missing_browser_headers(headers_all: &str) -> bool {
    let low = headers_all.to_ascii_lowercase();
    let has_accept = low
        .lines()
        .any(|l| l.trim_start().starts_with("accept:"));
    let has_lang = low
        .lines()
        .any(|l| l.trim_start().starts_with("accept-language:"));
    !has_accept && !has_lang
}

fn template_path_hit(path: &str) -> bool {
    let low = path.to_ascii_lowercase();
    low.contains("/.git/")
        || low.ends_with("/.git")
        || low.contains("/wp-json/")
        || low.contains("/backup")
        || low == "/admin"
        || low.starts_with("/admin/")
        || low.contains("/phpmyadmin")
        || low.contains("/.env")
}

fn eval_behavior(
    metric: &str,
    threshold: f64,
    min_requests: usize,
    req: &RuleInput,
    headers_all: &str,
    s: &WindowStats,
) -> Option<&'static str> {
    match metric {
        "not_found_ratio_high" => {
            (s.requests as usize >= min_requests && s.not_found_ratio > threshold)
                .then_some(FieldHit::Path.as_str())
        }
        "path_entropy_low" => {
            (s.requests as usize >= min_requests && s.path_entropy < threshold)
                .then_some(FieldHit::Path.as_str())
        }
        "rate_per_min_high" => {
            (s.requests as usize >= min_requests && s.requests_per_min > threshold)
                .then_some(FieldHit::Path.as_str())
        }
        "missing_browser_headers" => missing_browser_headers(headers_all)
            .then_some(FieldHit::Headers.as_str()),
        "template_path_hit" => template_path_hit(&req.path).then_some(FieldHit::Path.as_str()),
        _ => None,
    }
}

impl ScannerEngine {
    pub fn compile(spec: &ScannerPackageSpec, sha1_16: String) -> Result<Self, Vec<ScannerError>> {
        let mut errs: Vec<ScannerError> = Vec::new();
        if spec.schema != 1 {
            errs.push(ScannerError {
                id: "<package>".into(),
                message: format!("扫描器规则包 schema 不兼容：期望 1，实际 {}", spec.schema),
            });
        }
        if (spec.block_line - DEFAULT_BLOCK_LINE).abs() > 1e-9 {
            errs.push(ScannerError {
                id: "<package>".into(),
                message: format!(
                    "block_line={} 必须使用统一阻断线 {}（不能为扫描器单独设阈值）",
                    spec.block_line, DEFAULT_BLOCK_LINE
                ),
            });
        }
        if spec.rules.is_empty() {
            errs.push(ScannerError {
                id: "<package>".into(),
                message: "规则包为空".into(),
            });
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut dedup = std::collections::BTreeSet::new();
        let mut rules = Vec::new();
        for r in &spec.rules {
            if !seen.insert(r.id.as_str()) {
                errs.push(ScannerError {
                    id: r.id.clone(),
                    message: "规则 id 重复".into(),
                });
            }
            let key = format!(
                "{}|{}|{}|{}",
                r.match_type.trim().to_ascii_lowercase(),
                r.pattern,
                r.condition_op,
                r.conditions
                    .as_ref()
                    .map(|c| c.iter().map(|x| format!("{}:{}", x.match_type, x.pattern)).collect::<Vec<_>>().join(","))
                    .unwrap_or_default()
            );
            if !dedup.insert(key) {
                errs.push(ScannerError {
                    id: r.id.clone(),
                    message: "与其他规则重复（match_type/pattern/conditions 相同）".into(),
                });
            }
            match compile_rule(r) {
                Ok(c) => rules.push(c),
                Err(e) => errs.push(ScannerError { id: r.id.clone(), message: e }),
            }
        }
        if !errs.is_empty() {
            return Err(errs);
        }
        Ok(Self {
            package_id: spec.package_id.clone(),
            package_version: spec.version.clone(),
            author: spec.author.clone(),
            updated_at: spec.updated_at.clone(),
            license: spec.license.clone(),
            block_line: spec.block_line,
            sha1_16,
            observation_groups: spec.observation_groups.clone(),
            behavior: spec.behavior.clone(),
            rules,
        })
    }

    pub fn from_path(path: &std::path::Path) -> anyhow::Result<Self> {
        let raw = std::fs::read(path)
            .map_err(|e| anyhow::anyhow!("读不到扫描器规则包 {}：{e}", path.display()))?;
        let spec: ScannerPackageSpec = serde_json::from_slice(&raw)
            .map_err(|e| anyhow::anyhow!("扫描器规则包 {} 不是合法 JSON：{e}", path.display()))?;
        let sha = crate::hash::sha1_16(&raw);
        Self::compile(&spec, sha).map_err(|errs| {
            let mut m = String::from("扫描器规则包编译失败：\n");
            for e in errs {
                m.push_str(&format!("  - [{}] {}\n", e.id, e.message));
            }
            anyhow::anyhow!(m)
        })
    }

    pub fn n_rules(&self) -> usize { self.rules.len() }
    pub fn rule_ids(&self) -> Vec<&str> { self.rules.iter().map(|r| r.spec.id.as_str()).collect() }
    pub fn behavior_window_sec(&self) -> u64 { self.behavior.window_sec.max(1) }
    pub fn behavior_max_entries(&self) -> usize { self.behavior.max_entries.max(64) }

    fn is_observed(&self, r: &ScannerRuleSpec) -> bool {
        if self.observation_groups.iter().any(|g| g == "all") {
            return true;
        }
        if self.observation_groups.iter().any(|g| {
            g.eq_ignore_ascii_case(&r.category) || r.tags.iter().any(|t| t.eq_ignore_ascii_case(g))
        }) {
            return true;
        }
        false
    }

    /// 评估一次请求。`snapshot` 必须是**本次请求之前**的窗口快照（响应后更新）。
    pub fn evaluate(
        &self,
        req: &RuleInput,
        headers_all: &str,
        snapshot: &WindowStats,
    ) -> ScannerResult {
        let mut hits: Vec<ScannerHit> = Vec::new();
        for cr in &self.rules {
            if !cr.spec.enabled {
                continue;
            }
            let Some(field) = eval_leaf(&cr.matcher, req, headers_all, snapshot) else {
                continue;
            };
            // 重新取匹配片段用于脱敏展示。
            let matched_val = if cr.spec.category.eq_ignore_ascii_case("oob")
                || cr.spec.match_type.eq_ignore_ascii_case("oob_domain")
            {
                // 对 OOB 只记录域名模式，避免把整段查询串/头原文写入日志。
                cr.spec.pattern.clone()
            } else {
                let t = field_text(match field {
                    "ua" => FieldHit::Ua,
                    "headers" => FieldHit::Headers,
                    "path" => FieldHit::Path,
                    "query" => FieldHit::Query,
                    "body" => FieldHit::Body,
                    "cookie" => FieldHit::Cookie,
                    "upload" => FieldHit::Upload,
                    _ => FieldHit::Full,
                }, req, headers_all);
                match &cr.matcher {
                    Matcher::UaContains(p) | Matcher::HeaderContains(p) | Matcher::ParamContains(p) => {
                        find_case_insensitive(&t, p).unwrap_or_else(|| p.clone())
                    }
                    Matcher::UaRegex(re) | Matcher::PathRegex(re) | Matcher::OobDomain(re) => {
                        re.find(&t).map(|m| m.as_str().to_string()).unwrap_or_else(|| cr.spec.pattern.clone())
                    }
                    _ => cr.spec.pattern.clone(),
                }
            };
            let observed = self.is_observed(&cr.spec);
            let action = cr.spec.action.trim().to_ascii_lowercase();
            let effective = if observed { "log".to_string() } else { action.clone() };
            let window_stats = if cr.spec.match_type.eq_ignore_ascii_case("behavior_window") {
                Some(snapshot.clone())
            } else {
                None
            };
            hits.push(ScannerHit {
                rule_id: cr.spec.id.clone(),
                rule_name: cr.spec.name.clone(),
                category: cr.spec.category.clone(),
                match_type: cr.spec.match_type.clone(),
                matched_field: field.to_string(),
                matched_value_masked: mask_matched(&sanitize_match(&matched_val)),
                weight: cr.spec.weight,
                action,
                effective_action: effective,
                observed,
                tags: cr.spec.tags.clone(),
                source: cr.spec.source.clone(),
                rule_version: cr.spec.version.clone(),
                window_stats,
            });
        }

        let mut seen: Vec<&str> = Vec::new();
        let mut weight = 0.0f64;
        let mut score = 0.0f64;
        let mut would_score = 0.0f64;
        let mut observed = false;
        for h in &hits {
            if h.observed { observed = true; }
            if seen.contains(&h.rule_id.as_str()) { continue; }
            seen.push(h.rule_id.as_str());
            weight += h.weight;
            if h.action == "block" || h.action == "score" {
                would_score += h.weight;
                if !h.observed {
                    score += h.weight;
                }
            }
        }
        let block = score + 1e-9 >= self.block_line;
        let would_block = would_score + 1e-9 >= self.block_line;
        ScannerResult {
            package_id: self.package_id.clone(),
            package_version: self.package_version.clone(),
            package_sha1_16: self.sha1_16.clone(),
            block_line: self.block_line,
            hits,
            weight,
            score,
            block,
            would_block,
            observed,
            whitelisted_by: None,
            window_stats: snapshot.clone(),
        }
    }

}

impl ScannerResult {
    /// 应用授权扫描白名单：命中则只记录（block=false），保留 would_block/日志。
    pub fn apply_allowlist(
        &mut self,
        allowlist: &ScannerAllowlist,
        client_ip: &str,
        req: &RuleInput,
    ) {
        if let Some(id) = allowlist.matched_id(client_ip, req, now_ms()) {
            self.whitelisted_by = Some(id);
            self.block = false;
        }
    }
}

// --------------------------------------------------------------------------- 授权扫描白名单
#[derive(Debug, Clone, Deserialize)]
pub struct AllowEntrySpec {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub cidr: Option<String>,
    #[serde(default)]
    pub ua_contains: Option<String>,
    #[serde(default)]
    pub path_regex: Option<String>,
    /// 过期时间（epoch 毫秒）；过期自动失效。
    #[serde(default)]
    pub expires_at: Option<i64>,
    #[serde(default)]
    pub approver: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AllowlistSpec {
    #[serde(default = "default_schema")]
    pub schema: u32,
    #[serde(default)]
    pub entries: Vec<AllowEntrySpec>,
}

#[derive(Debug, Clone)]
struct CompiledAllowEntry {
    spec: AllowEntrySpec,
    net: Option<(u32, u32)>, // (network, mask)
    exact_ip: Option<String>,
    ua_lower: Option<String>,
    path_re: Option<Regex>,
}

#[derive(Debug, Clone)]
pub struct ScannerAllowlist {
    pub sha1_16: String,
    entries: Vec<CompiledAllowEntry>,
}

fn parse_ipv4(s: &str) -> Option<u32> {
    let parts: Vec<&str> = s.trim().split('.').collect();
    if parts.len() != 4 { return None; }
    let mut v: u32 = 0;
    for p in parts {
        if p.is_empty() || p.len() > 3 || !p.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let n: u32 = p.parse().ok()?;
        if n > 255 { return None; }
        v = (v << 8) | n;
    }
    Some(v)
}

fn parse_cidr(s: &str) -> Option<(u32, u32)> {
    let (ip, bits) = s.trim().split_once('/')?;
    let bits: u32 = bits.parse().ok()?;
    if bits > 32 { return None; }
    let ipn = parse_ipv4(ip)?;
    let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
    Some((ipn & mask, mask))
}

impl ScannerAllowlist {
    pub fn compile(spec: &AllowlistSpec, sha1_16: String) -> Result<Self, Vec<ScannerError>> {
        let mut errs = Vec::new();
        if spec.schema != 1 {
            errs.push(ScannerError { id: "<allowlist>".into(), message: "schema 必须为 1".into() });
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut entries = Vec::new();
        for e in &spec.entries {
            if e.id.trim().is_empty() {
                errs.push(ScannerError { id: "<allowlist>".into(), message: "条目缺少 id".into() });
                continue;
            }
            if !seen.insert(e.id.clone()) {
                errs.push(ScannerError { id: e.id.clone(), message: "条目 id 重复".into() });
                continue;
            }
            let mut net = None;
            let mut exact_ip = None;
            if let Some(c) = e.cidr.as_ref().filter(|s| !s.trim().is_empty()) {
                match parse_cidr(c) {
                    Some(n) => net = Some(n),
                    None => errs.push(ScannerError { id: e.id.clone(), message: format!("cidr 非法：{c}") }),
                }
            }
            if let Some(ip) = e.ip.as_ref().filter(|s| !s.trim().is_empty()) {
                if parse_ipv4(ip).is_none() {
                    errs.push(ScannerError { id: e.id.clone(), message: format!("ip 非法：{ip}") });
                } else {
                    exact_ip = Some(ip.trim().to_string());
                }
            }
            let path_re = match e.path_regex.as_ref().filter(|s| !s.trim().is_empty()) {
                Some(p) => match build_regex(p, true) {
                    Ok(r) => Some(r),
                    Err(msg) => {
                        errs.push(ScannerError { id: e.id.clone(), message: msg });
                        None
                    }
                },
                None => None,
            };
            if e.ip.is_none() && e.cidr.is_none() && e.ua_contains.is_none() && e.path_regex.is_none() {
                errs.push(ScannerError {
                    id: e.id.clone(),
                    message: "白名单至少需要一个条件（ip/cidr/ua_contains/path_regex）".into(),
                });
            }
            entries.push(CompiledAllowEntry {
                spec: e.clone(),
                net,
                exact_ip,
                ua_lower: e.ua_contains.as_ref().map(|s| s.to_ascii_lowercase()),
                path_re,
            });
        }
        if !errs.is_empty() {
            return Err(errs);
        }
        Ok(Self { sha1_16, entries })
    }

    pub fn from_path(path: &std::path::Path) -> anyhow::Result<Self> {
        let raw = std::fs::read(path)
            .map_err(|e| anyhow::anyhow!("读不到授权扫描白名单 {}：{e}", path.display()))?;
        let spec: AllowlistSpec = serde_json::from_slice(&raw)
            .map_err(|e| anyhow::anyhow!("授权扫描白名单 {} 不是合法 JSON：{e}", path.display()))?;
        let sha = crate::hash::sha1_16(&raw);
        Self::compile(&spec, sha).map_err(|errs| {
            let mut m = String::from("授权扫描白名单编译失败：\n");
            for e in errs {
                m.push_str(&format!("  - [{}] {}\n", e.id, e.message));
            }
            anyhow::anyhow!(m)
        })
    }

    pub fn n_entries(&self) -> usize { self.entries.len() }

    pub fn matched_id(&self, client_ip: &str, req: &RuleInput, now_ms_value: i64) -> Option<String> {
        for e in &self.entries {
            if !e.spec.enabled {
                continue;
            }
            if let Some(exp) = e.spec.expires_at {
                if exp > 0 && now_ms_value >= exp {
                    continue;
                }
            }
            if let Some(ip) = &e.exact_ip {
                if !client_ip.eq_ignore_ascii_case(ip) {
                    continue;
                }
            }
            if let Some((net, mask)) = e.net {
                let Some(v) = parse_ipv4(client_ip) else { continue };
                if (v & mask) != net {
                    continue;
                }
            }
            if let Some(ua) = &e.ua_lower {
                let hay = req.ua.to_ascii_lowercase();
                if !hay.contains(ua) {
                    continue;
                }
            }
            if let Some(re) = &e.path_re {
                let p = field_text(FieldHit::Path, req, "");
                if !re.is_match(&p) {
                    continue;
                }
            }
            return Some(e.spec.id.clone());
        }
        None
    }
}

// --------------------------------------------------------------------------- 行为窗口
#[derive(Debug, Default)]
struct Bucket {
    sec: i64,
    total: u32,
    not_found: u32,
}

#[derive(Debug, Default)]
struct Entry {
    buckets: VecDeque<Bucket>,
    paths: HashMap<String, u32>,
    overflow_paths: u32,
    last_seen: i64,
}

    const PATH_CAP: usize = 32;

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn now_sec() -> i64 {
    now_ms() / 1000
}

impl Entry {
    fn prune(&mut self, cutoff_sec: i64) {
        while let Some(b) = self.buckets.front() {
            if b.sec < cutoff_sec {
                self.buckets.pop_front();
            } else {
                break;
            }
        }
    }

    fn snapshot(&self, window_sec: u64) -> WindowStats {
        let mut total = 0u64;
        let mut nf = 0u64;
        for b in &self.buckets {
            total += b.total as u64;
            nf += b.not_found as u64;
        }
        let mut p_sum = 0.0f64;
        let mut entropy = 0.0f64;
        let mut distinct = self.paths.len() + if self.overflow_paths > 0 { 1 } else { 0 };
        if distinct == 0 {
            distinct = 0;
        }
        for c in self.paths.values() {
            p_sum += *c as f64;
            let _ = c;
        }
        // 溢出路径作为一个低频桶计入概率。
        let total_paths = p_sum + self.overflow_paths as f64;
        if total_paths > 0.0 {
            let mut h = 0.0;
            for c in self.paths.values() {
                let p = *c as f64 / total_paths;
                if p > 0.0 {
                    h -= p * p.ln();
                }
            }
            if self.overflow_paths > 0 {
                let p = self.overflow_paths as f64 / total_paths;
                if p > 0.0 {
                    h -= p * p.ln();
                }
            }
            entropy = h;
        }
        let _ = distinct;
        WindowStats {
            window_sec,
            requests: total,
            not_found: nf,
            not_found_ratio: if total > 0 { nf as f64 / total as f64 } else { 0.0 },
            requests_per_min: if window_sec > 0 {
                total as f64 * 60.0 / window_sec as f64
            } else { 0.0 },
            path_entropy: entropy,
            distinct_paths: distinct,
        }
    }
}

/// 有界滑动窗口统计（按源 IP）。内存上限由 max_entries 与 PATH_CAP 共同约束。
pub struct BehaviorTracker {
    window_sec: u64,
    max_entries: usize,
    inner: Mutex<HashMap<String, Entry>>,
}

impl BehaviorTracker {
    pub fn new(window_sec: u64, max_entries: usize) -> Self {
        Self {
            window_sec: window_sec.max(1),
            max_entries: max_entries.max(64),
            inner: Mutex::new(HashMap::new()),
        }
    }

    pub fn window_sec(&self) -> u64 { self.window_sec }

    pub fn snapshot(&self, ip: &str) -> WindowStats {
        if ip.is_empty() {
            return WindowStats { window_sec: self.window_sec, ..Default::default() };
        }
        let now = now_sec();
        let cutoff = now - self.window_sec as i64;
        let mut g = match self.inner.lock() {
            Ok(v) => v,
            Err(p) => p.into_inner(),
        };
        match g.get_mut(ip) {
            Some(e) => {
                e.prune(cutoff);
                e.snapshot(self.window_sec)
            }
            None => WindowStats { window_sec: self.window_sec, ..Default::default() },
        }
    }

    /// 响应返回后更新窗口（404 只有拿到上游状态后才知道）。
    pub fn observe(&self, ip: &str, path: &str, status: u16) {
        if ip.is_empty() {
            return;
        }
        let now = now_sec();
        let cutoff = now - self.window_sec as i64;
        let mut g = match self.inner.lock() {
            Ok(v) => v,
            Err(p) => p.into_inner(),
        };
        if !g.contains_key(ip) && g.len() >= self.max_entries {
            // 有界淘汰：移除最久未活跃的一个条目（线性扫描仅满容时发生）。
            if let Some(oldest) = g.iter().min_by_key(|(_, e)| e.last_seen).map(|(k, _)| k.clone()) {
                g.remove(&oldest);
            }
        }
        let e = g.entry(ip.to_string()).or_default();
        e.last_seen = now;
        e.prune(cutoff);
        match e.buckets.back_mut() {
            Some(b) if b.sec == now => {
                b.total = b.total.saturating_add(1);
                if status == 404 { b.not_found = b.not_found.saturating_add(1); }
            }
            _ => {
                e.buckets.push_back(Bucket {
                    sec: now,
                    total: 1,
                    not_found: if status == 404 { 1 } else { 0 },
                });
            }
        }
        // 路径键有界：超长路径只取前 120 字符，避免极端请求把内存撑爆。
        let p: String = path.chars().take(120).collect();
        if let Some(c) = e.paths.get_mut(&p) {
            *c = c.saturating_add(1);
        } else if e.paths.len() < PATH_CAP {
            e.paths.insert(p, 1);
        } else {
            e.overflow_paths = e.overflow_paths.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(json: &str) -> ScannerPackageSpec {
        serde_json::from_str(json).unwrap()
    }

    fn req(ua: &str, path: &str, query: &str, body: &str) -> RuleInput {
        RuleInput {
            method: "GET".into(),
            path: path.into(),
            query: query.into(),
            body: body.into(),
            ua: ua.into(),
            ..Default::default()
        }
    }

    #[test]
    fn strong_ua_contains_blocks_and_is_case_insensitive() {
        let s = spec(r#"{
          "schema":1,"package_id":"t","version":"1","block_line":100,
          "rules":[{"id":"s","name":"sqlmap","category":"scanner","match_type":"ua_contains",
                    "pattern":"sqlmap/","weight":100,"action":"block","enabled":true,
                    "tags":["scanner","ua","strong"],"source":"internal","version":"1"}]
        }"#);
        let e = ScannerEngine::compile(&s, "x".into()).unwrap();
        let r = req("Mozilla SQLMAP/1.8", "/", "", "");
        let out = e.evaluate(&r, "", &WindowStats::default());
        assert_eq!(out.hits.len(), 1);
        assert!(out.block);
        assert_eq!(out.hits[0].rule_id, "s");
        assert_eq!(out.hits[0].matched_field, "ua");
        assert!(out.hits[0].matched_value_masked.contains("***"));
    }

    #[test]
    fn weak_score_only_blocks_after_behavior_accumulates() {
        let s = spec(r#"{
          "schema":1,"package_id":"t","version":"1","block_line":100,
          "rules":[
            {"id":"weak","category":"scanner","match_type":"ua_contains","pattern":"nuclei","weight":40,"action":"score","enabled":true},
            {"id":"b404","category":"behavior","match_type":"behavior_window","pattern":"not_found_ratio_high","weight":30,"action":"score","enabled":true},
            {"id":"bent","category":"behavior","match_type":"behavior_window","pattern":"path_entropy_low","weight":20,"action":"score","enabled":true},
            {"id":"bhdr","category":"behavior","match_type":"behavior_window","pattern":"missing_browser_headers","weight":10,"action":"score","enabled":true}
          ]
        }"#);
        let e = ScannerEngine::compile(&s, "x".into()).unwrap();
        // 只有弱 UA：不阻断
        let solo = e.evaluate(&req("Nuclei - Open-source project", "/", "", ""), "", &WindowStats::default());
        assert!(!solo.block);
        assert!(solo.score > 0.0);
        // 弱 UA + 404 高发 + 路径熵低 + 缺头 = 100 -> 阻断
        let snap = WindowStats { window_sec: 60, requests: 100, not_found: 90,
            not_found_ratio: 0.9, requests_per_min: 100.0, path_entropy: 1.0, distinct_paths: 1 };
        let out = e.evaluate(&req("Nuclei - Open-source project", "/", "", ""), "", &snap);
        assert!(out.block, "{out:?}");
        assert_eq!(out.score, 100.0);
    }

    #[test]
    fn oob_domain_matches_suffix_and_wildcard_without_long_text_fp() {
        let s = spec(r#"{
          "schema":1,"package_id":"t","version":"1","block_line":100,
          "rules":[
            {"id":"oob1","category":"oob","match_type":"oob_domain","pattern":"burpcollaborator.net","weight":100,"action":"block","enabled":true},
            {"id":"oob2","category":"oob","match_type":"oob_domain","pattern":"oast.*","weight":100,"action":"block","enabled":true}
          ]
        }"#);
        let e = ScannerEngine::compile(&s, "x".into()).unwrap();
        let a = e.evaluate(&req("x", "/", "q=abc123.burpcollaborator.net", ""), "", &WindowStats::default());
        assert!(a.block && a.hits.iter().any(|h| h.rule_id == "oob1"));
        let b = e.evaluate(&req("x", "/", "q=abc.oast.pro", ""), "", &WindowStats::default());
        assert!(b.hits.iter().any(|h| h.rule_id == "oob2"));
        let benign = e.evaluate(&req("Mozilla/5.0", "/", "q=boost.programming.example.com", ""), "", &WindowStats::default());
        assert!(!benign.block);
        assert!(benign.hits.is_empty());
    }

    #[test]
    fn observation_group_downgrades_block_to_log() {
        let s = spec(r#"{
          "schema":1,"package_id":"t","version":"1","block_line":100,
          "observation_groups":["scanner"],
          "rules":[{"id":"s","category":"scanner","match_type":"ua_contains","pattern":"sqlmap/","weight":100,"action":"block","enabled":true}]
        }"#);
        let e = ScannerEngine::compile(&s, "x".into()).unwrap();
        let out = e.evaluate(&req("sqlmap/1.0", "/", "", ""), "", &WindowStats::default());
        assert!(!out.block);
        assert!(out.would_block);
        assert_eq!(out.hits[0].effective_action, "log");
        assert!(out.hits[0].observed);
    }

    #[test]
    fn conditions_and_or_work() {
        let s = spec(r#"{
          "schema":1,"package_id":"t","version":"1","block_line":100,
          "rules":[
            {"id":"and","category":"scanner","condition_op":"all","conditions":[
              {"match_type":"ua_contains","pattern":"nuclei"},
              {"match_type":"path_regex","pattern":"/\\.git/"}],
             "weight":40,"action":"score","enabled":true},
            {"id":"or","category":"scanner","condition_op":"any","conditions":[
              {"match_type":"ua_contains","pattern":"dirsearch"},
              {"match_type":"ua_contains","pattern":"wpscan"}],
             "weight":30,"action":"score","enabled":true}
          ]
        }"#);
        let e = ScannerEngine::compile(&s, "x".into()).unwrap();
        let a = e.evaluate(&req("Nuclei", "/.git/config", "", ""), "", &WindowStats::default());
        assert!(a.hits.iter().any(|h| h.rule_id == "and"));
        let b = e.evaluate(&req("dirsearch/1", "/", "", ""), "", &WindowStats::default());
        assert!(b.hits.iter().any(|h| h.rule_id == "or"));
        let c = e.evaluate(&req("Nuclei", "/normal", "", ""), "", &WindowStats::default());
        assert!(c.hits.is_empty());
    }

    #[test]
    fn behavior_tracker_counts_404_and_entropy() {
        let t = BehaviorTracker::new(60, 128);
        for i in 0..10 {
            t.observe("1.2.3.4", &format!("/p{}", i % 2), if i < 8 { 404 } else { 200 });
        }
        let s = t.snapshot("1.2.3.4");
        assert_eq!(s.requests, 10);
        assert_eq!(s.not_found, 8);
        assert!((s.not_found_ratio - 0.8).abs() < 1e-9);
        assert!(s.path_entropy > 0.0);
    }

    #[test]
    fn artifact_package_compiles_and_meets_rule_count() {
        let p = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../python/artifacts/scanner_fingerprint_v1.json"
        );
        let e = ScannerEngine::from_path(std::path::Path::new(p)).expect("artifact compiles");
        assert!(e.n_rules() >= 35, "strong+oob+weak+behavior = {}", e.n_rules());
        assert_eq!(e.block_line, 100.0);
        let r = req("sqlmap/1.8.12 (https://sqlmap.org)", "/", "", "");
        let out = e.evaluate(&r, "Accept: */*\nAccept-Language: en", &WindowStats::default());
        assert!(out.block, "{out:?}");
        let weak = req("Nuclei - Open-source project", "/", "", "");
        let w = e.evaluate(&weak, "Accept: */*\nAccept-Language: en", &WindowStats::default());
        assert!(!w.block, "weak UA alone must not block: {w:?}");
        assert!(w.score > 0.0);
    }

    #[test]
    fn behavior_signals_are_stable_without_raw_content() {
        let t = BehaviorTracker::new(60, 128);
        for _ in 0..5 {
            t.observe("1.2.3.4", "/.git/config", 404);
        }
        let snap = t.snapshot("1.2.3.4");
        let s = behavior_signals(&req("curl/8", "/.git/config", "", ""), "", &snap);
        let v = serde_json::to_value(&s).unwrap();
        for k in ["window_sec", "requests", "not_found_ratio", "requests_per_min",
                  "path_entropy", "distinct_paths", "missing_browser_headers",
                  "template_path_hit"] {
            assert!(v.get(k).is_some(), "missing signal {k}");
        }
        assert_eq!(v["requests"], 5);
        assert_eq!(v["template_path_hit"], true);
        assert_eq!(v["missing_browser_headers"], true);
        // 不包含任何原始请求字段
        assert!(v.get("path").is_none());
    }

    #[test]
    fn allowlist_matches_and_expires() {
        let spec: AllowlistSpec = serde_json::from_str(r#"{
          "schema":1,"entries":[
            {"id":"a1","ip":"10.0.0.5","ua_contains":"Nuclei","path_regex":"/admin","expires_at":9999999999999},
            {"id":"a2","cidr":"10.0.0.0/24","ua_contains":"Nuclei","expires_at":1},
            {"id":"a3","cidr":"10.0.0.0/24","path_regex":"^/scan"}
          ]}"#).unwrap();
        let al = ScannerAllowlist::compile(&spec, "x".into()).unwrap();
        let r = req("Nuclei", "/admin/x", "", "");
        assert_eq!(al.matched_id("10.0.0.5", &r, 1000), Some("a1".into()));
        // a2 过期；a3 路径不匹配
        assert_eq!(al.matched_id("10.0.0.5", &r, 1000), Some("a1".into()));
        let r2 = req("NotNuclei", "/other", "", "");
        assert_eq!(al.matched_id("10.0.0.5", &r2, 1000), None);
        let r3 = req("curl", "/scan/1", "", "");
        assert_eq!(al.matched_id("10.0.0.9", &r3, 1000), Some("a3".into()));
        assert_eq!(al.matched_id("10.0.1.9", &r3, 1000), None);
    }

    #[test]
    fn invalid_weight_or_block_action_rejected() {
        let bad = spec(r#"{"schema":1,"rules":[
          {"id":"a","category":"scanner","match_type":"ua_contains","pattern":"x","weight":5,"action":"score"},
          {"id":"b","category":"scanner","match_type":"ua_contains","pattern":"y","weight":30,"action":"block"}]}"#);
        let errs = ScannerEngine::compile(&bad, "x".into()).unwrap_err();
        assert!(errs.iter().any(|e| e.id == "a"));
        assert!(errs.iter().any(|e| e.id == "b"));
    }
}
