//! 特征提取的 Rust 移植，对齐 `python/features.py` **v4** 的结构化通道。
//!
//! 特征顺序（必须与 Python `FeatureExtractor._base_names()` 完全一致）：
//!   A 请求形态 11  B 组成/熵 11  C 关键词 16  D 攻击模式 4  E 结构/语法 8
//!   F 特殊字符占比 30  G 参数值域结构 8  H 头部注入面 8（v3；不含 UA，保证判定对 UA 不变）
//!   I DOM-sink 8  J 路径形态 8（v4；report10：DOM XSS 家族 + 路径级判别力）
//!
//! 只用整数计数与初等浮点运算（`ln_1p` / `log2`），保证跨语言可复现。

use std::collections::HashMap;
use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

pub const METHODS: [&str; 7] = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];

// 关键词词典（v2：强/弱 × 词/符号）。词表按**整个 token**匹配，符号表按**子串**匹配。
pub const SQL_STRONG_WORDS: &[&str] = &[
    "select", "union", "insert", "update", "delete", "drop", "information_schema",
    "concat", "benchmark", "sleep", "declare", "load_file", "outfile", "having",
    "extractvalue", "updatexml", "waitfor", "exec",
];
pub const SQL_WEAK_WORDS: &[&str] = &["from", "where", "or", "and", "char", "null", "cast"];
pub const SQL_STRONG_SYMS: &[&str] = &["/*", "--", "0x"];
pub const SQL_WEAK_SYMS: &[&str] = &[];

pub const XSS_STRONG_WORDS: &[&str] = &[
    "script", "javascript", "onerror", "onload", "onclick", "onmouseover",
    "onfocus", "onmouseout", "alert", "prompt", "confirm", "iframe",
];
pub const XSS_WEAK_WORDS: &[&str] = &["img", "svg", "body", "input", "style", "src", "href"];
pub const XSS_STRONG_SYMS: &[&str] = &[
    "<script", "javascript:", "onerror=", "onload=", "document.cookie",
    "%3cscript", "<img", "<svg",
];
pub const XSS_WEAK_SYMS: &[&str] = &["<", ">", "%3c", "%3e"];

pub const CMD_STRONG_WORDS: &[&str] = &[
    "whoami", "powershell", "netcat", "passthru", "popen", "shell_exec",
    "wget", "curl", "chmod", "bash",
];
pub const CMD_WEAK_WORDS: &[&str] = &[
    "cat", "ls", "id", "sh", "cmd", "ping", "kill", "echo", "dir", "type", "passwd", "rm",
];
pub const CMD_STRONG_SYMS: &[&str] = &["$(", "`", "&&", "||", "/bin/", "/etc/passwd", "cmd.exe"];
pub const CMD_WEAK_SYMS: &[&str] = &["|", ";"];

pub const TRAV_STRONG_WORDS: &[&str] = &[];
pub const TRAV_WEAK_WORDS: &[&str] = &[];
pub const TRAV_STRONG_SYMS: &[&str] = &[
    "../", "..\\", "....//", "%2e%2e", "..%2f", "..%5c",
    "/etc/passwd", "boot.ini", "win.ini", "/proc/self",
];
pub const TRAV_WEAK_SYMS: &[&str] = &["%2f", "%5c"];

/// 特殊字符占比（与该字符对应的特征名后缀），30 个
pub const SPECIAL_CHARS: [(char, &str); 30] = [
    ('\'', "quote"), ('"', "dquote"), ('`', "backtick"), ('<', "lt"), ('>', "gt"),
    ('(', "lparen"), (')', "rparen"), ('{', "lbrace"), ('}', "rbrace"),
    ('[', "lbracket"), (']', "rbracket"), (';', "semicolon"), (',', "comma"),
    ('=', "eq"), ('%', "percent"), ('&', "amp"), ('/', "slash"), ('\\', "backslash"),
    ('.', "dot"), (':', "colon"), ('-', "hyphen"), ('+', "plus"), ('*', "star"),
    ('!', "bang"), ('#', "hash"), ('$', "dollar"), ('|', "pipe"), ('@', "at"),
    ('~', "tilde"), ('^', "caret"),
];

/// 参数值里被视为「结构性」的字符（用于 val_special_r）
pub const VALUE_SPECIAL: &str = "'\"<>=;(){}[]|&%";
/// 分隔符连跑（注入语句常见 `;;`、`||`、`,,`）
pub const DELIM_CHARS: &str = ";|&,";

// ---- v3 G 组：参数值域内的 SQLi 绕过原语（与 python/features.py 逐位一致）----
pub const G_V3_NAMES: [&str; 8] = [
    "val_quote_odd_flag", "sql_alt_or_flag", "str_literal_cmp_r",
    "sql_like_regexp_r", "sql_kw_in_set_r", "bool_arith_flag",
    "val_compare_r", "paren_in_val_r",
];
pub const H_V3_NAMES: [&str; 8] = [
    "hdr_sqli_marker_flag", "hdr_quote_odd_flag", "hdr_alt_or_flag",
    "hdr_literal_cmp_r", "hdr_like_regexp_r", "hdr_strong_word_r",
    "hdr_special_r", "hdr_log_len",
];
pub const SQL_ALT_VALUE_WORDS: [&str; 4] = ["in", "between", "not", "exists"];
pub const VALUE_CMP_CHARS: &str = "=<>!";
pub const HDR_SPECIAL: &str = "'\";()=<>!%";

// ---- v4 I 组 DOM-sink 关键词（与 python/features.py 逐字一致）----
pub const DOM_WRITE_KEYS: [&str; 7] = [
    "document.write", "document.writeln", "innerhtml=", "innerhtml(",
    "outerhtml=", "outerhtml(", "insertadjacenthtml",
];
pub const DOM_READ_KEYS: [&str; 6] = [
    "location.hash", "location.href", "location.search",
    "location.assign", "location.replace", "window.location",
];

// ---- v4 J 组 危险扩展（path_ext_susp_flag）----
pub const PATH_SUSP_EXT: [&str; 11] = [
    ".bak", ".old", ".sql", ".zip", ".tar", ".gz", ".inc",
    ".phps", ".swp", ".orig", ".dist",
];
// ---- v4 I 组 DOM-sink（report10）+ J 组路径形态（待办清单 ⑤），追加不改位 ----
pub const I_V4_NAMES: [&str; 8] = [
    "dom_write_flag", "dom_location_fn_flag", "dom_cookie_r",
    "dom_eval_fn_flag", "dom_attr_event_r", "dom_uri_js_r",
    "dom_sink_mix_flag", "dom_frag_marker_flag",
];
pub const J_V4_NAMES: [&str; 8] = [
    "path_sens_suffix_flag", "path_entropy", "path_seg_avg",
    "path_deep_flag", "path_backslash_flag", "path_encoded_dot_r",
    "path_ext_susp_flag", "path_digit_run_flag",
];
/// v5 追加 K 组（report12）：脚本源 include / 可写目录 / 脚本 sink。仅追加不改位。
pub const K_V5_NAMES: [&str; 8] = [
    "src_param_url_flag", "src_param_script_ext_flag",
    "src_param_writable_dir_flag", "src_param_same_origin_flag",
    "src_param_js_scheme_flag", "src_param_url_r",
    "script_sink_flag", "script_sink_r",
];
/// v6 追加 L 组（正常 opaque token 误拦）：8 维。
pub const V6_NAMES: [&str; 8] = [
    "opaque_token_param_flag", "opaque_token_value_flag",
    "hex_token_value_flag", "jwt_value_flag",
    "opaque_token_only_flag", "attack_signal_excl_token_flag",
    "token_with_sqli_flag", "token_with_xss_cmd_trav_flag",
];

/// 现役特征维度（v3；数据面默认）。v4 升维产物在 staging/切换时用 `FEATURE_DIM_V4`。
pub const FEATURE_DIM: usize = 96;
/// v4 特征维度（112 = 96 + I 组 DOM-sink 8 + J 组路径形态 8）。
pub const FEATURE_DIM_V4: usize = 112;
/// v5 特征维度（120 = v4 + K 组脚本源/可写目录 8；report12）。
pub const FEATURE_DIM_V5: usize = 120;
/// v6 特征维度（128 = v5 + L 组 opaque token 上下文 8。
pub const FEATURE_DIM_V6: usize = 128;

#[derive(Debug, Clone, Default)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub query: String,
    pub body: String,
    pub cookie: String,
    pub ua: String,
    pub referer: String,
    pub headers: String,
}

impl Request {
    pub fn from_json(v: &Value) -> Self {
        let g = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
        Request {
            method: g("method"),
            path: g("path"),
            query: g("query"),
            body: g("body"),
            cookie: g("cookie"),
            ua: g("ua"),
            referer: g("referer"),
            headers: g("headers"),
        }
    }
}

fn count(hay: &str, needle: &str) -> usize {
    if needle.is_empty() {
        return 0;
    }
    hay.matches(needle).count()
}

fn count_any(hay: &str, needles: &[&str]) -> usize {
    needles.iter().map(|n| count(hay, n)).sum()
}

/// Python 语义的 Shannon 熵：按字符统计
fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let chars: Vec<char> = s.chars().collect();
    let n = chars.len() as f64;
    let mut order: Vec<char> = Vec::new();
    let mut counts: Vec<f64> = Vec::new();
    for &c in &chars {
        if let Some(i) = order.iter().position(|&x| x == c) {
            counts[i] += 1.0;
        } else {
            order.push(c);
            counts.push(1.0);
        }
    }
    let mut sum = 0.0;
    for c in counts {
        let p = c / n;
        sum += p * p.log2();
    }
    -sum
}

fn max_repeat_run(s: &str) -> usize {
    let mut best = 0usize;
    let mut run = 0usize;
    let mut prev = None;
    for c in s.chars() {
        if Some(c) == prev {
            run += 1;
        } else {
            run = 1;
            prev = Some(c);
        }
        if run > best {
            best = run;
        }
    }
    best
}

/// `s` 中只由 `chars` 组成的连续片段的最大长度
fn max_run_over(s: &str, chars: &str) -> usize {
    let mut best = 0usize;
    let mut run = 0usize;
    for c in s.chars() {
        if chars.contains(c) {
            run += 1;
            if run > best {
                best = run;
            }
        } else {
            run = 0;
        }
    }
    best
}

fn token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// 返回 (strong_hits, weak_hits)
fn cat_hits(
    low_all: &str,
    tok: &HashMap<String, usize>,
    strong_words: &[&str],
    weak_words: &[&str],
    strong_syms: &[&str],
    weak_syms: &[&str],
) -> (usize, usize) {
    let strong: usize = strong_words.iter().map(|w| tok.get(*w).copied().unwrap_or(0)).sum::<usize>()
        + count_any(low_all, strong_syms);
    let weak: usize = weak_words.iter().map(|w| tok.get(*w).copied().unwrap_or(0)).sum::<usize>()
        + count_any(low_all, weak_syms);
    (strong, weak)
}

/// 取出所有参数值：`k=v` 取 v；无 `=` 取空串
fn param_values(query: &str, body: &str) -> Vec<String> {
    let mut vals: Vec<String> = Vec::new();
    let mut take = |p: &str| {
        if p.is_empty() {
            return;
        }
        match p.split_once('=') {
            Some((_, v)) => vals.push(v.to_string()),
            None => vals.push(String::new()),
        }
    };
    if !query.is_empty() {
        for p in query.split('&') {
            take(p);
        }
    }
    if !body.is_empty() {
        for p in body.split(|c| c == '&' || c == '\n') {
            take(p);
        }
    }
    vals
}

fn has_or_1eq1_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"\bor\b\s*['"]?\d+['"]?\s*=\s*['"]?\d+"#).unwrap())
}

fn has_union_select_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"union\s+(all\s+)?select").unwrap())
}

/// `'a'=`-式「引号字面量 + 比较符」（对应 python LITERAL_CMP_RE）
fn literal_cmp_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"['"][A-Za-z0-9_]{1,64}['"]\s*[<>!=]{1,2}"#).unwrap())
}

/// SQL 形态 like/rlike/regexp：后跟引号或左括号（对应 python LIKE_RE）
fn like_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)\b(?:like|rlike|regexp)\b\s*['"(]"#).unwrap())
}

/// 布尔算术拼接 `) * (`（对应 python BOOL_ARITH_RE）
fn bool_arith_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"\)\s*[*+\-/]\s*\("#).unwrap())
}

/// `or <word> =`（对应 python HDR_OR_EQ_RE）
fn hdr_or_eq_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)\bor\b\s*['"]?\w+['"]?\s*="#).unwrap())
}

/// Cookie 是否"可疑"（report6 §5：良性会话 Cookie 不进特征，判定不随会话变化）
fn cookie_suspicious(c: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r##"(?i)['"]|--|#|/\*|\bor\b|\band\b|union|\|\||&&"##).unwrap())
        .is_match(c)
}

/// 按 `token_char` 切 token 并小写计数（hdr_strong_word 用）
fn token_counts_bag(hay: &str) -> HashMap<String, usize> {
    let mut tok: HashMap<String, usize> = HashMap::new();
    let mut buf = String::with_capacity(16);
    for c in hay.chars() {
        if token_char(c) {
            buf.push(c.to_ascii_lowercase());
        } else {
            if !buf.is_empty() {
                *tok.entry(std::mem::take(&mut buf)).or_insert(0) += 1;
            }
        }
    }
    if !buf.is_empty() {
        *tok.entry(buf).or_insert(0) += 1;
    }
    tok
}

fn title_case(w: &str) -> String {
    let mut c = w.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

// ---- v4 I 组 DOM-sink regex（与 python/features.py 语义一致）----
fn dom_uri_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)(?:javascript|data)\s*:[^&]{2,}"#).unwrap())
}

fn dom_eval_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(?:eval|new\s+Function)\s*\(|setAttribute\s*\(\s*(?:src|href)\s*,\s*(?:javascript|data)\s*:"#,
        )
        .unwrap()
    })
}

fn dom_attr_event_re() -> &'static Regex {
    // 对应 Python：['"]\s*on[a-z]+\s*=\s*['"]?[^'"]{2,}
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let p = r#"(?i)["']\s*on[a-z]+\s*=\s*["']?[^"']{2,}"#;
        Regex::new(p).unwrap()
    })
}

fn dom_frag_marker_re() -> &'static Regex {
    // 对应 Python DOM_FRAG_RE：# / %23 / %2523
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"#|%23|%2523"#).unwrap())
}

fn dom_frag_code_re() -> &'static Regex {
    // 对应 Python DOM_FRAG_CODE_RE（fragment 后随 < 标签 / onXxx= / javascript:）
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let p = r#"(?:#|%23|%2523)[^&\s]{0,120}<|(?:#|%23|%2523)[^&\s]{0,120}\bon[a-z]+\s*=|(?:#|%23|%2523)[^&\s]{0,120}javascript\s*:"#;
        Regex::new(p).unwrap()
    })
}

// ---- v4 J 组 路径形态 regex ----
fn path_sens_file_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let p = r#"(?i)(?:\.htpasswd|\.htaccess|\.env|\.git/config|\.git/HEAD|\.svn/entries
|phpinfo\.php|php\.ini|wp-login\.php|xmlrpc\.php|web\.config|boot\.ini
|\.bash_history|\.ssh|id_rsa|\.DS_Store|\.git-credentials)"#;
        Regex::new(p).unwrap()
    })
}

fn path_backslash_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?:^|/)\\[a-z]"#).unwrap())
}

fn path_enc_dot_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"%2e|%252e|%2f|%252f|%5c|%5c%5c"#).unwrap())
}

fn path_digit_run_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[0-9]{8,}").unwrap())
}

// ---- v5 K 组 脚本源/可写目录 regex（与 python/features.py 语义一致）----
// 边界用 `[?&;\s]`：K 组跑在 `raw_all = path?query body` 上，body 前有空格。
fn src_url_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:^|[?&;\s])[a-z0-9_.-]{1,32}=(?:(?:https?|ftp):)?//").unwrap()
    })
}

fn src_script_ext_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:^|[?&;\s])[a-z0-9_.-]{1,32}=[^\s&]*\.(?:js|mjs|jsx)\b").unwrap()
    })
}

fn src_writable_dir_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(concat!(
            r"(?i)(?:^|[?&;\s])[a-z0-9_.-]{1,32}=[^\s&]*",
            r"/(?:uploads?|uploaded|hackable(?:/uploads?)?|userfiles?|attachments?|tmp|temp|files?)/",
        ))
        .unwrap()
    })
}

fn src_same_origin_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(concat!(
            r"(?i)(?:^|[?&;\s])[a-z0-9_.-]{1,32}=(?:/|\.\./|//|",
            r"(?:https?|ftp)://(?:localhost|127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.))",
        ))
        .unwrap()
    })
}

fn src_js_scheme_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:^|[?&;\s])[a-z0-9_.-]{1,32}=(?:javascript|data|vbscript)\s*:")
            .unwrap()
    })
}

fn script_sink_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(concat!(
            r"(?i)document\s*\.\s*(?:title|cookie|domain|write|writeln|location)",
            r"|window\s*\[",
            r"|(?:location|top|self|parent)\s*=",
            r"|(?:fetch|sendBeacon|XMLHttpRequest|eval|atob)\s*\(",
        ))
        .unwrap()
    })
}

// ---- v6 L 组 opaque token 上下文（与 python/features.py 语义一致）----
fn hex_token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9a-fA-F]{32,64}$").unwrap())
}

fn uuid_token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
            .unwrap()
    })
}

fn jwt_token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$").unwrap()
    })
}

fn b64_token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9+/=_-]{20,}$").unwrap())
}

fn long_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9]{12,20}$").unwrap())
}

const TOKEN_PARAM_NAMES: &[&str] = &[
    "token", "access_token", "refresh_token", "id_token", "csrf", "_token",
    "authenticity_token", "hash", "nonce", "sig", "signature", "hmac",
    "digest", "etag", "sha", "sha1", "sha256", "checksum", "state", "code",
    "key", "api_key", "apikey", "client_secret", "request_id", "trace_id",
    "correlation_id", "session", "sid", "auth", "ticket", "otp", "captcha",
    "challenge", "verifier", "saml_request", "relay_state", "traceparent",
    "x_amz_signature", "x_amz_credential", "x_amz_security_token",
    "phpsessid", "jsessionid", "sessionid", "sessid", "connect_sid",
];
const TOKEN_PARAM_SUFFIXES: &[&str] = &[
    "_token", "_csrf", "_hash", "_nonce", "_sig", "_signature", "_hmac",
    "_digest", "_etag", "_checksum", "_secret", "_key", "_ticket",
    "_verifier", "_challenge", "_credential",
];

fn norm_param_name(name: &str) -> String {
    name.trim().to_lowercase().replace('-', "_")
}

fn is_tokenish_param(name: &str) -> bool {
    let n = norm_param_name(name);
    if n.is_empty() {
        return false;
    }
    TOKEN_PARAM_NAMES.contains(&n.as_str())
        || TOKEN_PARAM_SUFFIXES.iter().any(|s| n.ends_with(s))
}

fn strip_token_value(value: &str) -> &str {
    value.trim().trim_matches(|c| c == '"' || c == '\'')
}

fn is_opaque_value(value: &str, tokenish: bool) -> bool {
    let v = strip_token_value(value);
    if v.is_empty() {
        return false;
    }
    if hex_token_re().is_match(v) || uuid_token_re().is_match(v) || jwt_token_re().is_match(v) {
        return true;
    }
    tokenish && (b64_token_re().is_match(v) || long_id_re().is_match(v))
}

fn param_pairs(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for part in text.split(|c| c == '&' || c == '\n') {
        if part.is_empty() {
            continue;
        }
        match part.split_once('=') {
            Some((k, v)) => out.push((k.to_string(), v.to_string())),
            None => out.push((part.to_string(), String::new())),
        }
    }
    out
}

/// L 组：q/b 的 token 外文本强信号 + opaque token 上下文。
fn v6_features(dec: &str) -> [f64; 8] {
    let (url_part, body_part) = match dec.split_once(' ') {
        Some((a, b)) => (a, b),
        None => (dec, ""),
    };
    let query_part = match url_part.split_once('?') {
        Some((_p, q)) => q,
        None => "",
    };
    let qpairs = param_pairs(query_part);
    let bpairs = param_pairs(body_part);

    let mut pieces: Vec<String> = Vec::new();
    let mut tokenish_present = false;
    let mut opaque_value = false;
    let mut hex_value = false;
    let mut jwt_value = false;
    for (k, v) in qpairs.iter().chain(bpairs.iter()) {
        let tok_name = is_tokenish_param(k);
        let op = is_opaque_value(v, tok_name);
        if op {
            opaque_value = true;
            if tok_name {
                tokenish_present = true;
            }
            let sv = strip_token_value(v);
            if hex_token_re().is_match(sv) {
                hex_value = true;
            }
            if jwt_token_re().is_match(sv) {
                jwt_value = true;
            }
        }
        pieces.push(format!("{}={}", k, if op { "TOKEN" } else { v.as_str() }));
    }
    let nq = qpairs.len();
    let q_excl = pieces[..nq].join("&");
    let b_excl = pieces[nq..].join("&");
    // 只看 query/body 的 token 外文本；path 本身由 J 组/路径规则负责，
    // 不能因为接口名含 `javascript`（DVWA JS 模块）就误判为攻击上下文。
    let excl = format!("{q_excl} {b_excl}");
    let excl_low = excl.to_lowercase();
    let excl_tok = token_counts_bag(&excl_low);
    let (sql_s, _) = cat_hits(&excl_low, &excl_tok, SQL_STRONG_WORDS, &[], SQL_STRONG_SYMS, &[]);
    let (xss_s, _) = cat_hits(&excl_low, &excl_tok, XSS_STRONG_WORDS, &[], XSS_STRONG_SYMS, &[]);
    let (cmd_s, _) = cat_hits(&excl_low, &excl_tok, CMD_STRONG_WORDS, &[], CMD_STRONG_SYMS, &[]);
    let (trv_s, _) = cat_hits(&excl_low, &excl_tok, TRAV_STRONG_WORDS, &[], TRAV_STRONG_SYMS, &[]);
    let attack = (sql_s + xss_s + cmd_s + trv_s) > 0;
    [
        tokenish_present as i32 as f64,
        opaque_value as i32 as f64,
        hex_value as i32 as f64,
        jwt_value as i32 as f64,
        (tokenish_present && !attack) as i32 as f64,
        attack as i32 as f64,
        (tokenish_present && sql_s > 0) as i32 as f64,
        (tokenish_present && (xss_s > 0 || cmd_s > 0 || trv_s > 0)) as i32 as f64,
    ]
}

/// 路径是否以危险/敏感扩展结尾（path_ext_susp_flag）
fn path_susp_ext(path: &str) -> bool {
    let pl = path.to_lowercase();
    PATH_SUSP_EXT.iter().any(|e| pl.ends_with(e))
}

/// 抽取特征（现役 v3：96 维；v4/v5/v6 请用 `extract_v4` / `extract_v5` / `extract_v6`）。
pub fn extract(req: &Request) -> Vec<f32> {
    extract_impl(req, false, false, false)
}

/// 抽取特征（v4：112 维 = v3 的 96 维 + I 组 DOM-sink 8 + J 组路径形态 8）。
pub fn extract_v4(req: &Request) -> Vec<f32> {
    extract_impl(req, true, false, false)
}

/// 抽取特征（v5：120 维 = v4 + K 组脚本源/可写目录 8；report12）。
pub fn extract_v5(req: &Request) -> Vec<f32> {
    extract_impl(req, true, true, false)
}

/// 抽取特征（v6：128 维 = v5 + L 组 opaque token 上下文 8）。
pub fn extract_v6(req: &Request) -> Vec<f32> {
    extract_impl(req, true, true, true)
}

fn extract_impl(req: &Request, v4: bool, v5: bool, v6: bool) -> Vec<f32> {
    let method = {
        let m = if req.method.is_empty() { "GET" } else { &req.method };
        m.to_uppercase()
    };
    let path = req.path.as_str();
    let query = req.query.as_str();
    let body = req.body.as_str();

    let url = if query.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{query}")
    };
    let raw_all = format!("{url} {body}");
    let low_all = raw_all.to_lowercase();

    // -- num_params --
    let mut params = 0usize;
    if !query.is_empty() {
        params += query.split('&').filter(|p| !p.is_empty()).count().max(1);
    }
    if !body.is_empty() {
        params += body
            .split(|c| c == '&' || c == '\n')
            .filter(|p| !p.is_empty())
            .count()
            .max(1);
    }

    // -- token 统计 --
    let mut tok: HashMap<String, usize> = HashMap::new();
    let mut n_tok = 0usize;
    let mut sum_tok_len = 0usize;
    let mut max_tok_len = 0usize;
    let mut cur = 0usize;
    let flush = |cur: &mut usize, tok: &mut HashMap<String, usize>,
                     n_tok: &mut usize, sum: &mut usize, mx: &mut usize, buf: &str| {
        if *cur > 0 {
            *n_tok += 1;
            *sum += *cur;
            if *cur > *mx {
                *mx = *cur;
            }
            *tok.entry(buf.to_lowercase()).or_insert(0) += 1;
            *cur = 0;
        }
    };
    let mut buf = String::new();
    for c in raw_all.chars() {
        if token_char(c) {
            cur += 1;
            buf.push(c);
        } else {
            flush(&mut cur, &mut tok, &mut n_tok, &mut sum_tok_len, &mut max_tok_len, &buf);
            buf.clear();
        }
    }
    flush(&mut cur, &mut tok, &mut n_tok, &mut sum_tok_len, &mut max_tok_len, &buf);

    let avg_tok = if n_tok > 0 {
        sum_tok_len as f64 / n_tok as f64
    } else {
        0.0
    };
    let tok_den = if n_tok > 0 { n_tok } else { 1 };

    let total = {
        let l = raw_all.chars().count();
        if l == 0 { 1 } else { l }
    } as f64;

    // -- 关键词命中 --
    let (sql_s, sql_w) = cat_hits(&low_all, &tok, SQL_STRONG_WORDS, SQL_WEAK_WORDS,
                                  SQL_STRONG_SYMS, SQL_WEAK_SYMS);
    let (xss_s, xss_w) = cat_hits(&low_all, &tok, XSS_STRONG_WORDS, XSS_WEAK_WORDS,
                                  XSS_STRONG_SYMS, XSS_WEAK_SYMS);
    let (cmd_s, cmd_w) = cat_hits(&low_all, &tok, CMD_STRONG_WORDS, CMD_WEAK_WORDS,
                                  CMD_STRONG_SYMS, CMD_WEAK_SYMS);
    let (trv_s, trv_w) = cat_hits(&low_all, &tok, TRAV_STRONG_WORDS, TRAV_WEAK_WORDS,
                                  TRAV_STRONG_SYMS, TRAV_WEAK_SYMS);

    // -- 参数值统计 --
    let vals = param_values(query, body);
    let n_val = vals.len();
    let mut val_total = 0usize;
    let mut val_max = 0usize;
    let mut val_spec = 0usize;
    for v in &vals {
        val_total += v.chars().count();
        val_max = val_max.max(v.chars().count());
        val_spec += v.chars().filter(|c| VALUE_SPECIAL.contains(*c)).count();
    }

    // -- 语法结构 --
    let n_single = count(&raw_all, "'");
    let n_double = count(&raw_all, "\"");
    let n_lparen = count(&raw_all, "(");
    let n_rparen = count(&raw_all, ")");

    let digit = raw_all.chars().filter(|c| c.is_ascii_digit()).count() as f64;
    let alpha = raw_all.chars().filter(|c| c.is_ascii_alphabetic()).count() as f64;
    let upper = raw_all.chars().filter(|c| c.is_ascii_uppercase()).count() as f64;
    let nonalnum = raw_all
        .chars()
        .filter(|c| !c.is_ascii_alphanumeric() && !c.is_ascii_whitespace())
        .count() as f64;

    let is_json = (body.trim_start().starts_with('{') || body.trim_start().starts_with('['))
        as i32 as f64;
    let is_form = (body.contains('=') && is_json == 0.0) as i32 as f64;

    let random_case_sql = ["select", "union", "from", "where"]
        .iter()
        .any(|kw| {
            url.contains(kw) && url.contains(&kw.to_uppercase()) && !url.contains(&title_case(kw))
        }) as i32 as f64;

    let has_or = has_or_1eq1_re().is_match(&low_all) as i32 as f64;
    let has_comment = (low_all.contains("--") || low_all.contains("/*")) as i32 as f64;
    let has_union = has_union_select_re().is_match(&low_all) as i32 as f64;

    let path_depth = path.matches('/').count();
    let seg = path.rsplitn(2, '/').next().unwrap_or("");
    let ext_len = if seg.contains('.') {
        seg.rsplitn(2, '.').next().unwrap_or("").chars().count()
    } else {
        0
    };

    let mut f: Vec<f32> = Vec::with_capacity(if v6 {
        FEATURE_DIM_V6
    } else if v5 {
        FEATURE_DIM_V5
    } else if v4 {
        FEATURE_DIM_V4
    } else {
        FEATURE_DIM
    });
    macro_rules! push {
        ($v:expr) => {
            f.push(($v) as f32)
        };
    }

    // A 请求形态（11）
    let method_id = METHODS
        .iter()
        .position(|m| *m == method)
        .map(|i| i as f64)
        .unwrap_or(-1.0);
    push!(method_id);
    push!(path_depth);
    push!(ext_len);
    push!(params);
    push!((!query.is_empty()) as i32);
    push!((!body.is_empty()) as i32);
    push!(is_form);
    push!(is_json);
    push!((url.chars().count() as f64).ln_1p());
    push!((query.chars().count() as f64).ln_1p());
    push!((body.chars().count() as f64).ln_1p());

    // B 组成 / 熵（11）
    push!(shannon_entropy(&raw_all));
    push!(digit / total);
    push!(alpha / total);
    push!(upper / total);
    push!(nonalnum / total);
    push!(count(&raw_all, "%") as f64 / total);
    push!(max_repeat_run(&raw_all));
    push!(n_tok);
    push!((n_tok as f64).ln_1p());
    push!(avg_tok);
    push!(max_tok_len);

    // C 关键词（16）
    for (s, w) in [(sql_s, sql_w), (xss_s, xss_w), (cmd_s, cmd_w), (trv_s, trv_w)] {
        push!((s > 0) as i32);
        push!((s as f64).ln_1p());
        push!(s as f64 / tok_den as f64);
        push!(w as f64 / tok_den as f64);
    }

    // D 攻击模式（4）
    push!(has_or);
    push!(has_comment);
    push!(has_union);
    push!(random_case_sql);

    // E 结构 / 语法（8）
    push!((n_single as i64 - n_double as i64).unsigned_abs() as f64 / total);
    push!((n_lparen as i64 - n_rparen as i64).unsigned_abs() as f64 / total);
    push!(max_run_over(&raw_all, DELIM_CHARS));
    push!(count(&raw_all, "%25") as f64 / total);
    push!((low_all.contains("0x") || low_all.contains("\\x")) as i32);
    push!(if n_val > 0 { (val_total as f64 / n_val as f64).ln_1p() } else { 0.0 });
    push!((val_max as f64).ln_1p());
    push!(if val_total > 0 { val_spec as f64 / val_total as f64 } else { 0.0 });

    // F 特殊字符占比（30）
    for (c, _name) in SPECIAL_CHARS.iter() {
        let s = c.to_string();
        push!(count(&raw_all, &s) as f64 / total);
    }

    // G 参数值域结构（8，v3）——与 python/features.py 的 `transform()` v3 分支逐位一致
    let val_quote_odd = vals.iter().any(|v| v.matches('\'').count() % 2 == 1);
    let val_alt_or = vals.iter().any(|v| v.contains("||") || v.contains("&&"));
    let lit_cmp = vals.iter().map(|v| literal_cmp_re().find_iter(v).count()).sum::<usize>();
    let like_hits =
        vals.iter().map(|v| like_re().find_iter(v).count()).sum::<usize>();
    let mut kw_in_set = 0usize;
    for v in &vals {
        let mut buf = String::with_capacity(16);
        for c in v.chars() {
            if token_char(c) {
                buf.push(c.to_ascii_lowercase());
            } else {
                if !buf.is_empty() && SQL_ALT_VALUE_WORDS.contains(&buf.as_str()) {
                    kw_in_set += 1;
                }
                buf.clear();
            }
        }
        if !buf.is_empty() && SQL_ALT_VALUE_WORDS.contains(&buf.as_str()) {
            kw_in_set += 1;
        }
    }
    let bool_arith = bool_arith_re().is_match(&raw_all);
    let val_cmp = vals
        .iter()
        .map(|v| v.chars().filter(|c| VALUE_CMP_CHARS.contains(*c)).count())
        .sum::<usize>();
    let val_paren = vals
        .iter()
        .map(|v| v.chars().filter(|c| *c == '(' || *c == ')').count())
        .sum::<usize>();

    push!(val_quote_odd as i32);
    push!(val_alt_or as i32);
    push!(if val_total > 0 { lit_cmp as f64 / val_total as f64 } else { 0.0 });
    push!(if val_total > 0 { like_hits as f64 / val_total as f64 } else { 0.0 });
    push!(if val_total > 0 { kw_in_set as f64 / val_total as f64 } else { 0.0 });
    push!(bool_arith as i32);
    push!(if val_total > 0 { val_cmp as f64 / val_total as f64 } else { 0.0 });
    push!(if val_total > 0 { val_paren as f64 / val_total as f64 } else { 0.0 });

    // H 头部注入面（8，v3/Phase B）——对应 python/features.py 的 H 分支，逐位一致
    // UA 不进特征（UA 无关）；良性会话 Cookie 也不进特征（report6 §5 会话无关），
    // 仅可疑 Cookie（含注入标记）保留。
    let cookie = if cookie_suspicious(&req.cookie) {
        req.cookie.clone()
    } else {
        String::new()
    };
    let hdr = format!("{} {} {}", cookie, req.referer, req.headers);
    let hdr_low = hdr.to_lowercase();
    let hdr_toks = token_counts_bag(&hdr_low);
    let (hdr_s, _hw) = cat_hits(&hdr_low, &hdr_toks, SQL_STRONG_WORDS, &[], SQL_STRONG_SYMS, &[]);
    let hdr_quote_odd = count(&hdr, "'") % 2 == 1;
    let hdr_alt_or = hdr.contains("||") || hdr.contains("&&");
    let hdr_literal = literal_cmp_re().find_iter(&hdr).count();
    let hdr_like = like_re().find_iter(&hdr).count();
    let hdr_marker = hdr_alt_or
        || hdr_or_eq_re().is_match(&hdr_low)
        || literal_cmp_re().is_match(&hdr)
        || like_re().is_match(&hdr)
        || hdr_low.contains("--")
        || hdr_low.contains("/*")
        || hdr_s > 0;
    let hdr_special = hdr.chars().filter(|c| HDR_SPECIAL.contains(*c)).count();
    let hdr_len = hdr.chars().count() as f64;
    let hdn = if hdr_len > 0.0 { hdr_len } else { 0.0 };
    push!(hdr_marker as i32);
    push!(hdr_quote_odd as i32);
    push!(hdr_alt_or as i32);
    push!(if hdn > 0.0 { hdr_literal as f64 / hdn } else { 0.0 });
    push!(if hdn > 0.0 { hdr_like as f64 / hdn } else { 0.0 });
    push!(if hdn > 0.0 { hdr_s as f64 / hdn } else { 0.0 });
    push!(if hdn > 0.0 { hdr_special as f64 / hdn } else { 0.0 });
    push!(hdr_len.ln_1p());

    if v4 {
        // ---- I 组 DOM-sink（v4；report10）----
        // Python 侧：dom_low = " ".join(vals).lower() + " " + low_all
        let dom_low = format!("{} {}", vals.join(" ").to_lowercase(), low_all);
        let dom_write: usize = DOM_WRITE_KEYS
            .iter()
            .map(|k| count(&dom_low, k))
            .sum();
        let dom_read: usize = DOM_READ_KEYS
            .iter()
            .map(|k| count(&dom_low, k))
            .sum();
        let dom_cookie = count(&dom_low, "document.cookie");
        let dom_uri = dom_uri_re().find_iter(&dom_low).count();
        let dom_eval = dom_eval_re().find_iter(&dom_low).count();
        let dom_attr: usize = vals
            .iter()
            .map(|v| dom_attr_event_re().find_iter(v).count())
            .sum();
        let dom_frag_marker = dom_frag_marker_re().find_iter(&dom_low).count();
        let dom_frag_code = dom_frag_code_re().find_iter(&dom_low).count();
        let dom_den = dom_low.chars().count().max(1) as f64;
        push!((dom_write > 0) as i32);
        push!((dom_read > 0) as i32);
        push!(dom_cookie as f64 / dom_den);
        push!((dom_eval > 0) as i32);
        push!(dom_attr as f64 / dom_den);
        push!(dom_uri as f64 / dom_den);
        push!(((dom_write > 0) && (dom_read > 0 || dom_cookie > 0)) as i32);
        push!(((dom_frag_marker > 0) && (dom_frag_code > 0)) as i32);

        // ---- J 组 路径形态（v4；待办清单 ⑤）----
        let path_depth_v4 = path.matches('/').count() as f64;
        push!(path_sens_file_re().is_match(path) as i32);
        push!(shannon_entropy(path));
        let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        push!(if segs.is_empty() {
            0.0
        } else {
            segs.iter().map(|s| s.chars().count() as f64).sum::<f64>()
                / segs.len() as f64
        });
        push!((path_depth_v4 >= 6.0) as i32);
        push!(path_backslash_re().is_match(path) as i32);
        push!(if path.is_empty() {
            0.0
        } else {
            path_enc_dot_re().find_iter(path).count() as f64 / path.chars().count() as f64
        });
        push!(path_susp_ext(path) as i32);
        push!(path_digit_run_re().is_match(path) as i32);
    }

    if v5 {
        // ---- K 组 脚本源/可写目录（v5；report12）----
        // Python 侧：dec = unquote_plus(raw_all)；K 组在解码后文本上计算。
        let dec = crate::decode::unquote_plus(&raw_all);
        let n_url = src_url_re().find_iter(&dec).count();
        let n_script = src_script_ext_re().find_iter(&dec).count();
        let n_writable = src_writable_dir_re().find_iter(&dec).count();
        let n_same_origin = src_same_origin_re().find_iter(&dec).count();
        let n_js_scheme = src_js_scheme_re().find_iter(&dec).count();
        let n_sink = script_sink_re().find_iter(&dec).count();
        let den_params = if params > 0 { params } else { 1 } as f64;
        let den_dec = dec.chars().count().max(1) as f64;
        push!((n_url > 0) as i32);
        push!((n_script > 0) as i32);
        push!((n_writable > 0) as i32);
        push!((n_same_origin > 0) as i32);
        push!((n_js_scheme > 0) as i32);
        push!(n_url as f64 / den_params);
        push!((n_sink > 0) as i32);
        push!(n_sink as f64 / den_dec);
    }

    if v6 {
        // ---- L 组 opaque token 上下文（v6）----
        let dec = crate::decode::unquote_plus(&raw_all);
        for x in v6_features(&dec) {
            push!(x);
        }
    }

    debug_assert_eq!(
        f.len(),
        if v6 {
            FEATURE_DIM_V6
        } else if v5 {
            FEATURE_DIM_V5
        } else if v4 {
            FEATURE_DIM_V4
        } else {
            FEATURE_DIM
        }
    );
    f
}
