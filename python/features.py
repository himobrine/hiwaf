"""结构化特征通道 v2（PRD 5.3，通道一）。

v2 相对 v1 的修复，对应 `REALDATA_EVALUATION.md` §4 定位出的根因：

1. **词边界匹配**：关键词由「子串计数」改为「整 token 匹配」（符号类才子串匹配）。
   v1 中 `SQL_KEYWORDS` 含裸 `"or"/"and"`、`CMD_KEYWORDS` 含 `"id"/"sh"/"ls"`，
   导致正常英文（for / nor / guide / should / false）被大量命中。
2. **长度无关化**：关键词分数**按 token 数归一化**（`*_r`），并额外给出
   长度无关的 `*_present` 布尔与 `log1p(count)`，消除 v1「文本越长越像攻击」的伪相关。
3. **特殊字符占比化**：v1 的 `sc_*` 是原始计数（Top 特征重要性 0.32 的 `sc_8`
   属过拟合），v2 全部改为**占比**。
4. **新增参数值维度**：payload 位于参数**值**中，单独统计值的长度/特殊字符密度。
5. **新增语法结构特征**：引号/括号失衡、分隔符连跑、二次编码、转义、注释。

设计约束：必须能被 `rust/src/features.rs` 逐位复现，因此只用整数计数 +
初等浮点运算（`log1p`/`log2`），不引入第三方库。

特征布局（v2：80 维）：
  A 请求形态 11  B 组成/熵 11  C 关键词 16  D 攻击模式 4  E 结构/语法 8  F 特殊字符占比 30
  v3 追加（report 修复，仅追加不改位）：
  G 参数值域结构 8 —— val_quote_odd_flag / sql_alt_or_flag / str_literal_cmp_r /
  sql_like_regexp_r / sql_kw_in_set_r / bool_arith_flag / val_compare_r / paren_in_val_r
  H 头部注入面 8 —— hdr_sqli_marker_flag / hdr_quote_odd_flag / hdr_alt_or_flag /
  hdr_literal_cmp_r / hdr_like_regexp_r / hdr_strong_word_r / hdr_special_r / hdr_log_len
  v4 追加（report10 修复，仅追加不改位；`FeatureExtractor(version="v4")`）：
  I 组 DOM-sink 8 —— dom_write_flag / dom_location_fn_flag / dom_cookie_r /
  dom_eval_fn_flag / dom_attr_event_r / dom_uri_js_r / dom_sink_mix_flag / dom_frag_marker_flag
  J 组路径形态 8 —— path_sens_suffix_flag / path_entropy / path_seg_avg / path_deep_flag /
  path_backslash_flag / path_encoded_dot_r / path_ext_susp_flag / path_digit_run_flag
  v5 追加（report12 修复，仅追加不改位；`FeatureExtractor(version="v5")`）：
  K 组脚本源/上传目录 8 —— src_param_url_flag / src_param_script_ext_flag /
  src_param_writable_dir_flag / src_param_same_origin_flag / src_param_js_scheme_flag /
  src_param_url_r / script_sink_flag / script_sink_r
  （K 组在 URL 解码后文本上计算；Python 用 urllib.parse.unquote_plus，
  与 Rust `decode::unquote_plus` 逐字节等价。）
"""
from __future__ import annotations

import math
import re
from collections import Counter
from typing import Dict, List, Tuple
from urllib.parse import unquote_plus

METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]

# ---------------------------------------------------------------------------
# 关键词词典（v2）
#   STRONG：单独出现即高度可疑（select / union / whoami / ../ ...）
#   WEAK  ：需要与其它信号组合才有意义（or / and / id / img ...）
#   _WORDS：按**整个 token**匹配（词边界，大小写不敏感）
#   _SYMS ：按**子串**匹配（符号序列无法分词）
# ---------------------------------------------------------------------------
SQL_STRONG_WORDS = [
    "select", "union", "insert", "update", "delete", "drop", "information_schema",
    "concat", "benchmark", "sleep", "declare", "load_file", "outfile", "having",
    "extractvalue", "updatexml", "waitfor", "exec",
]
SQL_WEAK_WORDS = ["from", "where", "or", "and", "char", "null", "cast"]
SQL_STRONG_SYMS = ["/*", "--", "0x"]
SQL_WEAK_SYMS: List[str] = []

XSS_STRONG_WORDS = [
    "script", "javascript", "onerror", "onload", "onclick", "onmouseover",
    "onfocus", "onmouseout", "alert", "prompt", "confirm", "iframe",
]
XSS_WEAK_WORDS = ["img", "svg", "body", "input", "style", "src", "href"]
XSS_STRONG_SYMS = ["<script", "javascript:", "onerror=", "onload=", "document.cookie",
                   "%3cscript", "<img", "<svg"]
XSS_WEAK_SYMS = ["<", ">", "%3c", "%3e"]

CMD_STRONG_WORDS = [
    "whoami", "powershell", "netcat", "passthru", "popen", "shell_exec",
    "wget", "curl", "chmod", "bash",
]
CMD_WEAK_WORDS = ["cat", "ls", "id", "sh", "cmd", "ping", "kill", "echo",
                  "dir", "type", "passwd", "rm"]
CMD_STRONG_SYMS = ["$(", "`", "&&", "||", "/bin/", "/etc/passwd", "cmd.exe"]
CMD_WEAK_SYMS = ["|", ";"]

TRAV_STRONG_SYMS = ["../", "..\\", "....//", "%2e%2e", "..%2f", "..%5c",
                    "/etc/passwd", "boot.ini", "win.ini", "/proc/self"]
TRAV_WEAK_SYMS = ["%2f", "%5c"]
TRAV_STRONG_WORDS: List[str] = []
TRAV_WEAK_WORDS: List[str] = []

# 特殊字符占比（30 个，去掉 v1 中重复的反斜杠）
SPECIAL_CHARS: List[Tuple[str, str]] = [
    ("'", "quote"), ('"', "dquote"), ('`', "backtick"), ('<', "lt"), ('>', "gt"),
    ('(', "lparen"), (')', "rparen"), ('{', "lbrace"), ('}', "rbrace"),
    ('[', "lbracket"), (']', "rbracket"), (';', "semicolon"), (',', "comma"),
    ('=', "eq"), ('%', "percent"), ('&', "amp"), ('/', "slash"), ('\\', "backslash"),
    ('.', "dot"), (':', "colon"), ('-', "hyphen"), ('+', "plus"), ('*', "star"),
    ('!', "bang"), ('#', "hash"), ('$', "dollar"), ('|', "pipe"), ('@', "at"),
    ('~', "tilde"), ('^', "caret"),
]

# 参数值里被视为「结构性」的字符（用于 val_special_r）
VALUE_SPECIAL = "'\"<>=;(){}[]|&%"

# 分隔符连跑（注入语句常见 `;;`、`||`、`,,`）
DELIM_CHARS = ";|&,"

_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+")


# ---------------------------------------------------------------------------
# 基础工具
# ---------------------------------------------------------------------------
def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def max_repeat_run(s: str) -> int:
    best = run = 0
    prev = None
    for ch in s:
        if ch == prev:
            run += 1
        else:
            run = 1
            prev = ch
        best = max(best, run)
    return best


def max_run_over(s: str, chars: str) -> int:
    """`s` 中只由 `chars` 组成的连续片段的最大长度。"""
    best = run = 0
    for ch in s:
        if ch in chars:
            run += 1
            best = max(best, run)
        else:
            run = 0
    return best


def _count_any(hay: str, needles: List[str]) -> int:
    return sum(hay.count(n) for n in needles)


def _cat_hits(low_all: str, tok: Counter, strong_words: List[str],
              weak_words: List[str], strong_syms: List[str],
              weak_syms: List[str]) -> Tuple[int, int]:
    """返回 (strong_hits, weak_hits)：词用 token 计数，符号用子串计数。"""
    strong = sum(tok.get(w, 0) for w in strong_words) + _count_any(low_all, strong_syms)
    weak = sum(tok.get(w, 0) for w in weak_words) + _count_any(low_all, weak_syms)
    return strong, weak


def _param_values(query: str, body: str) -> List[str]:
    """取出所有参数**值**（`k=v` 取 v；无 `=` 取空串）。"""
    vals: List[str] = []
    if query:
        for p in query.split("&"):
            if not p:
                continue
            vals.append(p.split("=", 1)[1] if "=" in p else "")
    if body:
        for p in re.split(r"[&\n]", body):
            if not p:
                continue
            vals.append(p.split("=", 1)[1] if "=" in p else "")
    return vals


# ---------------------------------------------------------------------------
# 参数值域内 SQLi 绕过原语相关的关键词（v3 G 组；整 token 匹配，值内统计）
SQL_ALT_VALUE_WORDS = ["in", "between", "not", "exists"]
# v3 追加的 G 组特征名（顺序即 Rust push! 顺序，must be bit-exact）
G_V3_NAMES = [
    "val_quote_odd_flag", "sql_alt_or_flag", "str_literal_cmp_r",
    "sql_like_regexp_r", "sql_kw_in_set_r", "bool_arith_flag",
    "val_compare_r", "paren_in_val_r",
]
# v3 追加的 H 组特征名（头部注入面，Phase B）
H_V3_NAMES = [
    "hdr_sqli_marker_flag", "hdr_quote_odd_flag", "hdr_alt_or_flag",
    "hdr_literal_cmp_r", "hdr_like_regexp_r", "hdr_strong_word_r",
    "hdr_special_r", "hdr_log_len",
]

# ---------------------------------------------------------------------------
# v4 追加特征（report10 修复；仅追加不改位，v2/v3 偏移保持）：I 组 DOM-sink 8 维 +
# J 组路径形态 8 维。
#
# I 组（DOM-sink，服务器可见的 DOM XSS 投递面）：DOM 写/读 sink 在参数值或请求
# 文本里的出现，捕获 report10 里"非 fragment 通道"的 DOM XSS 家族（fragment 本身
# 不跨网络层，由响应侧 CSP/Cookie 硬化兜底，模型管不到）。
# J 组（路径形态）：路径级判别力（敏感后缀 / 熵 / 段统计 / 反斜杠穿越 / 编码点 /
# 危险扩展 / 数字长段），补"特征体系只围绕参数关键词"（待办清单 ⑤）的盲区。
I_V4_NAMES = [
    "dom_write_flag", "dom_location_fn_flag", "dom_cookie_r",
    "dom_eval_fn_flag", "dom_attr_event_r", "dom_uri_js_r",
    "dom_sink_mix_flag", "dom_frag_marker_flag",
]
J_V4_NAMES = [
    "path_sens_suffix_flag", "path_entropy", "path_seg_avg",
    "path_deep_flag", "path_backslash_flag", "path_encoded_dot_r",
    "path_ext_susp_flag", "path_digit_run_flag",
]
# v5 追加 K 组（report12：脚本源 include / 可写目录 / 脚本 sink）——仅追加不改位。
K_V5_NAMES = [
    "src_param_url_flag", "src_param_script_ext_flag",
    "src_param_writable_dir_flag", "src_param_same_origin_flag",
    "src_param_js_scheme_flag", "src_param_url_r",
    "script_sink_flag", "script_sink_r",
]
# v6 追加 L 组（正常 opaque token 误拦：hex/UUID/JWT/base64 上下文）——仅追加不改位。
V6_NAMES = [
    "opaque_token_param_flag", "opaque_token_value_flag",
    "hex_token_value_flag", "jwt_value_flag",
    "opaque_token_only_flag", "attack_signal_excl_token_flag",
    "token_with_sqli_flag", "token_with_xss_cmd_trav_flag",
]

# 形如 `'a'=` 的「引号字面量 + 比较符」（捕捉 `'a'='a` / `'x'<` 式字符串比较）
LITERAL_CMP_RE = re.compile(r"['\"][A-Za-z0-9_]{1,64}['\"]\s*[<>!=]{1,2}")
# SQL 形态的 like / rlike / regexp：必须后跟引号或左括号，避免命中英文 like
LIKE_RE = re.compile(r"(?i)\b(?:like|rlike|regexp)\b\s*['\"(]")
# 布尔算术拼接：`) * (`
BOOL_ARITH_RE = re.compile(r"\)\s*[*+\-/]\s*\(")
# 值内比较运算符集合（val_compare_r）
VALUE_CMP_CHARS = "=<>!"

# 头部注入面（Cookie/Referer/XFF 等）的判定原语 —— Phase B
# ⚠️ UA 不参与模型特征（report3：判定必须对 UA 恒不变）；UA 携带的攻击由
# 确定性规则（scope=ua）兜底，不再作为 AI 输入。
H_HEADER_KEYS = ("cookie", "referer", "headers")   # 训练/请求行中可选字段

# report6 §5：良性会话 Cookie（如 PHPSESSID=abc123）不进模型特征，否则同一文件
# 的访问判定会随"是否带登录 Cookie"变化。只有"可疑 Cookie"（含注入标记）才入特征。
COOKIE_SUS_RE = re.compile(r"['\"]|--|#|/\*|\bor\b|\band\b|union|\|\||&&", re.IGNORECASE)
HDR_OR_EQ_RE = re.compile(r"\bor\b\s*['\"]?\w+['\"]?\s*=", re.IGNORECASE)
HDR_SPECIAL = "'\";()=<>!%"

# ---------------------------------------------------------------------------
# v4 I 组：DOM-sink（服务器可见的 DOM XSS 投递面）——值与合并文本里匹配
# ---------------------------------------------------------------------------
# 参数/请求文本里的"写 sink"：对 DOM 内容做注入的入口
DOM_WRITE_KEYS = ("document.write", "document.writeln", "innerhtml=",
                  "innerhtml(", "outerhtml=", "outerhtml(", "insertadjacenthtml")
# "读 sink"：DOM XSS 通常先读 URL/user 输入再写
DOM_READ_KEYS = ("location.hash", "location.href", "location.search",
                 "location.assign", "location.replace", "window.location")
# "cookie/exfiltration sink"：读取 document.cookie（会话劫持的必经点）
DOM_COOKIE_KEYS = ("document.cookie",)
# URI 型载荷（javascript:/data: 直写进事件或 src）
DOM_URI_RE = re.compile(r"(?:javascript|data)\s*:[^&]{2,}", re.IGNORECASE)
# eval 型动态执行
DOM_EVAL_RE = re.compile(r"\b(?:eval|new\s+Function)\s*\(|setAttribute\s*\(\s*(?:src|href)\s*,\s*(?:javascript|data)\s*:",
                         re.IGNORECASE)
# 属性注入：`' onmouseover=` / `" onfocus=`
DOM_ATTR_EVENT_RE = re.compile(r"""['"]\s*on[a-z]+\s*=\s*['"]?[^'"]{2,}""", re.IGNORECASE)
# fragment 标记：`#` 或编码 `%23` 或 `%2523`（浏览器会剥 fragment，非浏览器客户端可见投递面）
DOM_FRAG_RE = re.compile(r"#|%23|%2523", re.IGNORECASE)
# fragment 后随代码片段时才构成投递（`#<script` / `#' on...` / `#javascript:`）
DOM_FRAG_CODE_RE = re.compile(
    r"(?:(?:#|%23|%2523)[^&\s]{0,120}<)|"
    r"(?:(?:#|%23|%2523)[^&\s]{0,120}\bon[a-z]+\s*=)|"
    r"(?:(?:#|%23|%2523)[^&\s]{0,120}javascript\s*:)", re.IGNORECASE)

# ---------------------------------------------------------------------------
# v4 J 组：路径形态 —— 补"特征体系只围绕参数关键词"（待办清单 ⑤）的盲区
# ---------------------------------------------------------------------------
# 已知敏感路径后缀/文件（探测与利用常见目标）
PATH_SENS_FILE_RE = re.compile(
    r"(?i)(?:\.htpasswd|\.htaccess|\.env|\.git/config|\.git/HEAD|\.svn/entries"
    r"|phpinfo\.php|php\.ini|wp-login\.php|xmlrpc\.php|web\.config|boot\.ini"
    r"|\.bash_history|\.ssh|id_rsa|\.DS_Store|\.git-credentials)")
# 反斜杠开头 = Windows 绝对路径型穿越（report8：`\phpStudy/...`）
PATH_BACKSLASH_RE = re.compile(r"(?:^|/)\\[a-z]")
# 路径内的编码穿越符（`%2f`/`%5c`/`%2e`/`%252e`），与 decode 后的 `..` 呼应
PATH_ENC_DOT_RE = re.compile(r"%2e|%252e|%2f|%252f|%5c|%5c%5c", re.IGNORECASE)
# 备份/源码/危险扩展（探测排点常见）
PATH_SUSP_EXT = (".bak", ".old", ".sql", ".zip", ".tar", ".gz", ".inc",
                 ".phps", ".swp", ".orig", ".dist", ".log")

# ---------------------------------------------------------------------------
# v5 K 组：脚本源（include/src/url...）与可写目录（report12）
# 在 unquote_plus(raw_all) 后的文本上匹配；Rust 侧用同一组正则 + 同一解码实现。
# ---------------------------------------------------------------------------
# 参数值像 URL（绝对/协议相对）
SRC_URL_RE = re.compile(r"(?i)(?:^|[?&;\s])[a-z0-9_.-]{1,32}=(?:(?:https?|ftp):)?//")
# 参数值以脚本扩展名结尾（\b 避免 .json/.jpg 误命中）
SRC_SCRIPT_EXT_RE = re.compile(
    r"(?i)(?:^|[?&;\s])[a-z0-9_.-]{1,32}=[^\s&]*\.(?:js|mjs|jsx)\b")
# 参数值落在可写/上传目录
SRC_WRITABLE_DIR_RE = re.compile(
    r"(?i)(?:^|[?&;\s])[a-z0-9_.-]{1,32}=[^\s&]*"
    r"/(?:uploads?|uploaded|hackable(?:/uploads?)?|userfiles?|attachments?|tmp|temp|files?)/")
# 同源形态：相对路径 / ../ / 协议相对 // / localhost 或内网 IP
SRC_SAME_ORIGIN_RE = re.compile(
    r"(?i)(?:^|[?&;\s])[a-z0-9_.-]{1,32}=(?:/|\.\./|//|"
    r"(?:https?|ftp)://(?:localhost|127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.))")
# javascript:/data:/vbscript: 型参数值
SRC_JS_SCHEME_RE = re.compile(
    r"(?i)(?:^|[?&;\s])[a-z0-9_.-]{1,32}=(?:javascript|data|vbscript)\s*:")
# 脚本 sink（服务器可见的 query/body；上传内容由规则 upload 作用域兜底）
SCRIPT_SINK_RE = re.compile(
    r"(?i)document\s*\.\s*(?:title|cookie|domain|write|writeln|location)"
    r"|window\s*\["
    r"|(?:location|top|self|parent)\s*="
    r"|(?:fetch|sendBeacon|XMLHttpRequest|eval|atob)\s*\(")

# ---------------------------------------------------------------------------
# v6 L 组：正常 opaque token（hex/UUID/JWT/base64/长数字 ID）上下文
#
# 目标不是“看到 token 就放行”，而是给模型两个明确信号：
#   ① 这是 token 参数 / 不透明值（良性上下文）；
#   ② token 之外的文本是否仍有攻击信号（攻击上下文）。
# token 原文不遮蔽；只在计算 attack_signal_excl_token 时把 token 值替换为 TOKEN。
# ---------------------------------------------------------------------------
TOKEN_PARAM_NAMES = frozenset({
    "token", "access_token", "refresh_token", "id_token", "csrf", "_token",
    "authenticity_token", "hash", "nonce", "sig", "signature", "hmac",
    "digest", "etag", "sha", "sha1", "sha256", "checksum", "state", "code",
    "key", "api_key", "apikey", "client_secret", "request_id", "trace_id",
    "correlation_id", "session", "sid", "auth", "ticket", "otp", "captcha",
    "challenge", "verifier", "saml_request", "relay_state", "traceparent",
    "x_amz_signature", "x_amz_credential", "x_amz_security_token",
    "phpsessid", "jsessionid", "sessionid", "sessid", "connect_sid",
})
TOKEN_PARAM_SUFFIXES = (
    "_token", "_csrf", "_hash", "_nonce", "_sig", "_signature", "_hmac",
    "_digest", "_etag", "_checksum", "_secret", "_key", "_ticket",
    "_verifier", "_challenge", "_credential",
)
HEX_TOKEN_RE = re.compile(r"^[0-9a-fA-F]{32,64}$")
UUID_TOKEN_RE = re.compile(
    r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
JWT_TOKEN_RE = re.compile(
    r"^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$")
B64_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/=_-]{20,}$")
LONG_ID_RE = re.compile(r"^[0-9]{12,20}$")


def _norm_param_name(name: str) -> str:
    return name.strip().lower().replace("-", "_")


def _is_tokenish_param(name: str) -> bool:
    n = _norm_param_name(name)
    if not n:
        return False
    return n in TOKEN_PARAM_NAMES or any(n.endswith(s) for s in TOKEN_PARAM_SUFFIXES)


def _is_opaque_value(value: str, tokenish: bool) -> bool:
    v = value.strip().strip("\"'")
    if not v:
        return False
    if HEX_TOKEN_RE.match(v) or UUID_TOKEN_RE.match(v) or JWT_TOKEN_RE.match(v):
        return True
    if tokenish and (B64_TOKEN_RE.match(v) or LONG_ID_RE.match(v)):
        return True
    return False


def _param_pairs(text: str) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    for part in re.split(r"[&\n]", text or ""):
        if not part:
            continue
        if "=" in part:
            k, v = part.split("=", 1)
        else:
            k, v = part, ""
        out.append((k, v))
    return out


def _v6_token_features(dec: str, path: str) -> Dict[str, float]:
    """L 组：在 unquote_plus(raw_all) 上计算，Rust 侧同一算法。"""
    url_part, _, body_part = dec.partition(" ")
    path_part, _, query_part = url_part.partition("?")
    if not path_part:
        path_part = path

    pairs = _param_pairs(query_part) + _param_pairs(body_part)
    tokenish_present = False
    opaque_value = False
    hex_value = False
    jwt_value = False
    excl_pieces: List[str] = []
    for k, v in pairs:
        tok_name = _is_tokenish_param(k)
        op = _is_opaque_value(v, tok_name)
        if op:
            opaque_value = True
            if tok_name:
                tokenish_present = True
            if HEX_TOKEN_RE.match(v.strip().strip("\"'")):
                hex_value = True
            if JWT_TOKEN_RE.match(v.strip().strip("\"'")):
                jwt_value = True
        # token 值不参与“token 外攻击信号”的统计
        excl_pieces.append(f"{k}={'TOKEN' if op else v}")

    # query/body 分开重建（保持 path?query body 的形态）
    nq = len(_param_pairs(query_part))
    q_excl = "&".join(excl_pieces[:nq])
    b_excl = "&".join(excl_pieces[nq:])
    # 只看 query/body 的 token 外文本；path 本身由 J 组/路径规则负责，
    # 不能因为接口名含 `javascript`（DVWA JS 模块）就误判为攻击上下文。
    excl = f"{q_excl} {b_excl}"
    excl_low = excl.lower()
    tok = Counter(_TOKEN_RE.findall(excl_low))
    sql_s, _ = _cat_hits(excl_low, tok, SQL_STRONG_WORDS, [], SQL_STRONG_SYMS, [])
    xss_s, _ = _cat_hits(excl_low, tok, XSS_STRONG_WORDS, [], XSS_STRONG_SYMS, [])
    cmd_s, _ = _cat_hits(excl_low, tok, CMD_STRONG_WORDS, [], CMD_STRONG_SYMS, [])
    trv_s, _ = _cat_hits(excl_low, tok, TRAV_STRONG_WORDS, [], TRAV_STRONG_SYMS, [])
    attack = (sql_s + xss_s + cmd_s + trv_s) > 0
    return {
        "opaque_token_param_flag": float(tokenish_present),
        "opaque_token_value_flag": float(opaque_value),
        "hex_token_value_flag": float(hex_value),
        "jwt_value_flag": float(jwt_value),
        "opaque_token_only_flag": float(tokenish_present and not attack),
        "attack_signal_excl_token_flag": float(attack),
        "token_with_sqli_flag": float(tokenish_present and sql_s > 0),
        "token_with_xss_cmd_trav_flag": float(
            tokenish_present and (xss_s > 0 or cmd_s > 0 or trv_s > 0)),
    }


class FeatureExtractor:
    """抽取结构化特征（v2：80 维；v3：96 维 = v2 + G + H；v4：112 维 = v3 + I + J）。"""

    def __init__(self, version: str = "v3", include_ngram: bool = False,
                 ngram_dim: int = 128):
        if version not in ("v2", "v3", "v4", "v5", "v6"):
            raise ValueError(f"未知特征版本 {version!r}（支持 v2 / v3 / v4 / v5 / v6）")
        self.version = version
        self.include_ngram = include_ngram
        self.ngram_dim = ngram_dim
        self._base = self._base_names(version)
        self.names: List[str] = list(self._base)
        if include_ngram:
            self.names += [f"ng_{i}" for i in range(ngram_dim)]

    @staticmethod
    def _base_names(version: str = "v3") -> List[str]:
        base = [
            # A 请求形态（11）
            "method_id", "path_depth", "ext_len", "num_params",
            "has_query", "has_body", "is_form_body", "is_json_body",
            "log_url_len", "log_query_len", "log_body_len",
            # B 组成 / 熵（11）
            "entropy", "digit_ratio", "alpha_ratio", "upper_ratio", "nonalnum_ratio",
            "urlencode_ratio", "max_repeat", "num_tokens", "log_num_tokens",
            "avg_token_len", "max_token_len",
            # C 关键词（16 = 4 类 × {strong_present, log_strong, strong_r, weak_r}）
            "sql_strong_present", "sql_strong_log", "sql_strong_r", "sql_weak_r",
            "xss_strong_present", "xss_strong_log", "xss_strong_r", "xss_weak_r",
            "cmd_strong_present", "cmd_strong_log", "cmd_strong_r", "cmd_weak_r",
            "trav_strong_present", "trav_strong_log", "trav_strong_r", "trav_weak_r",
            # D 攻击模式（4）
            "has_or_1eq1", "has_comment", "has_union_select", "random_case_sql",
            # E 结构 / 语法（8）
            "quote_imbalance", "paren_imbalance", "max_delim_run", "double_encode",
            "hex_escape", "val_len_avg", "val_len_max", "val_special_r",
        ]
        base += [f"{name}_r" for _, name in SPECIAL_CHARS]
        if version in ("v3", "v4", "v5", "v6"):
            base += G_V3_NAMES
            base += H_V3_NAMES
        if version in ("v4", "v5", "v6"):
            base += I_V4_NAMES
            base += J_V4_NAMES
        if version in ("v5", "v6"):
            base += K_V5_NAMES
        if version == "v6":
            base += V6_NAMES
        return base

    # ------------------------------------------------------------------
    def transform(self, req: Dict[str, str]) -> List[float]:
        method = (req.get("method") or "GET").upper()
        path = req.get("path") or ""
        query = req.get("query") or ""
        body = req.get("body") or ""
        url = path + ("?" + query if query else "")

        low_all = (url + " " + body).lower()
        raw_all = url + " " + body

        # -- 参数个数 --
        params = 0
        if query:
            params += max(1, len([p for p in query.split("&") if p]))
        if body:
            params += max(1, len([p for p in re.split(r"[&\n]", body) if p]))

        # -- token 统计 --
        toks = _TOKEN_RE.findall(raw_all)
        n_tok = len(toks)
        tok = Counter(t.lower() for t in toks)
        avg_tok = (sum(len(t) for t in toks) / n_tok) if n_tok else 0.0
        max_tok = max((len(t) for t in toks), default=0)
        tok_den = n_tok if n_tok else 1

        total = len(raw_all) or 1

        # -- 关键词命中 --
        sql_s, sql_w = _cat_hits(low_all, tok, SQL_STRONG_WORDS, SQL_WEAK_WORDS,
                                 SQL_STRONG_SYMS, SQL_WEAK_SYMS)
        xss_s, xss_w = _cat_hits(low_all, tok, XSS_STRONG_WORDS, XSS_WEAK_WORDS,
                                 XSS_STRONG_SYMS, XSS_WEAK_SYMS)
        cmd_s, cmd_w = _cat_hits(low_all, tok, CMD_STRONG_WORDS, CMD_WEAK_WORDS,
                                 CMD_STRONG_SYMS, CMD_WEAK_SYMS)
        trv_s, trv_w = _cat_hits(low_all, tok, TRAV_STRONG_WORDS, TRAV_WEAK_WORDS,
                                 TRAV_STRONG_SYMS, TRAV_WEAK_SYMS)

        # -- 参数值统计 --
        vals = _param_values(query, body)
        n_val = len(vals)
        val_total = sum(len(v) for v in vals)
        val_max = max((len(v) for v in vals), default=0)
        val_spec = sum(1 for v in vals for ch in v if ch in VALUE_SPECIAL)

        # -- 语法结构 --
        n_single = raw_all.count("'")
        n_double = raw_all.count('"')
        n_lparen = raw_all.count("(")
        n_rparen = raw_all.count(")")

        f: Dict[str, float] = {}
        # A
        f["method_id"] = float(METHODS.index(method)) if method in METHODS else -1.0
        f["path_depth"] = path.count("/")
        seg = path.rsplit("/", 1)[-1]
        f["ext_len"] = len(seg.rsplit(".", 1)[-1]) if "." in seg else 0
        f["num_params"] = params
        f["has_query"] = float(bool(query))
        f["has_body"] = float(bool(body))
        f["is_json_body"] = float(body.strip().startswith("{") or body.strip().startswith("["))
        f["is_form_body"] = float("=" in body and not f["is_json_body"])
        f["log_url_len"] = math.log1p(len(url))
        f["log_query_len"] = math.log1p(len(query))
        f["log_body_len"] = math.log1p(len(body))

        # B
        f["entropy"] = shannon_entropy(raw_all)
        f["digit_ratio"] = sum(c.isdigit() for c in raw_all) / total
        f["alpha_ratio"] = sum(c.isalpha() for c in raw_all) / total
        f["upper_ratio"] = sum(c.isupper() for c in raw_all) / total
        f["nonalnum_ratio"] = sum(not c.isalnum() and not c.isspace() for c in raw_all) / total
        f["urlencode_ratio"] = raw_all.count("%") / total
        f["max_repeat"] = max_repeat_run(raw_all)
        f["num_tokens"] = n_tok
        f["log_num_tokens"] = math.log1p(n_tok)
        f["avg_token_len"] = avg_tok
        f["max_token_len"] = max_tok

        # C
        for prefix, (s, w) in (("sql", (sql_s, sql_w)), ("xss", (xss_s, xss_w)),
                               ("cmd", (cmd_s, cmd_w)), ("trav", (trv_s, trv_w))):
            f[f"{prefix}_strong_present"] = float(s > 0)
            f[f"{prefix}_strong_log"] = math.log1p(s)
            f[f"{prefix}_strong_r"] = s / tok_den
            f[f"{prefix}_weak_r"] = w / tok_den

        # D
        f["has_or_1eq1"] = float(bool(re.search(
            r"\bor\b\s*['\"]?\d+['\"]?\s*=\s*['\"]?\d+", low_all)))
        f["has_comment"] = float(("--" in low_all) or ("/*" in low_all))
        f["has_union_select"] = float(bool(re.search(r"union\s+(all\s+)?select", low_all)))
        f["random_case_sql"] = float(any(
            (kw in url and kw.upper() in url and kw.title() not in url)
            for kw in ("select", "union", "from", "where")))

        # E
        f["quote_imbalance"] = abs(n_single - n_double) / total
        f["paren_imbalance"] = abs(n_lparen - n_rparen) / total
        f["max_delim_run"] = max_run_over(raw_all, DELIM_CHARS)
        f["double_encode"] = _count_any(raw_all, ["%25"]) / total
        f["hex_escape"] = float(("0x" in low_all) or ("\\x" in low_all))
        f["val_len_avg"] = math.log1p(val_total / n_val) if n_val else 0.0
        f["val_len_max"] = math.log1p(val_max)
        f["val_special_r"] = (val_spec / val_total) if val_total else 0.0

        # F 特殊字符占比
        for ch, name in SPECIAL_CHARS:
            f[f"{name}_r"] = raw_all.count(ch) / total

        # G 参数值域结构（v3/v4；对 `||`/字符串比较/LIKE/REGEXP/布尔算术式绕过的专用信号）
        if self.version in ("v3", "v4", "v5", "v6"):
            val_quote_odd = any(v.count("'") % 2 == 1 for v in vals)
            val_alt_or = any(("||" in v) or ("&&" in v) for v in vals)
            lit_cmp = sum(len(LITERAL_CMP_RE.findall(v)) for v in vals)
            like_re  = sum(len(LIKE_RE.findall(v)) for v in vals)
            kw_in_set = sum(
                sum(1 for w in _TOKEN_RE.findall(v.lower()) if w in SQL_ALT_VALUE_WORDS)
                for v in vals)
            bool_arith = bool(BOOL_ARITH_RE.search(raw_all))
            val_cmp = sum(v.count(c) for v in vals for c in VALUE_CMP_CHARS)
            val_paren = sum(v.count("(") + v.count(")") for v in vals)
            den = val_total if val_total else 0.0
            f["val_quote_odd_flag"] = float(val_quote_odd)
            f["sql_alt_or_flag"] = float(val_alt_or)
            f["str_literal_cmp_r"] = (lit_cmp / den) if den else 0.0
            f["sql_like_regexp_r"] = (like_re / den) if den else 0.0
            f["sql_kw_in_set_r"] = (kw_in_set / den) if den else 0.0
            f["bool_arith_flag"] = float(bool_arith)
            f["val_compare_r"] = (val_cmp / den) if den else 0.0
            f["paren_in_val_r"] = (val_paren / den) if den else 0.0

            # H 组：头部注入面（Cookie/Referer/注入面头）—— Phase B；UA 刻意排除，
            # 保证模型判定对 User-Agent 恒不变（report3）；良性会话 Cookie 也排除
            # （report6 §5：判定不随会话变化），仅可疑 Cookie（含注入标记）入特征。
            cookie = str(req.get("cookie") or "")
            if cookie and not COOKIE_SUS_RE.search(cookie):
                cookie = ""
            hdr = " ".join([cookie, str(req.get("referer") or ""),
                            str(req.get("headers") or "")])
            hdr_low = hdr.lower()
            hdr_toks = Counter(_TOKEN_RE.findall(hdr_low))
            hdr_strong, _w = _cat_hits(hdr_low, hdr_toks, SQL_STRONG_WORDS, [],
                                       SQL_STRONG_SYMS, [])
            hdr_quote_odd = hdr.count("'") % 2 == 1
            hdr_alt_or = ("||" in hdr) or ("&&" in hdr)
            hdr_literal = len(LITERAL_CMP_RE.findall(hdr))
            hdr_like = len(LIKE_RE.findall(hdr))
            hdr_marker = bool(
                hdr_alt_or
                or HDR_OR_EQ_RE.search(hdr_low)
                or LITERAL_CMP_RE.search(hdr)
                or LIKE_RE.search(hdr)
                or ("--" in hdr_low) or ("/*" in hdr_low)
                or hdr_strong > 0)
            hdr_special = sum(1 for c in hdr if c in HDR_SPECIAL)
            hdr_len = len(hdr)
            hdn = hdr_len if hdr_len else 0.0
            f["hdr_sqli_marker_flag"] = float(hdr_marker)
            f["hdr_quote_odd_flag"] = float(hdr_quote_odd)
            f["hdr_alt_or_flag"] = float(hdr_alt_or)
            f["hdr_literal_cmp_r"] = (hdr_literal / hdn) if hdn else 0.0
            f["hdr_like_regexp_r"] = (hdr_like / hdn) if hdn else 0.0
            f["hdr_strong_word_r"] = (hdr_strong / hdn) if hdn else 0.0
            f["hdr_special_r"] = (hdr_special / hdn) if hdn else 0.0
            f["hdr_log_len"] = math.log1p(hdr_len)

        # I 组 DOM-sink（v4；服务器可见的 DOM XSS 投递面，report10）
        # J 组 路径形态（v4；路径级判别力，待办清单 ⑤）
        if self.version in ("v4", "v5", "v6"):
            # ---- I 组 ----
            dom_low = " ".join(vals).lower() + " " + low_all
            dom_write = sum(dom_low.count(k) for k in DOM_WRITE_KEYS)
            dom_read = sum(dom_low.count(k) for k in DOM_READ_KEYS)
            dom_cookie = dom_low.count("document.cookie")
            dom_uri = len(DOM_URI_RE.findall(dom_low))
            dom_eval = len(DOM_EVAL_RE.findall(dom_low))
            dom_attr = sum(len(DOM_ATTR_EVENT_RE.findall(v)) for v in vals)
            dom_frag_marker = len(DOM_FRAG_RE.findall(dom_low))
            dom_frag_code = len(DOM_FRAG_CODE_RE.findall(dom_low))
            dom_den = max(len(dom_low), 1)
            f["dom_write_flag"] = float(dom_write > 0)
            f["dom_location_fn_flag"] = float(dom_read > 0)
            f["dom_cookie_r"] = (dom_cookie / dom_den) if dom_den else 0.0
            f["dom_eval_fn_flag"] = float(dom_eval > 0)
            f["dom_attr_event_r"] = (dom_attr / dom_den) if dom_den else 0.0
            f["dom_uri_js_r"] = (dom_uri / dom_den) if dom_den else 0.0
            f["dom_sink_mix_flag"] = float(dom_write > 0 and (dom_read > 0 or dom_cookie > 0))
            f["dom_frag_marker_flag"] = float(dom_frag_marker > 0 and dom_frag_code > 0)

            # ---- J 组 ----
            path = str(req.get("path") or "")
            path_depth = path.count("/")
            f["path_sens_suffix_flag"] = float(bool(PATH_SENS_FILE_RE.search(path)))
            f["path_entropy"] = shannon_entropy(path)
            segs = [s for s in path.split("/") if s]
            f["path_seg_avg"] = (sum(len(s) for s in segs) / len(segs)
                                 if segs else 0.0)
            f["path_deep_flag"] = float(path_depth >= 6)
            f["path_backslash_flag"] = float(bool(PATH_BACKSLASH_RE.search(path)))
            f["path_encoded_dot_r"] = (len(PATH_ENC_DOT_RE.findall(path)) / len(path)
                                       if path else 0.0)
            f["path_ext_susp_flag"] = float(any(path.lower().endswith(e) for e in PATH_SUSP_EXT))
            f["path_digit_run_flag"] = float(bool(re.search(r"[0-9]{8,}", path)))

        # K 组 脚本源/可写目录（v5；report12）
        # 只对 v5/v6 计算；v2/v3/v4 逐位不受影响。解码语义必须与 Rust decode::unquote_plus 一致。
        if self.version in ("v5", "v6"):
            dec = unquote_plus(raw_all)
            n_src_url = len(SRC_URL_RE.findall(dec))
            n_src_script = len(SRC_SCRIPT_EXT_RE.findall(dec))
            n_writable = len(SRC_WRITABLE_DIR_RE.findall(dec))
            n_same_origin = len(SRC_SAME_ORIGIN_RE.findall(dec))
            n_js_scheme = len(SRC_JS_SCHEME_RE.findall(dec))
            n_sink = len(SCRIPT_SINK_RE.findall(dec))
            den_params = params if params else 1
            den_dec = len(dec) if dec else 1
            f["src_param_url_flag"] = float(n_src_url > 0)
            f["src_param_script_ext_flag"] = float(n_src_script > 0)
            f["src_param_writable_dir_flag"] = float(n_writable > 0)
            f["src_param_same_origin_flag"] = float(n_same_origin > 0)
            f["src_param_js_scheme_flag"] = float(n_js_scheme > 0)
            f["src_param_url_r"] = n_src_url / den_params
            f["script_sink_flag"] = float(n_sink > 0)
            f["script_sink_r"] = n_sink / den_dec

        # L 组 opaque token 上下文（v6；正常 hex/UUID/JWT/base64 token 误拦）
        if self.version == "v6":
            dec6 = unquote_plus(raw_all)
            f.update(_v6_token_features(dec6, path))

        vec = [f.get(n, 0.0) for n in self._base]
        if self.include_ngram:
            vec += self._ngram_vec(raw_all)
        return vec

    def transform_batch(self, reqs: List[Dict[str, str]]) -> List[List[float]]:
        return [self.transform(r) for r in reqs]

    # -- 轻量"嵌入"通道：字符 3-gram 哈希（PRD 5.3 通道二的可落地近似）--
    def _ngram_vec(self, s: str) -> List[float]:
        vec = [0.0] * self.ngram_dim
        s = s.lower()
        for i in range(len(s) - 2):
            g = s[i:i + 3]
            h = (hash(g) & 0x7FFFFFFF) % self.ngram_dim
            vec[h] += 1.0
        norm = math.sqrt(sum(v * v for v in vec)) or 1.0
        return [v / norm for v in vec]
