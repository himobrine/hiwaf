# -*- coding: utf-8 -*-
"""生成 v6 opaque-token 语料：正常 token/UUID/JWT/base64/长 ID 不误拦。

输出 `traindata/opaque_token_v6/`：
  benign_train.jsonl  label=0（进训练）
  attack_train.jsonl  label=1/2/3/4（进训练；token+真实攻击）
  eval_benign.jsonl   label=0（独立留出）
  eval_attack.jsonl   label=1/2/3/4（独立留出）

设计原则：
  * 覆盖“大部分场景”的 token 类型/参数名/路径/方法，而不是只记 DVWA；
  * 良性样本必须带“不透明 token”，且 token 外没有攻击语法；
  * 攻击样本必须带 token + 真实攻击语法，防止模型学成“有 token 就放行”。
"""
import base64
import hashlib
import json
import os
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "traindata", "opaque_token_v6")
os.makedirs(OUT, exist_ok=True)

# 与 features.py TOKEN_PARAM_NAMES 同源（生成器侧可独立扩展）
PARAMS = [
    "token", "access_token", "refresh_token", "id_token", "csrf", "_token",
    "authenticity_token", "hash", "nonce", "sig", "signature", "hmac",
    "digest", "etag", "sha", "sha1", "sha256", "checksum", "state", "code",
    "key", "api_key", "apikey", "client_secret", "request_id", "trace_id",
    "correlation_id", "session", "sid", "auth", "ticket", "otp", "captcha",
    "challenge", "verifier", "saml_request", "relay_state", "traceparent",
    "X-Amz-Signature", "X-Amz-Credential", "X-Amz-Security-Token",
    "PHPSESSID", "JSESSIONID", "sessionid", "sessid",
]
EVAL_PARAMS = [
    "access_token", "refresh_token", "id_token", "x-csrf-token",
    "verify_token", "reset_token", "email_token", "download_token",
    "share_token", "webhook_signature", "payload_hash", "content_hash",
    "checksum_sha256", "nonce_value", "oauth_state", "pkce_verifier",
    "saml_response", "relay_state", "x-amz-signature", "x-amz-credential",
    "correlation_id", "request_guid", "traceparent", "session_key",
    "PHPSESSID", "JSESSIONID", "sessionid", "sessid",
]

PATHS = [
    "/dvwa/vulnerabilities/javascript/", "/login", "/reset", "/verify-email",
    "/oauth/callback", "/oauth/token", "/payment/return", "/webhook",
    "/api/v2/orders", "/api/v1/users/42", "/download", "/share/abc",
    "/assets/app.js", "/account/verify", "/sso/callback", "/files/report.pdf",
    "/app/verify", "/app/confirm", "/app/reset", "/app/callback",
    "/portal/verify", "/portal/confirm", "/v1/verify", "/v1/callback",
    "/api/verify", "/api/confirm", "/service/verify", "/user/verify",
    "/auth/verify", "/auth/callback", "/oauth2/authorize", "/sso/consume",
    "/download/file", "/share/link", "/webhook/event", "/billing/return",
    "/payment/callback", "/invite/accept", "/settings/security",
    "/notifications/confirm", "/account/email/verify", "/api/keys",
]
EVAL_PATHS = [
    "/dvwa/vulnerabilities/javascript/", "/auth/callback", "/password/reset/confirm",
    "/api/v3/sessions", "/v2/verify", "/files/export", "/sso/saml/consume",
    "/billing/return", "/webhooks/github", "/assets/main.js", "/share/xyz",
    "/account/email/confirm", "/oauth2/authorize", "/api/keys",
    "/app/verify", "/app/confirm", "/portal/verify", "/v3/confirm",
    "/service/callback", "/user/email/verify", "/download/export",
    "/payment/callback", "/invite/accept", "/settings/security",
]

COMPANIONS = [
    [("page", "1")], [("lang", "en")], [("id", "42")], [("submit", "Submit")],
    [("id", "42"), ("page", "2")], [("format", "json")], [("lang", "zh-CN")],
]


def _hexd(n, seed):
    return hashlib.sha256(seed.encode()).hexdigest()[:n]


def _uuid(seed):
    h = hashlib.md5(seed.encode()).hexdigest()
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def _b64(seed):
    return base64.b64encode(hashlib.sha256(seed.encode()).digest()).decode()


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _jwt(seed):
    h = _b64url(b'{"alg":"HS256","typ":"JWT"}')
    p = _b64url(hashlib.sha256(seed.encode()).digest())
    s = _b64url(hashlib.sha256((seed + "sig").encode()).digest())
    return f"{h}.{p}.{s}"


def _longid(seed):
    return str(int(hashlib.sha256(seed.encode()).hexdigest()[:16], 16) % 10**18)


def values(seed="train"):
    return [
        ("hex32", _hexd(32, seed + "h32")),
        ("hex40", _hexd(40, seed + "h40")),
        ("hex64", _hexd(64, seed + "h64")),
        ("uuid", _uuid(seed + "uuid")),
        ("jwt", _jwt(seed + "jwt")),
        ("b64", _b64(seed + "b64")),
        ("longid", _longid(seed + "id")),
    ]


def form(method, pairs):
    q = urllib.parse.urlencode(pairs)
    if method == "GET":
        return q, ""
    return "", q


def add(out, seen, method, path, pairs, label, source, **extra):
    q, b = form(method, pairs)
    key = (method, path, q, b, extra.get("headers", ""), extra.get("cookie", ""))
    if key in seen:
        return
    seen.add(key)
    row = {"method": method, "path": path, "query": q, "body": b,
           "label": label, "source": source,
           "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36"}
    row.update(extra)
    out.append(row)


def benign_rows(seed="train", paths=None, params=None, source="opaque-ben"):
    paths = paths or PATHS
    params = params or PARAMS
    rows, seen = [], set()
    base_vals = values(seed)
    vals = base_vals + values(seed + "b") + values(seed + "c")
    # 精确 DVWA javascript 模块（GET/POST、成功/失败、不同 token）
    for tname, tv in base_vals[:3] + [("hex32b", _hexd(32, seed + "dvwa2"))]:
        for phrase in ("success", "failure"):
            for send in ("Submit", ""):
                pairs = [("phrase", phrase), ("token", tv)] + ([("send", send)] if send else [])
                for method in ("GET", "POST"):
                    add(rows, seen, method, "/dvwa/vulnerabilities/javascript/",
                        pairs, 0, source + "-dvwa")
    # 通用矩阵：每种值 × 多个参数名/路径/方法
    for k, (tname, tv) in enumerate(vals):
        for j, pname in enumerate(params):
            path = paths[(k * 7 + j) % len(paths)]
            method = "POST" if (k + j) % 2 else "GET"
            pairs = [("id", "42"), (pname, tv)] + COMPANIONS[(k + j) % len(COMPANIONS)]
            add(rows, seen, method, path, pairs, 0, f"{source}-{tname}")
    # hash / etag / 长 ID 专项
    for tname, tv in vals:
        for pname in ("hash", "sha256", "checksum", "etag", "request_id"):
            for method in ("GET", "POST"):
                add(rows, seen, method, "/verify", [(pname, tv)], 0,
                    f"{source}-hash")
        # 精确覆盖线上 /app/verify?hash=... + 会话 Cookie 形态
        add(rows, seen, "GET", "/app/verify", [("hash", tv)], 0,
            f"{source}-hash-app", cookie="PHPSESSID=abc1234567890123456789012; security=low")
        add(rows, seen, "GET", "/v2/verify", [("hash", tv)], 0,
            f"{source}-hash-v2")
    # 头部/ Cookie token（现有 H 组特征学习）
    for tname, tv in vals:
        add(rows, seen, "GET", "/api/v2/orders", [("id", "42")], 0,
            f"{source}-hdr", headers=f"authorization: Bearer {tv}")
        add(rows, seen, "GET", "/api/v1/users/42", [], 0,
            f"{source}-cookie", cookie=f"csrf_token={tv}; theme=dark")
    return rows


def attack_rows(seed="train", paths=None, params=None, source="opaque-atk"):
    paths = paths or PATHS
    params = params or PARAMS
    rows, seen = [], set()
    vals = values(seed) + values(seed + "b")
    payloads = [
        (1, "sqli", "1' OR 1=1--"),
        (1, "sqli", "1' UNION SELECT NULL--"),
        (1, "sqli", "1'||(SELECT 1)||'"),
        (2, "xss", "<script>alert(1)</script>"),
        (2, "xss", "<img src=x onerror=alert(1)>"),
        (2, "xss", "<details open ontoggle=document.title=1>"),
        (3, "cmd", "; whoami"),
        (3, "cmd", "| id"),
        (3, "cmd", "`uname -a`"),
        (4, "trav", "../../etc/passwd"),
        (4, "trav", "..\\..\\windows\\win.ini"),
        (4, "trav", "%2e%2e%2fetc%2fpasswd"),
    ]
    for k, (tname, tv) in enumerate(vals):
        for j, (label, cat, payload) in enumerate(payloads):
            pname = params[(k + j) % len(params)]
            path = paths[(k * 5 + j) % len(paths)]
            method = "POST" if (k + j) % 2 else "GET"
            pairs = [(pname, tv), ("q", payload)]
            add(rows, seen, method, path, pairs, label, f"{source}-{cat}")
            # 注意：header/cookie 里的攻击载荷由规则通道（cmd/trav/xss header 规则）
            # 负责；不要放进模型训练集 —— v6 特征只看 query/body，放进来会让模型
            # 把“token-only 的 header 请求”学成攻击，污染 opaque_token_only 语义。
    # token 参数本身写成攻击语法（非 opaque）
    for label, cat, payload in payloads:
        add(rows, seen, "GET", "/login", [("token", payload)], label,
            f"{source}-{cat}-sameparam")
    return rows


def self_check(ben, atk):
    bad_b = []
    for r in ben:
        text = urllib.parse.unquote_plus(
            (r.get("query") or "") + " " + (r.get("body") or ""))
        low = text.lower()
        if any(x in low for x in ("<script", "onerror=", "ontoggle=", "../",
                                  "..\\", "' or ", "union select", "; whoami",
                                  "| id", "`uname")):
            bad_b.append(text[:100])
    assert not bad_b, f"良性样本误含攻击语法：{bad_b[:3]}"
    bad_a = []
    for r in atk:
        text = urllib.parse.unquote_plus(
            (r.get("query") or "") + " " + (r.get("body") or "") + " " +
            (r.get("cookie") or "") + " " + (r.get("headers") or ""))
        low = text.lower()
        if not any(x in low for x in ("' or ", "union select", "select 1", "<script",
                                      "onerror=", "ontoggle=", "; whoami",
                                      "| id", "`uname", "../", "..\\", "%2e%2e")):
            bad_a.append(text[:100])
    assert not bad_a, f"攻击样本缺攻击语法：{bad_a[:3]}"


ben = benign_rows()
atk = attack_rows()
ev_ben = benign_rows("eval", EVAL_PATHS, EVAL_PARAMS, "opaque-eval-ben")
ev_atk = attack_rows("eval", EVAL_PATHS, EVAL_PARAMS, "opaque-eval-atk")
self_check(ben + ev_ben, atk + ev_atk)

for name, rows in (("benign_train", ben), ("attack_train", atk),
                   ("eval_benign", ev_ben), ("eval_attack", ev_atk)):
    with open(os.path.join(OUT, f"{name}.jsonl"), "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

print(f"[opaque] benign_train={len(ben)} attack_train={len(atk)} "
      f"eval_ben={len(ev_ben)} eval_atk={len(ev_atk)} -> {OUT}")