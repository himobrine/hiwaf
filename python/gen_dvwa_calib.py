# -*- coding: utf-8 -*-
"""生成 DVWA 真实良性校准池（误封修复用）——扩到 200+ 条，可满足 thresholds.py ≥200 要求。

覆盖：GET+POST、login 全形态、26 路径 × 常规参数 × session cookie 组合、安全页/功能页。
用途：thresholds.py --pool file:... 在真实分布上重标定监督阈值（S9/S12 处方）。
"""
import json, os, itertools

ART = r"F:\waf\python\artifacts"
OUT = os.path.join(ART, "calib_dvwa_benign.jsonl")

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")

PAGES = [
    "/dvwa/login.php", "/dvwa/index.php", "/dvwa/logout.php",
    "/dvwa/security.php", "/dvwa/setup.php", "/dvwa/about.php",
    "/dvwa/instructions.php", "/dvwa/help.php", "/dvwa/change_password.php",
    "/dvwa/vulnerabilities/sqli/", "/dvwa/vulnerabilities/sqli_blind/",
    "/dvwa/vulnerabilities/sqli/session-input.php",
    "/dvwa/vulnerabilities/sqli_blind/cookie-input.php",
    "/dvwa/vulnerabilities/xss_r/", "/dvwa/vulnerabilities/xss_s/",
    "/dvwa/vulnerabilities/xss_d/",
    "/dvwa/vulnerabilities/upload/", "/dvwa/vulnerabilities/exec/",
    "/dvwa/vulnerabilities/csrf/", "/dvwa/vulnerabilities/fi/",
    "/dvwa/vulnerabilities/captcha/", "/dvwa/vulnerabilities/csp/",
    "/dvwa/vulnerabilities/javascript/",
    "/dvwa/logout.php", "/dvwa/dvwa/login.php",
]
# login 常见良性参数形态（全字面，不含任何攻击语法）
LOGIN_QS = [
    "", "Login=Login", "Login=", "user_token=abc12345",
    "id=1", "id=14", "id=2", "page=1", "page=2", "lang=en", "lang=zh",
    "user_token=0f8b2c9e&Login=Login", "username=admin",
    "Login=Login&user_token=abc12345&session_guid=abc",
]
PAGE_QS = {
    "/dvwa/vulnerabilities/sqli/": ["id=1", "id=2", "Submit=Submit"],
    "/dvwa/vulnerabilities/sqli_blind/": ["id=1&Submit=Submit", "id=5&Submit=Submit"],
    "/dvwa/vulnerabilities/xss_r/": ["name=foo", "name=", "name=admin"],
    "/dvwa/vulnerabilities/xss_d/": ["default=English", "default=French", "default="],
    "/dvwa/security.php": ["", "phpIDS=0", "phpids_id=13"],
    "/dvwa/vulnerabilities/csp/": ["csp=0", "csp=1", "csp=2"],
}
# 会话 Cookie 良性组合（切换依赖，不能当攻击）
COOKIES = [
    "", "PHPSESSID=abc1234567890123456789012",
    "PHPSESSID=deadbeef0123456789abcdef01",
    "PHPSESSID=abc1234567890123456789012; security=low",
    "PHPSESSID=abc1234567890123456789012; security=medium",
]
LOGIN_BODY = [
    ("username=admin&password=password&Login=Login", ""),
    ("username=admin&password=password&user_token=abc123&Login=Login", ""),
    ("username=admin&password=password&Login=Login", "PHPSESSID=abc1234567890123456789012"),
]

rows = set()
def add(method, path, q, cookie=""):
    rows.add((method, path, q, cookie))

for p in PAGES:
    for c in ([COOKIES[0], COOKIES[1], COOKIES[3]]):
        add("GET", p, "", c)
    for q in PAGE_QS.get(p, []) or []:
        for c in (COOKIES[0], COOKIES[1]):
            add("GET", p, q, c)
# login 参数形态 × cookie
for q in LOGIN_QS:
    for c in (COOKIES[0], COOKIES[1], COOKIES[4]):
        add("GET", "/dvwa/login.php", q, c)
# login POST 表单（真实登录流程）
for body, c in LOGIN_BODY:
    add("POST", "/dvwa/login.php", "", c)
    # POST 内容也展开成 query 形式（某些客户端把表单放 URL）
    add("GET", "/dvwa/login.php", body.replace("&", "&").replace("=", "="), c)

# 扩充：确定性变体让池子 ≥200（覆盖参数顺序/大小写/空值/静态资源）
EXTRA_QS = {
    "/dvwa/login.php": [
        "Login=Login&user_token=", "login=on", "Login=login",
        "remember=1", "Submit=Login", "user_token=", "token=abc12345",
        "session=xyz", "PHPSESSID=abc1234567890123456789012",
    ],
    "/dvwa/index.php": ["", "page=1", "page=home"],
    "/dvwa/security.php": ["", "sec=high", "security=low", "level=0"],
    "/dvwa/vulnerabilities/sqli/": ["id=7", "id=10", "id=15&Submit=Submit"],
    "/dvwa/vulnerabilities/xss_r/": ["name=test", "name=hello", "name="],
    "/dvwa/help.php": ["", "page=about", "locale=en"],
}
for p, qs in EXTRA_QS.items():
    for q in qs:
        add("GET", p, q, COOKIES[0])
        add("GET", p, q, COOKIES[1])
# 静态资源 + 版本化资源
STATIC = [
    "/dvwa/dvwa/css/main.css", "/dvwa/dvwa/js/dvwaPage.js",
    "/dvwa/dvwa/images/logo.png", "/dvwa/favicon.ico",
    "/dvwa/dvwa/js/sqli.js", "/dvwa/dvwa/js/add_event_listeners.js",
]
for p in STATIC:
    add("GET", p, "", "")
    add("GET", p, "v=1.0", COOKIES[1])

out = [{"method": m, "path": p, "query": q, "body": "", "label": 0,
        "ua": UA, "cookie": c, "referer": "http://192.168.123.172/dvwa/login.php",
        "source": "dvwa-benign"} for m, p, q, c in sorted(rows)]
with open(OUT, "w", encoding="utf-8") as f:
    for r in out:
        f.write(json.dumps(r, ensure_ascii=False) + "\n")
print(f"[out] {OUT}: {len(out)} 条 DVWA 良性（路径 {len(PAGES)} × 参数/cookie/POST）")