# -*- coding: utf-8 -*-
"""导出特征跨语言一致性固件（Python 权威值）。

* 默认：**v3**（96 维，前 24 条 SQLi/头部注入用例）→ `artifacts/features_v3_fixture.json`；
* `--v4`：**v4**（112 维，含 I 组 DOM-sink + J 组路径形态用例）→ `artifacts/features_v4_fixture.json`；
* `--v5`：**v5**（120 维，追加 K 组脚本源/可写目录用例）→ `artifacts/features_v5_fixture.json`。

用途：`rust/tests/features_v3.rs` 读回对应文件，对每条请求用 `features::extract`
（v3）/ `features::extract_v4`（v4）/ `features::extract_v5`（v5）重算并断言与 Python 逐位一致。

用法：
    py -3.10 export_features_fixture.py          # v3
    py -3.10 export_features_fixture.py --v4     # v4
    py -3.10 export_features_fixture.py --v5     # v5
    cd rust && cargo test  (或 rust/build.bat test)
"""
from __future__ import annotations

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from features import FeatureExtractor  # noqa: E402

ART = os.path.join(HERE, "artifacts")

# 前 24 条是 v2/v3 时代的 SQLi/头部用例；追加的 12 条覆盖 report10 的 DOM-sink / 路径形态。
N_V3 = 24
REQUESTS = [
    {"method": "GET", "path": "/sql/sql/Less-1", "query": "id=0'||'a'='a", "body": ""},
    {"method": "GET", "path": "/sql/sql/Less-1", "query": "id=0'||'a'='b", "body": ""},
    {"method": "GET", "path": "/sql/sql/Less-1", "query": "id=999'||(id=2)||'", "body": ""},
    {"method": "GET", "path": "/sql/sql/Less-1", "query": "id=1'||username like 'Dumb%'||'", "body": ""},
    {"method": "GET", "path": "/sql/sql/Less-1",
     "query": "id=0'||((id=1)*(password like 'D%'))||'", "body": ""},
    {"method": "GET", "path": "/sql/sql/Less-1", "query": "id=0'||password regexp '^D'||'", "body": ""},
    {"method": "GET", "path": "/sql/sql/Less-1", "query": "id=0'||email regexp 'admi'||'", "body": ""},
    {"method": "GET", "path": "/sql/sql/Less-1", "query": "id=2", "body": ""},
    {"method": "GET", "path": "/search", "query": "q=a||b", "body": ""},
    {"method": "GET", "path": "/search", "query": "q=it's fine", "body": ""},
    {"method": "GET", "path": "/api/query", "query": "q=I like cats", "body": ""},
    {"method": "GET", "path": "/sql/sql/Less-1", "query": "id=0'||id in(2)||'", "body": ""},
    {"method": "GET", "path": "/sql/sql/Less-20", "query": "", "body": "",
     "cookie": "uname=1' or 1=1-- -"},   # Phase B：Cookie 注入
    {"method": "POST", "path": "/sql/sql/Less-1", "query": "", "body": "uname=0'||'a'='b"},
    {"method": "GET", "path": "/sql/sql/Less-1", "query": "name=0'&&1=1", "body": ""},
    {"method": "GET", "path": "/sql/sql/Less-1", "query": "user=1'<>'2", "body": ""},
    {"method": "GET", "path": "/sql/sql/Less-1", "query": "uid=1'||uname between 1 and 3||'", "body": ""},
    {"method": "GET", "path": "/sql/sql/Less-1", "query": "id=14", "body": ""},
    {"method": "GET", "path": "/info", "query": "id=1", "body": "",
     "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120 Safari/537.36",
     "referer": "https://example.com/list?page=2&sort=name",
     "cookie": "sessionid=abc123; theme=dark"},
    {"method": "GET", "path": "/admin/info", "query": "", "body": "",
     "ua": "Mozilla/5.0", "referer": "https://example.com/", "headers": "x-forwarded-for: 1.2.3.4"},
    {"method": "GET", "path": "/login", "query": "", "body": "",
     "ua": "1' or 1=1-- -"},   # UA 注入
    {"method": "GET", "path": "/news", "query": "", "body": "",
     "referer": "http://x/next.php?id=1'||(id=2)||'"},
    {"method": "GET", "path": "/api/data", "query": "", "body": "",
     "headers": "x-forwarded-for: 0'||'a'='a"},
    {"method": "GET", "path": "/normal", "query": "q=hello", "body": "",
     "cookie": "sid=xyz789; pref=zh",
     "ua": "curl/7.68", "referer": "http://example.com/"},
    # ---- v4（report10）I 组 DOM-sink + J 组路径形态 ----
    {"method": "GET", "path": "/vulnerabilities/xss_d/",
     "query": "default=English#<script>document.title='X'</script>", "body": ""},
    {"method": "GET", "path": "/page", "query": "q=el.innerHTML='<img src=x onerror=1>'", "body": ""},
    {"method": "GET", "path": "/go", "query": "url=javascript:location.href='//evil'", "body": ""},
    {"method": "GET", "path": "/log", "query": "cb=document.cookie", "body": ""},
    {"method": "GET", "path": "/x", "query": "f=eval(window.atob('d2hvYW1p'))", "body": ""},
    {"method": "POST", "path": "/vulnerabilities/xss_d/",
     "query": "", "body": "default=English' onmouseover='alert(1)"},
    {"method": "GET", "path": "/x", "query": "a=1&b=http://cdn/x.js",
     "cookie": "sid=abc", "headers": "x-forwarded-for: 1.2.3.4"},
    {"method": "GET", "path": "/.env", "query": "", "body": ""},
    {"method": "GET", "path": "/repo/.git/config", "query": "", "body": ""},
    {"method": "GET", "path": "/shells/b374k.php", "query": "id=1", "body": ""},
    {"method": "GET", "path": "/news/2026/12/12/hello-world", "query": "page=2", "body": ""},
    {"method": "GET", "path": "/api/v1/users/42/photos", "query": "limit=10", "body": ""},
    # ---- v5（report12）K 组 脚本源/可写目录 ----
    {"method": "POST", "path": "/dvwa/vulnerabilities/csp/", "query": "",
     "body": "include=http%3A%2F%2F192.168.123.172%2Fdvwa%2Fhackable%2Fuploads%2Fcsp_payload.js"},
    {"method": "POST", "path": "/dvwa/vulnerabilities/csp/", "query": "",
     "body": "include=https%3A%2F%2Fcdn.jsdelivr.net%2Fgh%2Fdigininja%2Fcsp_bypass%2Falert.js"},
    {"method": "GET", "path": "/page", "query": "include=%2Fstatic%2Fjs%2Fmain.js", "body": ""},
    {"method": "POST", "path": "/csp", "query": "",
     "body": "include=data%3Atext%2Fjavascript%2Calert(1)"},
    {"method": "GET", "path": "/dvwa/hackable/uploads/csp_payload.js", "query": "", "body": ""},
    {"method": "GET", "path": "/search", "query": "q=document.title=1", "body": ""},
    {"method": "POST", "path": "/csp", "query": "",
     "body": "include=//10.0.0.5/uploads/x.JS?v=1"},
    {"method": "POST", "path": "/share", "query": "", "body": "q=https%3A%2F%2Fexample.com%2Fpage.html"},
    # ---- v6 L 组 opaque token 上下文 ----
    {"method": "GET", "path": "/dvwa/vulnerabilities/javascript/",
     "query": "phrase=success&token=38581812b435834ebf84ebcc2c6424d6&send=Submit", "body": ""},
    {"method": "POST", "path": "/dvwa/vulnerabilities/javascript/", "query": "",
     "body": "phrase=success&token=38581812b435834ebf84ebcc2c6424d6&send=Submit"},
    {"method": "GET", "path": "/app/verify",
     "query": "hash=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", "body": ""},
    {"method": "GET", "path": "/auth/callback",
     "query": "id_token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk&state=550e8400-e29b-41d4-a716-446655440000",
     "body": ""},
    {"method": "GET", "path": "/dvwa/vulnerabilities/sqli/",
     "query": "id=1%27%20OR%201=1--&token=38581812b435834ebf84ebcc2c6424d6", "body": ""},
    {"method": "GET", "path": "/xss/",
     "query": "name=%3Cscript%3Ealert(1)%3C%2Fscript%3E&token=38581812b435834ebf84ebcc2c6424d6",
     "body": ""},
    {"method": "GET", "path": "/api/v2/orders",
     "query": "request_id=9f86d081884c7d659a2feaa0c55ad015&status=paid", "body": ""},
    {"method": "POST", "path": "/oauth/token", "query": "",
     "body": "grant_type=authorization_code&code=SGVsbG8gV29ybGQhIFRoaXMgaXMgYSBiYXNlNjQgdG9rZW4="},
    {"method": "GET", "path": "/dvwa/login.php",
     "query": "PHPSESSID=abc1234567890123456789012", "body": ""},
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--v4", action="store_true", help="导出 112 维 features_v4_fixture.json")
    ap.add_argument("--v5", action="store_true", help="导出 120 维 features_v5_fixture.json")
    ap.add_argument("--v6", action="store_true", help="导出 128 维 features_v6_fixture.json")
    args = ap.parse_args()
    if sum([args.v4, args.v5, args.v6]) > 1:
        raise SystemExit("--v4 / --v5 / --v6 只能三选一")
    version = ("v6" if args.v6 else "v5" if args.v5
               else "v4" if args.v4 else "v3")
    uses = REQUESTS if version in ("v4", "v5", "v6") else REQUESTS[:N_V3]
    fx = FeatureExtractor(version=version)
    X = fx.transform_batch(uses)
    doc = {
        "feature_version": version,
        "feature_names": fx.names,
        "requests": uses,
        "features": [[round(float(x), 9) for x in row] for row in X],
    }
    out_name = f"features_{version}_fixture.json"
    p = os.path.abspath(os.path.join(ART, out_name))
    with open(p, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, indent=1)
    print(f"[out] {p}  {len(uses)} 请求 x {len(fx.names)} 维（{version}）")
    return 0


if __name__ == "__main__":
    sys.exit(main())