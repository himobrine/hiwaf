# -*- coding: utf-8 -*-
"""导出特征跨语言一致性固件（Python 权威值）。

* 默认：**v3**（96 维，前 24 条 SQLi/头部注入用例）→ `artifacts/features_v3_fixture.json`；
* `--v4`：**v4**（112 维，含 I 组 DOM-sink + J 组路径形态用例）→ `artifacts/features_v4_fixture.json`。

用途：`rust/tests/features_v3.rs` 读回对应文件，对每条请求用 `features::extract`
（v3）或 `features::extract_v4`（v4）重算并断言与 Python 逐位一致。

用法：
    py -3.10 export_features_fixture.py          # v3
    py -3.10 export_features_fixture.py --v4     # v4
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
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--v4", action="store_true", help="导出 112 维 features_v4_fixture.json")
    args = ap.parse_args()
    version = "v4" if args.v4 else "v3"
    uses = REQUESTS if args.v4 else REQUESTS[:N_V3]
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