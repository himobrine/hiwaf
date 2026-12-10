# -*- coding: utf-8 -*-
"""导出 v3 特征跨语言一致性固件（Python 权威值）-> artifacts/features_v3_fixture.json。

用途：rust/tests/features_v3.rs 读回该文件，对每条请求用 `features::extract` 重算
96 维并断言与 Python 逐位一致（这对 report1 修复新增的 G/H 组特征尤其重要）。

用法：
    py -3.10 export_features_fixture.py
    cd rust && cargo test  (或 rust/build.bat test)
"""
from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from features import FeatureExtractor  # noqa: E402

ART = os.path.join(HERE, "artifacts")
OUT = os.path.join(ART, "features_v3_fixture.json")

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
]


def main() -> int:
    fx = FeatureExtractor(version="v3")
    X = fx.transform_batch(REQUESTS)
    doc = {
        "feature_version": "v3",
        "feature_names": fx.names,
        "requests": REQUESTS,
        "features": [[round(float(x), 9) for x in row] for row in X],
    }
    p = os.path.abspath(OUT)
    with open(p, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, indent=1)
    print(f"[out] {p}  {len(REQUESTS)} 请求 x {len(fx.names)} 维（v3）")
    return 0


if __name__ == "__main__":
    sys.exit(main())