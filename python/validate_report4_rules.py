# -*- coding: utf-8 -*-
"""report4 全案规则回归：URL 引号/空白/换行、Referer UNION 变体、Cookie 矩阵。
攻击须阻断、良性/对照须放行；rules replay（权威 Rust 实现）校验。
"""
import json
import os
import subprocess
import sys
import tempfile

BIN = r"E:\waf-target\release\waf-ai-proto.exe"
RULES = r"F:\waf\python\artifacts\rules_authoritative.json"

LOGIN = dict(method="POST", path="/sql/sql/Less-19/",
             data="uname=Dumb&passwd=Dumb&submit=Submit")
REQ_KEYS = ("method", "path", "query", "body", "ua", "referer", "cookie", "headers")

# or / cookie 攻击由监督模型负责，规则层不拦（full 版规则 scope 不含 referer/cookie）
CASES = [
    # (期望阻断? True==规则应拦 / False==规则不应拦（属模型职责）)
    ("URL quote",       dict(query="id=1%27"), True),
    ("URL quote_space", dict(query="id=1%27%20"), True),
    ("URL quote_nl",    dict(query="id=1%27%0a"), True),
    ("URL benign",      dict(query="id=1"), False),
    ("URL like_ok",     dict(query="q=it's"), False),
    ("Ref union",       dict(**LOGIN, headers={"Referer": "http://x/1' union select 1-- -"}), True),
    ("Ref union_all",   dict(**LOGIN, headers={"Referer": "http://x/1' union all select 1-- -"}), True),
    ("Ref union_cmt",   dict(**LOGIN, headers={"Referer": "http://x/1' union/**/select 1-- -"}), True),
    ("Ref union_upper", dict(**LOGIN, headers={"Referer": "http://x/1' UNION SELECT 1-- -"}), True),
    ("Ref or_ctrl",     dict(**LOGIN, headers={"Referer": "http://x/1' or 1=1-- -"}), False),
    ("Ref benign",      dict(**LOGIN, headers={"Referer": "https://www.google.com/"}), False),
    ("Cookie uname1",   dict(path="/sql/sql/Less-20/", headers={"Cookie": "uname=1"}), False),
    ("Cookie dumb",     dict(path="/sql/sql/Less-20/", headers={"Cookie": "uname=Dumb"}), False),
    ("Cookie x1",       dict(path="/sql/sql/Less-20/", headers={"Cookie": "x=1"}), False),
    ("Cookie foobar",   dict(path="/sql/sql/Less-20/", headers={"Cookie": "foo=bar"}), False),
    ("Cookie fooabcd",  dict(path="/sql/sql/Less-20/", headers={"Cookie": "foo=abcd"}), False),
    ("Cookie phpsess",  dict(path="/sql/sql/Less-20/", headers={"Cookie": "PHPSESSID=abc123"}), False),
    ("Cookie atk",      dict(path="/sql/sql/Less-20/", headers={"Cookie": "uname=1' or 1=1-- -"}), False),
    ("UA atk",          dict(query="id=1", headers={"User-Agent": "1' or 1=1-- -"}), True),
]

with tempfile.TemporaryDirectory(prefix="r4_") as td:
    inp, outp = os.path.join(td, "in.jsonl"), os.path.join(td, "out.jsonl")
    with open(inp, "w", encoding="utf-8") as f:
        for i, (name, kw, want) in enumerate(CASES):
            hdr = kw.get("headers") or {}
            r = {
                "method": kw.get("method", "GET"),
                "path": kw.get("path", "/sql/sql/Less-1/"),
                "query": kw.get("query", ""),
                "body": kw.get("data", ""),
                "ua": hdr.get("User-Agent", "curl/8.22.0"),
                "referer": hdr.get("Referer", ""),
                "cookie": hdr.get("Cookie", ""),
                "headers": ("x-forwarded-for: " + hdr["X-Forwarded-For"]
                            if "X-Forwarded-For" in hdr else ""),
            }
            f.write(json.dumps({"id": f"c#{i}", **r}, ensure_ascii=False) + "\n")
    p = subprocess.run([BIN, "rules", "replay", "--rules", RULES, "--in", inp, "--out", outp],
                       capture_output=True, text=True, errors="replace", timeout=600)
    if p.returncode != 0:
        print("REPLAY FAILED", p.returncode, (p.stderr or "")[-500:])
        sys.exit(1)
    res = {}
    for line in open(outp, encoding="utf-8"):
        o = json.loads(line)
        res[o["id"]] = o
    bad = 0
    for i, (name, kw, want) in enumerate(CASES):
        got = bool(res[f"c#{i}"].get("block"))
        ok = (got == want)
        bad += 0 if ok else 1
        print(f"  [{'OK' if ok else 'XX'}] {name:16} blocked={got} want={want}")
    print(f"[report4/rules] {'PASS' if bad == 0 else f'FAIL({bad} 项不符)'}")
    sys.exit(0 if bad == 0 else 1)