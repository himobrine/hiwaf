# -*- coding: utf-8 -*-
"""Cookie/Headers 命令拼接规则回归（Rust 权威 replay）。"""
import json
import os
import subprocess
import sys
import tempfile

BIN = r"E:\waf-target\release\waf-ai-proto.exe"
RULES = sys.argv[1] if len(sys.argv) > 1 else r"F:\waf\python\artifacts\rules_authoritative.json"
CASES = [
    ("cookie_whoami", {"method": "GET", "path": "/x", "cookie": "x=; whoami"}, True),
    ("cookie_pipe_id", {"method": "GET", "path": "/x", "cookie": "x=| id"}, True),
    ("cookie_backtick", {"method": "GET", "path": "/x", "cookie": "x=`uname -a`"}, True),
    ("header_whoami", {"method": "GET", "path": "/x",
                       "headers_text": "x-forwarded-for: ; whoami"}, True),
    ("header_pipe_id", {"method": "GET", "path": "/x",
                        "headers_text": "x-forwarded-for: | id"}, True),
    ("cookie_traversal", {"method": "GET", "path": "/x",
                          "cookie": "x=..\\..\\windows\\win.ini"}, True),
    ("header_traversal", {"method": "GET", "path": "/x",
                          "headers_text": "x-forwarded-for: ../../etc/passwd"}, True),
    ("header_xss", {"method": "GET", "path": "/x",
                    "headers_text": "x-forwarded-for: <details open ontoggle=document.title=1>"}, True),
    ("cookie_xss", {"method": "GET", "path": "/x",
                    "cookie": "x=<img src=x onerror=alert(1)>"}, True),
    ("cookie_benign", {"method": "GET", "path": "/x",
                       "cookie": "PHPSESSID=abc123; security=low"}, False),
    ("header_benign", {"method": "GET", "path": "/x",
                       "headers_text": "x-forwarded-for: 10.0.0.1, 198.51.100.2"}, False),
    ("header_jwt", {"method": "GET", "path": "/x",
                    "headers_text": "authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def"}, False),
]
KEYS = ("method", "path", "query", "body", "ua", "referer", "cookie",
        "headers_text", "upload")
with tempfile.TemporaryDirectory(prefix="hdrcmd_") as td:
    inp, outp = os.path.join(td, "in.jsonl"), os.path.join(td, "out.jsonl")
    with open(inp, "w", encoding="utf-8") as f:
        for i, (name, req, want) in enumerate(CASES):
            f.write(json.dumps({"id": f"c{i}", **{k: req.get(k) or "" for k in KEYS}},
                               ensure_ascii=False) + "\n")
    p = subprocess.run([BIN, "rules", "replay", "--rules", RULES, "--in", inp, "--out", outp],
                       capture_output=True, text=True, errors="replace", timeout=300)
    if p.returncode != 0:
        print("REPLAY FAILED", p.returncode, (p.stderr or "")[-1000:])
        sys.exit(1)
    res = {o["id"]: o for o in (json.loads(l) for l in open(outp, encoding="utf-8"))}
    bad = 0
    for i, (name, req, want) in enumerate(CASES):
        o = res[f"c{i}"]
        got = bool(o.get("block"))
        ok = got == want
        bad += 0 if ok else 1
        hits = [h.get("rule") for h in (o.get("hits") or [])]
        print(f"  [{'OK' if ok else 'XX'}] {name:16} blocked={got} want={want} {hits}")
    print(f"[cookie-header-cmd] {'PASS' if bad == 0 else f'FAIL({bad})'}")
    sys.exit(0 if bad == 0 else 1)