# -*- coding: utf-8 -*-
"""header-scope 新规则回归：Cookie/XFF 攻击应拦，良性 Cookie/XFF/UA/Referer 不误报。"""
import json
import os
import subprocess
import sys
import tempfile

BIN = r"E:\waf-target\release\waf-ai-proto.exe"
RULES = r"F:\waf\python\artifacts\rules_authoritative.json"
REQ_KEYS = ("method", "path", "query", "body", "ua", "referer", "cookie", "headers")

CASES = [
    ("Ck atk or",      dict(path="/sql/sql/Less-20/", headers={"Cookie": "uname=1' or 1=1-- -"}), True),
    ("Ck atk quote",   dict(path="/sql/sql/Less-20/", headers={"Cookie": "uname=1'"}), True),
    ("Ck atk union",   dict(path="/sql/sql/Less-20/", headers={"Cookie": "uname=1' union select 1-- -"}), True),
    ("Ck atk ||",      dict(path="/sql/sql/Less-20/", headers={"Cookie": "uname=0'||'a'='a"}), True),
    ("XFF atk or",     dict(query="id=1", headers={"X-Forwarded-For": "1' or 1=1-- -"}), True),
    ("XFF atk union",  dict(query="id=1", headers={"X-Forwarded-For": "1' union select 1-- -"}), True),
    ("Ref atk union",  dict(method="POST", path="/sql/sql/Less-19/", data="a=1",
                            headers={"Referer": "http://x/1' union/**/select 1-- -"}), True),
    ("Ck benign1",     dict(path="/sql/sql/Less-20/", headers={"Cookie": "uname=1"}), False),
    ("Ck benign2",     dict(path="/sql/sql/Less-20/", headers={"Cookie": "foo=bar"}), False),
    ("Ck benign3",     dict(path="/sql/sql/Less-20/", headers={"Cookie": "PHPSESSID=abc123"}), False),
    ("XFF benign",     dict(query="id=1", headers={"X-Forwarded-For": "1.2.3.4"}), False),
    ("UA benign",      dict(query="id=1", headers={"User-Agent":
                          "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"}), False),
    ("Ref benign",     dict(method="POST", path="/sql/sql/Less-19/", data="a=1",
                            headers={"Referer": "https://www.google.com/"}), False),
]

with tempfile.TemporaryDirectory(prefix="hdr_") as td:
    inp, outp = os.path.join(td, "in.jsonl"), os.path.join(td, "out.jsonl")
    with open(inp, "w", encoding="utf-8") as f:
        for i, (name, kw, want) in enumerate(CASES):
            hdr = kw.get("headers") or {}
            r = {"method": kw.get("method", "GET"), "path": kw.get("path", "/sql/sql/Less-1/"),
                 "query": kw.get("query", ""), "body": kw.get("data", ""),
                 "ua": hdr.get("User-Agent", "curl/8.22.0"),
                 "referer": hdr.get("Referer", ""), "cookie": hdr.get("Cookie", ""),
                 "headers_text": ("x-forwarded-for: " + hdr["X-Forwarded-For"]
                                  if "X-Forwarded-For" in hdr else "")}
            f.write(json.dumps({"id": f"c#{i}", **r}, ensure_ascii=False) + "\n")
    p = subprocess.run([BIN, "rules", "replay", "--rules", RULES, "--in", inp, "--out", outp],
                       capture_output=True, text=True, errors="replace", timeout=600)
    res = {}
    for line in open(outp, encoding="utf-8"):
        o = json.loads(line)
        res[o["id"]] = o
    bad = 0
    for i, (name, kw, want) in enumerate(CASES):
        got = bool(res[f"c#{i}"].get("block"))
        ok = got == want
        bad += 0 if ok else 1
        print(f"  [{'OK' if ok else 'XX'}] {name:13} blocked={got} want={want}")
    print(f"[header-rules] {'PASS' if bad == 0 else f'FAIL({bad})'}")
    sys.exit(0 if bad == 0 else 1)