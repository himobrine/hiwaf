# -*- coding: utf-8 -*-
"""report9 规则回归：GBK/非法多字节+引号 全拦；良性与合法 UTF-8 不误伤。"""
import json, os, subprocess, sys, tempfile
BIN = r"E:\waf-target\release\waf-ai-proto.exe"
RULES = r"F:\waf\python\artifacts\rules_authoritative.json"

CASES = [
    ("gbk_bf_quote",    "id=1%bf%27&Submit=Submit", True),
    ("gbk_df_quote",    "id=1%df%27&Submit=Submit", True),
    ("gbk_c0_quote",    "id=1%c0%27&Submit=Submit", True),
    ("gbk_bf_space",    "id=1%bf%27%20&Submit=Submit", True),
    ("gbk_bf_or",       "id=1%bf%27or%271%27=%271&Submit=Submit", True),
    ("gbk_bf_union",    "id=-1%bf%27union%20select%201,2--%20-&Submit=Submit", True),
    ("quote",           "id=1%27&Submit=Submit", True),
    ("or_1_1",          "id=1%27%20or%201=1--%20-&Submit=Submit", True),
    ("benign",          "id=1&Submit=Submit", False),
    ("cjk_noquote",     "q=%E4%B8%AD%E6%96%87&Submit=Submit", False),
    ("cjk_quote",       "q=%E4%B8%AD%E6%96%87%27&Submit=Submit", False),
    ("name_bf",         "name=1%bf%27&Submit=Submit", True),
]

with tempfile.TemporaryDirectory(prefix="r9_") as td:
    inp, outp = os.path.join(td, "in.jsonl"), os.path.join(td, "out.jsonl")
    with open(inp, "w", encoding="utf-8") as f:
        for i, (name, qs, want) in enumerate(CASES):
            f.write(json.dumps({"id": f"c{i}", "method": "GET",
                                "path": "/dvwa/vulnerabilities/sqli/",
                                "query": qs, "body": "", "ua": "curl/8.22.0",
                                "referer": "", "cookie": "", "headers_text": "", "upload": ""},
                               ensure_ascii=False) + "\n")
    p = subprocess.run([BIN, "rules", "replay", "--rules", RULES, "--in", inp, "--out", outp],
                       capture_output=True, text=True, errors="replace", timeout=600)
    if p.returncode != 0:
        print("REPLAY FAILED", p.returncode, (p.stderr or "")[-800:])
        sys.exit(1)
    res = {}
    for line in open(outp, encoding="utf-8"):
        o = json.loads(line)
        res[o["id"]] = o
    bad = 0
    for i, (name, qs, want) in enumerate(CASES):
        got = bool(res[f"c{i}"].get("block"))
        hits = [h.get("rule") for h in (res[f"c{i}"].get("hits") or [])]
        ok = got == want
        bad += 0 if ok else 1
        print(f"  [{'OK' if ok else 'XX'}] {name:14} blocked={got} want={want}  {hits}")
    print(f"[report9] {'PASS' if bad == 0 else f'FAIL({bad})'}")
    sys.exit(0 if bad == 0 else 1)