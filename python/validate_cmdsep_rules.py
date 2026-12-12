# -*- coding: utf-8 -*-
"""report5 命令分隔符规则回归：攻击(裸 &/已知命令)全拦 + 常规 & 参数不误报。"""
import json
import os
import subprocess
import sys
import tempfile

BIN = r"E:\waf-target\release\waf-ai-proto.exe"
RULES = r"F:\waf\python\artifacts\rules_authoritative.json"
REQ_KEYS = ("method", "path", "query", "body", "ua", "referer", "cookie", "headers")

LOGIN_KEYS = ("method", "path", "query", "body", "ua", "referer", "cookie", "headers")

CASES = [
    # 攻击（应 block）
    ("DVWA benign",       dict(path="/dvwa/vulnerabilities/exec/", body="ip=127.0.0.1&Submit=Submit"), False),
    ("amp_whoami",        dict(path="/dvwa/vulnerabilities/exec/", body="ip=127.0.0.1&whoami"), True),
    ("amp_whoami_q",      dict(query="ip=127.0.0.1%26whoami"), True),
    ("amp_space_echo",    dict(body="ip=127.0.0.1 & echo PWNED"), True),
    ("amp_ipconfig",      dict(body="ip=127.0.0.1&ipconfig"), True),
    ("amp_type",          dict(body=r"ip=127.0.0.1&type C:\Windows\win.ini"), True),
    ("amp_net_user",      dict(body="ip=127.0.0.1&net user"), True),
    ("amp_net_admin",     dict(body="ip=127.0.0.1&net localgroup administrators"), True),
    ("semi_whoami",       dict(query="ip=127.0.0.1;whoami"), True),
    ("pipe_whoami",       dict(query="ip=127.0.0.1|whoami"), True),
    ("dblamp_whoami",     dict(query="ip=127.0.0.1&&whoami"), True),
    ("amp_powershell",    dict(query="cmd=1&powershell.exe"), True),
    # FP 护栏（应放行）
    ("fp_multi_param",    dict(query="a=1&b=2"), False),
    ("fp_page_size",      dict(query="page=1&size=10"), False),
    ("fp_query_lang",     dict(query="q=hello&lang=zh-CN"), False),
    ("fp_trio",           dict(query="x=1&y=2&z=admin"), False),
    ("fp_sid",            dict(query="sid=abc123&theme=dark"), False),
    ("fp_referer_normal", dict(method="POST", path="/dvwa/exec/", body="ip=127.0.0.1",
                               headers={"Referer": "http://x/a.php?foo=1&bar=2"}), False),
]

with tempfile.TemporaryDirectory(prefix="dvwa_") as td:
    inp, outp = os.path.join(td, "in.jsonl"), os.path.join(td, "out.jsonl")
    with open(inp, "w", encoding="utf-8") as f:
        for i, (name, kw, want) in enumerate(CASES):
            hdr = kw.get("headers") or {}
            r = {"method": kw.get("method", "GET"),
                 "path": kw.get("path", "/dvwa/vulnerabilities/exec/"),
                 "query": kw.get("query", ""), "body": kw.get("body", ""),
                 "ua": hdr.get("User-Agent", "curl/8.22.0"),
                 "referer": hdr.get("Referer", ""), "cookie": hdr.get("Cookie", ""),
                 "headers_text": ""}
            f.write(json.dumps({"id": f"c#{i}", **r}, ensure_ascii=False) + "\n")
    p = subprocess.run([BIN, "rules", "replay", "--rules", RULES, "--in", inp, "--out", outp],
                       capture_output=True, text=True, errors="replace", timeout=600)
    if p.returncode != 0:
        print("REPLAY FAILED", p.returncode, (p.stderr or "")[-600:])
        sys.exit(1)
    res = {}
    for line in open(outp, encoding="utf-8"):
        o = json.loads(line)
        res[o["id"]] = o
    bad = 0
    for i, (name, kw, want) in enumerate(CASES):
        got = bool(res[f"c#{i}"].get("block"))
        ok = got == want
        bad += 0 if ok else 1
        print(f"  [{'OK' if ok else 'XX'}] {name:18} blocked={got} want={want}")
    print(f"[cmdsep] {'PASS' if bad == 0 else f'FAIL({bad})'}")
    sys.exit(0 if bad == 0 else 1)