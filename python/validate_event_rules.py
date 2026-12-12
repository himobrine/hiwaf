# -*- coding: utf-8 -*-
"""事件属性规则回归：report11 事件必须 block；良性 on 前缀文本不误伤。"""
import json
import os
import subprocess
import sys
import tempfile

BIN = r"E:\waf-target\release\waf-ai-proto.exe"
RULES = sys.argv[1] if len(sys.argv) > 1 else r"F:\waf\python\artifacts\rules_authoritative.json"
CASES = [
    ("button_ontoggle", "name=<button ontoggle=document.body.innerText='x'>", True),
    ("details_ontoggle", "name=<details open ontoggle=document.title=1>", True),
    ("svg_pointerover", "name=<svg onpointerover=document.title=1>", True),
    ("animationstart", "name=<x onanimationstart=document.title=1>", True),
    ("img_onerror", "name=<img src=x onerror=alert(1)>", True),
    ("online_benign", "online=true", False),
    ("one_time_benign", "one-time password", False),
    ("on_duty_benign", "user is on duty", False),
]
with tempfile.TemporaryDirectory(prefix="evt_") as td:
    inp, outp = os.path.join(td, "in.jsonl"), os.path.join(td, "out.jsonl")
    with open(inp, "w", encoding="utf-8") as f:
        for i, (name, q, want) in enumerate(CASES):
            f.write(json.dumps({"id": f"c{i}", "method": "GET", "path": "/xss/",
                                "query": q, "body": "", "ua": "curl/8.22.0",
                                "referer": "", "cookie": "", "headers_text": "",
                                "upload": ""}, ensure_ascii=False) + "\n")
    p = subprocess.run([BIN, "rules", "replay", "--rules", RULES, "--in", inp, "--out", outp],
                       capture_output=True, text=True, errors="replace", timeout=300)
    if p.returncode != 0:
        print("REPLAY FAILED", p.returncode, (p.stderr or "")[-1000:])
        sys.exit(1)
    res = {o["id"]: o for o in (json.loads(l) for l in open(outp, encoding="utf-8"))}
    bad = 0
    for i, (name, q, want) in enumerate(CASES):
        o = res[f"c{i}"]
        got = bool(o.get("block"))
        ok = got == want
        bad += 0 if ok else 1
        hits = [h.get("rule") for h in (o.get("hits") or [])]
        print(f"  [{'OK' if ok else 'XX'}] {name:16} blocked={got} want={want} {hits}")
    print(f"[event-rule] {'PASS' if bad == 0 else f'FAIL({bad})'}")
    sys.exit(0 if bad == 0 else 1)