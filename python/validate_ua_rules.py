# -*- coding: utf-8 -*-
"""UA 作用域规则回归（report3 修复门禁项之二）。

rules replay（权威 Rust 实现）校验 UA 携带的攻击被 UA 作用域规则全拦、
UA 良性不误报。任意漏拦/误报返回非零退出码。

用法：
    py -3.10 -X utf8 validate_ua_rules.py [rules.json] [corpus.jsonl]
"""
import json
import os
import subprocess
import sys
import tempfile

BIN = r"E:\waf-target\release\waf-ai-proto.exe"
HERO = os.path.dirname(os.path.abspath(__file__))
RULES = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
    HERO, "artifacts", "rules_authoritative.json")
CORPUS = sys.argv[2] if len(sys.argv) > 2 else os.path.join(
    os.path.dirname(HERO), "traindata", "sqli_bypass_v3", "rules_ua_eval.jsonl")

rows = [json.loads(l) for l in open(CORPUS, encoding="utf-8") if l.strip()]
REQ_KEYS = ("method", "path", "query", "body", "ua", "referer", "cookie", "headers")
with tempfile.TemporaryDirectory(prefix="ua_rules_") as td:
    inp = os.path.join(td, "in.jsonl")
    outp = os.path.join(td, "out.jsonl")
    with open(inp, "w", encoding="utf-8") as f:
        for i, r in enumerate(rows):
            f.write(json.dumps({"id": f"case#{i}",
                                **{k: r.get(k) or "" for k in REQ_KEYS}},
                               ensure_ascii=False) + "\n")
    p = subprocess.run([BIN, "rules", "replay", "--rules", RULES,
                        "--in", inp, "--out", outp],
                       capture_output=True, text=True, errors="replace", timeout=600)
    print((p.stderr or "").strip().splitlines()[-1] if p.stderr.strip() else "")
    if p.returncode != 0:
        print("REPLAY FAILED rc=", p.returncode)
        print((p.stdout or "")[-2000:])
        sys.exit(1)
    res = {}
    for line in open(outp, encoding="utf-8"):
        o = json.loads(line)
        res[int(o["id"].split("#")[1])] = o
    atk = ben = hit_atk = hit_ben = 0
    for i, r in enumerate(rows):
        o = res[i]
        hits = o.get("hits") or []
        blocked = bool(o.get("block"))
        if r["label"] == 1:
            atk += 1
            if blocked:
                hit_atk += 1
            else:
                print("  MISS:", r["source"], r.get("ua", "")[:40])
        else:
            ben += 1
            if hits:
                hit_ben += 1
                print("  FP:",
                      r["source"], r.get("ua", "")[:40], [h.get("rule") for h in hits])
    print(f"[rules/ua] 攻击 {hit_atk}/{atk} 拦；良性 误报 {hit_ben}/{ben}")
    sys.exit(0 if (hit_atk == atk and hit_ben == 0) else 1)