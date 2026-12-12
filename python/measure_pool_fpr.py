# -*- coding: utf-8 -*-
"""在 calibration_pool（12k）上量现役规则集（112 条）的阻断误报，打印各规则命中数。"""
import json, math, os, subprocess, sys, tempfile
sys.path.insert(0, r"F:\waf\python")
from service import toolchain

POOL = r"F:\waf\python\artifacts\models\supervised\gen-0010-61466ab0948c\calibration_pool.jsonl"
RULES = r"F:\waf\python\artifacts\rules_authoritative.json"
REQ_KEYS = ("method", "path", "query", "body", "ua", "referer", "cookie", "headers")

rows = [json.loads(l) for l in open(POOL, encoding="utf-8") if l.strip()]
with tempfile.TemporaryDirectory(prefix="pool_fp_") as td:
    inp, outp = os.path.join(td, "in.jsonl"), os.path.join(td, "out.jsonl")
    with open(inp, "w", encoding="utf-8") as f:
        for i, r in enumerate(rows):
            f.write(json.dumps({"id": f"p{i}", **{k: r.get(k) or "" for k in REQ_KEYS},
                                "headers_text": ""}, ensure_ascii=False) + "\n")
    p = toolchain.run_proto(["rules", "replay", "--rules", RULES, "--in", inp, "--out", outp],
                            timeout=1800)
    counts = {}
    n = n_block = 0
    for line in open(outp, encoding="utf-8"):
        o = json.loads(line)
        n += 1
        if o.get("block"):
            n_block += 1
            for h in o.get("hits") or []:
                if h.get("action") == "block":
                    counts[h["rule"]] = counts.get(h["rule"], 0) + 1
    pnt = n_block / max(1, n)
    z = 1.959963984540054
    upper = (pnt + z*z/(2*n) + z*math.sqrt(pnt*(1-pnt)/n + z*z/(4*n*n))) / (1 + z*z/n)
    print(f"[pool] n={n} block={n_block} FPR={pnt*100:.4f}% Wilson95={upper*100:.4f}% "
          f"(cap 0.4%) {'OK' if upper <= 0.004 else 'OVER'}")
    for rule, c in sorted(counts.items(), key=lambda kv: -kv[1]):
        print(f"   {rule:30} {c}")