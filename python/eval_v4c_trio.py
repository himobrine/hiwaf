# -*- coding: utf-8 -*-
"""v4c 三连评估：富文本误报 / SQLi 绕过 / DOM XSS。"""
import json, sys, os
sys.path.insert(0, r"F:\waf\python")
import numpy as np
import onnxruntime as ort
from features import FeatureExtractor
from eval_bypass_v3 import probs

THR = 0.42
fx = FeatureExtractor(version="v4")
MODEL = r"F:\waf\python\artifacts\staging\waf2026_v4e\model.onnx"
s = ort.InferenceSession(MODEL, providers=["CPUExecutionProvider"])
CH = "Mozilla/5.0 Chrome/120"


def scofa(r):
    req = {"method": r.get("method", "GET"), "path": r.get("path", ""),
           "query": r.get("query", ""), "body": r.get("body", ""),
           "cookie": "", "ua": CH, "referer": "", "headers": ""}
    X = np.asarray(fx.transform(req), dtype=np.float32)[None, :]
    p = probs(s, X)[0]
    return float(1.0 - p[0])


# 1) 富文本良性留出
rows = [json.loads(l) for l in open(r"F:\waf\traindata\richtext_benign\eval_benign.jsonl",
                                    encoding="utf-8") if l.strip()]
fp = [scofa(r) for r in rows]
n_fp = sum(1 for x in fp if x >= THR)
print(f"[richtext] 留出 {len(rows)}，0.42 误报 {n_fp} ({n_fp/len(rows)*100:.1f}%)  max={max(fp):.3f}")

# 2) 完整守护：原始良性（不能因升维而误伤）
ben = [json.loads(l) for l in open(r"F:\waf\traindata\sqli_bypass_v3\eval_benign.jsonl",
                                   encoding="utf-8") if l.strip()]
n_b = sum(1 for r in ben if scofa(r) >= THR)
print(f"[sqli-eval-benign] {len(ben)} 条，误报 {n_b}")

# 3) SQLi 攻击
for name in ("eval_attack", "eval_report"):
    atk = [json.loads(l) for l in open(
        rf"F:\waf\traindata\sqli_bypass_v3\{name}.jsonl", encoding="utf-8") if l.strip()]
    miss = sum(1 for r in atk if scofa(r) < THR)
    print(f"[{name}] {len(atk)} 条，0.42 漏放 {miss}")

# 4) DOM XSS
dom = [json.loads(l) for l in open(r"F:\waf\traindata\domxss_v4\eval_attack.jsonl",
                                   encoding="utf-8") if l.strip()]
miss = [r for r in dom if scofa(r) < THR]
print(f"[domxss-attack] {len(dom)} 条，0.42 漏放 {len(miss)}")
for r in miss:
    print(f"    MISS {r.get('query') or r.get('body','')[:50]}")