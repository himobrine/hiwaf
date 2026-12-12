# -*- coding: utf-8 -*-
"""权威攻击语料在现役阈值 0.42 下的漏放验证（val Identify 0.42 manual 修复后）。"""
import json, os, sys, glob
sys.path.insert(0, r"F:\waf\python")
import numpy as np
import onnxruntime as ort
from features import FeatureExtractor
from eval_bypass_v3 import probs

ART = r"F:\waf\python\artifacts"
THR = 0.42
CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
fx = FeatureExtractor(version="v4")
sess = ort.InferenceSession(os.path.join(ART, "xgboost_v20261015_001.onnx"),
                            providers=["CPUExecutionProvider"])


def score_of(r):
    req = {"method": r.get("method", "GET"), "path": r.get("path", ""),
           "query": r.get("query", ""), "body": r.get("body", ""),
           "cookie": "", "ua": CHROME, "referer": "", "headers": ""}
    X = np.asarray(fx.transform(req), dtype=np.float32)[None, :]
    p = probs(sess, X)[0]
    return float(1.0 - p[0])


files = [
    (r"F:\waf\traindata\sqli_bypass_v3\eval_attack.jsonl", "SQLi绕过-eval"),
    (r"F:\waf\traindata\sqli_bypass_v3\eval_report.jsonl", "report1原文"),
    (r"F:\waf\traindata\domxss_v4\eval_attack.jsonl", "DOM XSS-eval"),
]
for path, label in files:
    rows = [json.loads(l) for l in open(path, encoding="utf-8") if l.strip()]
    miss = []
    for r in rows:
        s = score_of(r)
        if s < THR:
            miss.append((s, r.get("path", ""), (r.get("query") or r.get("body") or "")[:60]))
    print(f"{label:16} n={len(rows):3}  0.42漏放={len(miss)}")
    for s, p, q in miss[:6]:
        print(f"    MISS s={s:.3f} {p}?{q}")

# header 攻击（走模型也应高，但规则通道已兜底）
he = r"F:\waf\traindata\sqli_bypass_v3\eval_header_attack.jsonl"
rows = [json.loads(l) for l in open(he, encoding="utf-8") if l.strip()]
miss = [r for r in rows if score_of({k: r.get(k, "") for k in ("method","path","query","body")}) < THR]
print(f"header攻击       n={len(rows):3}  0.42漏放={len(miss)}（这些由规则通道 scope=cookie/headers 兜底）")