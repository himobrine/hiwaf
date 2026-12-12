# -*- coding: utf-8 -*-
"""评估：现役 v4b 对富文本良性留出的误报基线（0.42 阈值）。"""
import json, sys, os
sys.path.insert(0, r"F:\waf\python")
import numpy as np
import onnxruntime as ort
from features import FeatureExtractor
from eval_bypass_v3 import probs

THR = 0.42
fx = FeatureExtractor(version="v4")
s = ort.InferenceSession(r"F:\waf\python\artifacts\xgboost_v20261015_001.onnx",
                         providers=["CPUExecutionProvider"])
CH = "Mozilla/5.0 Chrome/120"

rows = [json.loads(l) for l in open(r"F:\waf\traindata\richtext_benign\eval_benign.jsonl",
                                    encoding="utf-8") if l.strip()]
fp = []
for r in rows:
    req = {"method": r.get("method", "GET"), "path": r.get("path", ""),
           "query": r.get("query", ""), "body": r.get("body", ""),
           "cookie": "", "ua": CH, "referer": "", "headers": ""}
    X = np.asarray(fx.transform(req), dtype=np.float32)[None, :]
    p = probs(s, X)[0]
    sc = float(1.0 - p[0])
    if sc >= THR:
        fp.append((sc, r.get("query") or r.get("body", "")))
fp.sort(reverse=True)
print(f"[v4b baseline] 富文本良性留出 {len(rows)} 条，0.42 阈值误报 {len(fp)} ({len(fp)/len(rows)*100:.1f}%)")
for sc, q in fp[:8]:
    print(f"   FP s={sc:.3f}  {q[:80]}")