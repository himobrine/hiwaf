# -*- coding: utf-8 -*-
"""离线回放：最近代理日志里带 opaque token 的请求，对比 v5 现役 vs v6 候选。

只读 raw jsonl；不写现役策略。
输出：
  * block→allow 清单（预期是正常 token；检查是否有规则命中）
  * allow→block 清单（检查是否新增误拦）
"""
from __future__ import annotations

import glob
import json
import os
import sys

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from features import (FeatureExtractor, _is_opaque_value, _is_tokenish_param,
                      _param_pairs)  # noqa: E402
from eval_bypass_v3 import probs  # noqa: E402
from rule_replay import rule_blocks  # noqa: E402

LIVE = os.path.join(HERE, "artifacts", "xgboost_v20261015_001.onnx")
CAND = os.path.join(HERE, "artifacts", "staging", "waf2026_v6", "model.onnx")
THR = 0.42
RAW = os.path.join(ROOT, "traindata", "proxy", "raw-*.jsonl")
# 与 proxy filters.rs header_texts 的白名单一致（模型/规则的 headers 输入）
EXTRA = {"x-forwarded-for", "x-real-ip", "x-forwarded-host", "forwarded",
         "x-api-key", "authorization", "x-original-url", "x-rewrite-url"}


def has_opaque(rec):
    q = rec.get("query") or ""
    b = rec.get("body") or ""
    for k, v in _param_pairs(q) + _param_pairs(b):
        if _is_opaque_value(v, _is_tokenish_param(k)):
            return True
    return False


def to_req(rec):
    headers = rec.get("headers") or []
    cookie = ""
    hdr = []
    for pair in headers:
        if not pair:
            continue
        n, _, v = str(pair[0]), "", str(pair[1]) if len(pair) > 1 else ""
        low = n.lower()
        if low == "cookie":
            cookie = v
        elif low in EXTRA and v:
            hdr.append(f"{n}: {v}")
    return {
        "method": rec.get("method", "GET"), "path": rec.get("path", ""),
        "query": rec.get("query", ""), "body": rec.get("body", ""),
        "cookie": cookie, "ua": rec.get("ua", ""), "referer": rec.get("referer", ""),
        "headers": "\n".join(hdr),
    }


def main() -> int:
    import onnxruntime as ort
    rows = []
    for p in sorted(glob.glob(RAW)):
        for line in open(p, encoding="utf-8", errors="replace"):
            if not line.strip():
                continue
            try:
                r = json.loads(line)
            except Exception:
                continue
            if r.get("method") not in ("GET", "POST", "PUT", "PATCH"):
                continue
            if not has_opaque(r):
                continue
            rows.append(r)
    print(f"[replay] opaque-token 请求 {len(rows)} 条")
    if not rows:
        return 0
    reqs = [to_req(r) for r in rows]
    rb = rule_blocks(reqs)

    def scores(path, ver):
        s = ort.InferenceSession(path, providers=["CPUExecutionProvider"])
        fx = FeatureExtractor(version=ver)
        X = np.asarray(fx.transform_batch(reqs), dtype=np.float32)
        return 1.0 - probs(s, X)[:, 0]

    s5 = scores(LIVE, "v5")
    s6 = scores(CAND, "v6")
    changed = 0
    for r, sc5, sc6, b in zip(rows, s5, s6, rb):
        old = bool(r.get("pred", {}).get("action") == "block")
        new = bool((sc6 >= THR) or b)
        if old == new:
            continue
        changed += 1
        print(f"  {'block→allow' if old else 'allow→block'} "
              f"v5={sc5:.3f} v6={sc6:.3f} rule={b} "
              f"{r.get('method')} {r.get('path')}?{(r.get('query') or r.get('body'))[:120]}")
    print(f"[replay] 决策变化 {changed} 条（block→allow 为正常 token 修复；"
          f"allow→block 需逐条核查）")
    return 0


if __name__ == "__main__":
    sys.exit(main())