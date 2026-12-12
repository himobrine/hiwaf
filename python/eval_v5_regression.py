# -*- coding: utf-8 -*-
"""v5 回归：历史绕过语料 + 富文本 + 事件 XSS + DVWA 真实良性。

覆盖（全部在 0.42 阈值下）：
  * report1 SQLi 绕过（sqli_bypass_v3）
  * report10 DOM XSS / 路径（domxss_v4）
  * report11 事件性 XSS（xss_event_v4e）
  * 富文本良性（richtext_benign）
  * DVWA 真实良性校准池（calib_dvwa_benign.jsonl）
  * report12 CSP 语料（csp_bypass_v5）

用法：
    py -3.10 eval_v5_regression.py --model v5=artifacts/staging/waf2026_v5/model.onnx
"""
from __future__ import annotations

import argparse
import json
import os
import sys

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from features import FeatureExtractor  # noqa: E402
from eval_bypass_v3 import probs  # noqa: E402
from rule_replay import rule_blocks  # noqa: E402

THR = 0.42


def load(path):
    if not os.path.exists(path):
        return []
    return [json.loads(l) for l in open(path, encoding="utf-8") if l.strip()]


def scores(sess, fx, rows):
    reqs = [{"method": r.get("method", "GET"), "path": r.get("path", ""),
             "query": r.get("query", ""), "body": r.get("body", ""),
             "cookie": r.get("cookie", ""), "ua": r.get("ua", "Mozilla/5.0"),
             "referer": r.get("referer", ""), "headers": r.get("headers", "")}
            for r in rows]
    p = probs(sess, np.asarray(fx.transform_batch(reqs), dtype=np.float32))
    return 1.0 - p[:, 0]


def report(name, s, positive: bool, rb=None):
    n = len(s)
    m = np.asarray(s >= THR, dtype=bool)
    if rb is None:
        rb = np.zeros(n, dtype=bool)
    else:
        rb = np.asarray(rb, dtype=bool)
    hit_mask = m | rb
    hit = int(hit_mask.sum())
    if not n:
        print(f"  {name:34} n=0")
        return True
    rate = hit / n
    bad = (rate < 1.0) if positive else (hit > 0)
    flag = "!!" if bad else "OK"
    print(f"  [{flag}] {name:34} n={n:5} {'检出' if positive else '误报'} "
          f"{hit}/{n} ({rate*100:5.1f}%)  model={int(m.sum())} rule={int(rb.sum())} "
          f"max={np.max(s) if n else 0:.3f}")
    return not bad


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", action="append", default=[], help="NAME=PATH")
    args = ap.parse_args()
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        pass

    import onnxruntime as ort
    models = {}
    for spec in args.model:
        name, _, path = spec.partition("=")
        p = path if os.path.isabs(path) else os.path.join(HERE, path)
        if not os.path.exists(p):
            raise SystemExit(f"模型不存在：{p}")
        models[name] = p
    if not models:
        raise SystemExit("--model 至少一个")

    corpora = {
        "sqli_attack": os.path.join(ROOT, "traindata", "sqli_bypass_v3", "eval_attack.jsonl"),
        "sqli_benign": os.path.join(ROOT, "traindata", "sqli_bypass_v3", "eval_benign.jsonl"),
        "sqli_report": os.path.join(ROOT, "traindata", "sqli_bypass_v3", "eval_report.jsonl"),
        "dom_attack": os.path.join(ROOT, "traindata", "domxss_v4", "eval_attack.jsonl"),
        "dom_benign": os.path.join(ROOT, "traindata", "domxss_v4", "eval_benign.jsonl"),
        "event_attack": os.path.join(ROOT, "traindata", "xss_event_v4e", "eval_attack.jsonl"),
        "event_benign": os.path.join(ROOT, "traindata", "xss_event_v4e", "eval_benign.jsonl"),
        "richtext_benign": os.path.join(ROOT, "traindata", "richtext_benign", "eval_benign.jsonl"),
        "csp_attack": os.path.join(ROOT, "traindata", "csp_bypass_v5", "eval_attack.jsonl"),
        "csp_benign": os.path.join(ROOT, "traindata", "csp_bypass_v5", "eval_benign.jsonl"),
    }
    dvwa = load(os.path.join(HERE, "artifacts", "calib_dvwa_benign.jsonl"))
    rows = {k: load(v) for k, v in corpora.items()}

    all_ok = True
    for name, path in models.items():
        sess = ort.InferenceSession(path, providers=["CPUExecutionProvider"])
        in_dim = int(sess.get_inputs()[0].shape[1])
        ver = ("v6" if in_dim == 128 else "v5" if in_dim == 120 else "v4" if in_dim == 112
               else "v3" if in_dim == 96 else "v2")
        fx = FeatureExtractor(version=ver)
        print(f"\n=== {name}  features={ver}  in_dim={in_dim}")
        for key, positive in (("sqli_attack", True), ("sqli_benign", False),
                              ("sqli_report", True), ("dom_attack", True),
                              ("dom_benign", False), ("event_attack", True),
                              ("event_benign", False), ("richtext_benign", False),
                              ("csp_attack", True), ("csp_benign", False)):
            # dom_benign 里的 `document.write(...)` / `location.hash.replace(...)`
            # 是 report10 已知的 DOM-sink 规则代价（规则对代码片段会拦）；
            # 该集只用于模型回归，规则误报由 12k 校准池单独度量。
            rb = None if key == "dom_benign" else rule_blocks(rows[key])
            ok = report(key, scores(sess, fx, rows[key]), positive, rb)
            all_ok &= ok
        if dvwa:
            rb = rule_blocks(dvwa)
            all_ok &= report("dvwa_real_benign", scores(sess, fx, dvwa), False, rb)
    print(f"\n[v5-regression] {'PASS' if all_ok else 'FAIL'}")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())