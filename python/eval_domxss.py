# -*- coding: utf-8 -*-
"""report10：DOM XSS（含 fragment 通道的服务器可见面）+ 路径形态 检测评估。

对 domxss_v4 的独立留出（eval_attack / eval_benign）跑指定 ONNX 模型：
  * 良性阈值：eval_benign 上 1% FPR 分位；
  * 检出：eval_attack 在该阈值下命中率。

用法：
    py -3.10 eval_domxss.py --model live=artifacts/xgboost_v20261015_001.onnx \
                            --model v4=artifacts/staging/waf2026_v4/model.onnx
"""
from __future__ import annotations

import argparse
import json
import os
import sys

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from features import FeatureExtractor  # noqa: E402
from eval_bypass_v3 import probs, meta_version  # noqa: E402

ART = os.path.join(HERE, "artifacts")
CORPUS = os.path.join(os.path.dirname(HERE), "traindata", "domxss_v4")


def load_corpus(name: str) -> list:
    rows = []
    with open(os.path.join(CORPUS, f"{name}.jsonl"), encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def main() -> int:
    ap = argparse.ArgumentParser(description="report10 DOM XSS / 路径形态检测评估")
    ap.add_argument("--model", action="append", default=[],
                    help="NAME=PATH，可重复")
    args = ap.parse_args()
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        pass

    ev_atk = load_corpus("eval_attack")
    ev_ben = load_corpus("eval_benign")
    print(f"[corpus] eval_attack={len(ev_atk)}  eval_benign={len(ev_ben)}")

    models = {}
    for spec in args.model:
        name, _, path = spec.partition("=")
        if not os.path.exists(path):
            raise SystemExit(f"模型不存在：{path}")
        models[name] = path
    if not models:
        raise SystemExit("没有可评估的模型（--model NAME=PATH）")

    import onnxruntime as ort  # noqa: PLC0415
    for name, path in models.items():
        dim0 = ort.InferenceSession(path, providers=["CPUExecutionProvider"]).get_inputs()[0].shape
        in_dim = int(dim0[1]) if len(dim0) > 1 and dim0[1] is not None else None
        ver, _names = meta_version(path)
        if in_dim == 80:
            ver = "v2"
        elif in_dim == 96:
            ver = "v3"
        elif in_dim == 112:
            ver = "v4"
        elif in_dim == 120:
            ver = "v5"
        elif in_dim == 128:
            ver = "v6"
        fx = FeatureExtractor(version=ver)
        print(f"\n=== {name}  ({path})  features={ver}  in_dim={in_dim}")
        if in_dim is not None and in_dim != len(fx.names):
            print(f"  !! ONNX 输入维 {in_dim} 与特征维 {len(fx.names)} 不一致，跳过")
            continue
        sess = ort.InferenceSession(path, providers=["CPUExecutionProvider"])
        X_atk = np.asarray(fx.transform_batch(ev_atk), dtype=np.float32)
        X_ben = np.asarray(fx.transform_batch(ev_ben), dtype=np.float32)
        p_atk = probs(sess, X_atk)
        p_ben = probs(sess, X_ben)
        s_atk = 1.0 - p_atk[:, 0]
        s_ben = 1.0 - p_ben[:, 0]

        thr = float(np.quantile(s_ben, 0.99)) if len(s_ben) else 0.0
        det = float((s_atk >= thr).mean()) if len(s_atk) else 0.0
        fpr = float((s_ben >= thr).mean()) if len(s_ben) else 0.0
        print(f"  良性阈值(p99)={thr:.4f}  FPR={fpr:.3f}  攻击检出={det:.3f}  "
              f"({int((s_atk >= thr).sum())}/{len(s_atk)})")
        for r, s in zip(ev_atk, s_atk):
            flag = "HIT" if s >= thr else "MISS"
            print(f"    [{flag}] {r.get('source') or '?'}  {r['path']}?{r['query']}  "
                  f"score={s:.3f}")
        print(f"  [eval_domxss] {name}: 攻击 {int((s_atk >= thr).sum())}/{len(s_atk)}  "
              f"FPR {fpr:.3f} @p99")
    return 0


if __name__ == "__main__":
    sys.exit(main())