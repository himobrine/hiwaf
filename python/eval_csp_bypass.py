# -*- coding: utf-8 -*-
"""report12：CSP 脚本源 / 可写目录语料评估（v5）。

对 `traindata/csp_bypass_v5/eval_attack.jsonl` / `eval_benign.jsonl` 跑指定 ONNX 模型：
  * 主阈值：0.42（现役运维口径，见 UPGRADE_TO_FEATURES_V4）；
  * 同时给出留出良性 p99 阈值下的检出/FPR 作为参考；
  * 逐条打印 MISS / FP，便于确认 AI 到底学到了什么。

用法：
    py -3.10 eval_csp_bypass.py \
        --model live=artifacts/xgboost_v20261015_001.onnx \
        --model v5=artifacts/staging/waf2026_v5/model.onnx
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
from eval_bypass_v3 import probs  # noqa: E402

CORPUS = os.path.join(os.path.dirname(HERE), "traindata", "csp_bypass_v5")
THR = 0.42


def load(name: str) -> list:
    p = os.path.join(CORPUS, f"{name}.jsonl")
    if not os.path.exists(p):
        return []
    return [json.loads(l) for l in open(p, encoding="utf-8") if l.strip()]


def main() -> int:
    ap = argparse.ArgumentParser(description="report12 CSP 语料评估")
    ap.add_argument("--model", action="append", default=[], help="NAME=PATH，可重复")
    ap.add_argument("--thr", type=float, default=THR)
    args = ap.parse_args()
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        pass

    ev_atk = load("eval_attack")
    ev_ben = load("eval_benign")
    print(f"[corpus] eval_attack={len(ev_atk)}  eval_benign={len(ev_ben)}  thr={args.thr}")

    models = {}
    for spec in args.model:
        name, _, path = spec.partition("=")
        p = path if os.path.isabs(path) else os.path.join(HERE, path)
        if not os.path.exists(p):
            raise SystemExit(f"模型不存在：{p}")
        models[name] = p
    if not models:
        raise SystemExit("没有可评估的模型（--model NAME=PATH）")

    import onnxruntime as ort  # noqa: PLC0415
    for name, path in models.items():
        sess = ort.InferenceSession(path, providers=["CPUExecutionProvider"])
        in_dim = int(sess.get_inputs()[0].shape[1])
        ver = ("v6" if in_dim == 128 else "v5" if in_dim == 120 else "v4" if in_dim == 112
               else "v3" if in_dim == 96 else "v2")
        fx = FeatureExtractor(version=ver)
        if len(fx.names) != in_dim:
            print(f"\n=== {name}  !! 维度不符 in_dim={in_dim} fx={len(fx.names)}，跳过")
            continue
        print(f"\n=== {name}  ({path})  features={ver}  in_dim={in_dim}")
        s_atk = 1.0 - probs(sess, np.asarray(fx.transform_batch(ev_atk), dtype=np.float32))[:, 0]
        s_ben = 1.0 - probs(sess, np.asarray(fx.transform_batch(ev_ben), dtype=np.float32))[:, 0]
        hit = s_atk >= args.thr
        fp = s_ben >= args.thr
        p99 = float(np.quantile(s_ben, 0.99)) if len(s_ben) else 0.0
        hit99 = s_atk >= p99
        print(f"  @0.42: 攻击检出 {int(hit.sum())}/{len(hit)} ({hit.mean()*100:.1f}%)  "
              f"良性误报 {int(fp.sum())}/{len(fp)} ({fp.mean()*100:.2f}%)  "
              f"max_atk={s_atk.max():.3f}  max_ben={s_ben.max():.3f}")
        print(f"  @p99({p99:.4f}): 攻击检出 {int(hit99.sum())}/{len(hit99)} "
              f"({hit99.mean()*100:.1f}%)  良性 FPR {float((s_ben>=p99).mean())*100:.2f}%")
        for r, sc in zip(ev_atk, s_atk):
            if sc < args.thr:
                print(f"    MISS {sc:6.3f}  {r.get('method')} {r.get('path')} "
                      f"{(r.get('query') or r.get('body') or '')[:90]}")
        for r, sc in zip(ev_ben, s_ben):
            if sc >= args.thr:
                print(f"    FP   {sc:6.3f}  {r.get('method')} {r.get('path')} "
                      f"{(r.get('query') or r.get('body') or '')[:90]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())