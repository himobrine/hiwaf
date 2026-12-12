# -*- coding: utf-8 -*-
"""v6 opaque-token 评估：正常 token 不误拦 + token+攻击仍拦截。

对 `traindata/opaque_token_v6/eval_{benign,attack}.jsonl` 跑指定模型，并额外打印
DVWA javascript 模块 GET/POST 的精确分数。

用法：
    py -3.10 eval_opaque_token.py \
        --model live=artifacts/xgboost_v20261015_001.onnx \
        --model v6=artifacts/staging/waf2026_v6/model.onnx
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
from rule_replay import rule_blocks  # noqa: E402

CORPUS = os.path.join(os.path.dirname(HERE), "traindata", "opaque_token_v6")
THR = 0.42
TOK = "38581812b435834ebf84ebcc2c6424d6"


def load(name):
    p = os.path.join(CORPUS, f"{name}.jsonl")
    if not os.path.exists(p):
        return []
    return [json.loads(l) for l in open(p, encoding="utf-8") if l.strip()]


def score(sess, fx, rows):
    reqs = [{"method": r.get("method", "GET"), "path": r.get("path", ""),
             "query": r.get("query", ""), "body": r.get("body", ""),
             "cookie": r.get("cookie", ""), "ua": r.get("ua", "curl/8.22.0"),
             "referer": r.get("referer", ""), "headers": r.get("headers", "")}
            for r in rows]
    p = probs(sess, np.asarray(fx.transform_batch(reqs), dtype=np.float32))
    return 1.0 - p[:, 0]


def main() -> int:
    ap = argparse.ArgumentParser(description="v6 opaque-token 评估")
    ap.add_argument("--model", action="append", default=[], help="NAME=PATH")
    ap.add_argument("--thr", type=float, default=THR)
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

    ev_ben = load("eval_benign")
    ev_atk = load("eval_attack")
    rb_ben = np.asarray(rule_blocks(ev_ben), dtype=bool)
    rb_atk = np.asarray(rule_blocks(ev_atk), dtype=bool)
    exact = [
        ("dvwa_get", {"method": "GET", "path": "/dvwa/vulnerabilities/javascript/",
                      "query": f"phrase=success&token={TOK}&send=Submit", "body": ""}),
        ("dvwa_post", {"method": "POST", "path": "/dvwa/vulnerabilities/javascript/",
                       "query": "", "body": f"phrase=success&token={TOK}&send=Submit"}),
    ]
    all_ok = True
    for name, path in models.items():
        sess = ort.InferenceSession(path, providers=["CPUExecutionProvider"])
        in_dim = int(sess.get_inputs()[0].shape[1])
        ver = ("v6" if in_dim == 128 else "v5" if in_dim == 120
               else "v4" if in_dim == 112 else "v3" if in_dim == 96 else "v2")
        fx = FeatureExtractor(version=ver)
        if len(fx.names) != in_dim:
            print(f"\n=== {name} !! 维度不符 in_dim={in_dim} fx={len(fx.names)}")
            continue
        sb = score(sess, fx, ev_ben)
        sa = score(sess, fx, ev_atk)
        m_fp = sb >= args.thr
        m_hit = sa >= args.thr
        fp_mask = m_fp | rb_ben
        hit_mask = m_hit | rb_atk
        fp = int(fp_mask.sum())
        hit = int(hit_mask.sum())
        print(f"\n=== {name}  features={ver}  in_dim={in_dim}")
        print(f"  正常 token 留出 {len(sb)} 条：模型误拦 {int(m_fp.sum())}，"
              f"规则误拦 {int(rb_ben.sum())}，合并误拦 {fp} "
              f"({fp/len(sb)*100:.2f}%)  max={sb.max():.3f}")
        print(f"  token+攻击留出 {len(sa)} 条：模型拦截 {int(m_hit.sum())}，"
              f"规则拦截 {int(rb_atk.sum())}，合并拦截 {hit}/{len(sa)} "
              f"({hit/len(sa)*100:.1f}%)  max={sa.max():.3f}")
        for n, r in exact:
            r = {**r, "cookie": "", "ua": "curl/8.22.0", "referer": "", "headers": ""}
            p = probs(sess, np.asarray(fx.transform(r), dtype=np.float32)[None, :])[0]
            sc = float(1.0 - p[0])
            ok = sc < args.thr
            print(f"    [{'OK' if ok else 'XX'}] {n:10} score={sc:.4f} action="
                  f"{'allow' if ok else 'block'}")
            all_ok &= ok
        if fp:
            for r, sc, rb in zip(ev_ben, sb, rb_ben):
                if sc >= args.thr or rb:
                    print(f"    FP {sc:.3f} rule={bool(rb)} "
                          f"{r.get('path')}?{(r.get('query') or r.get('body'))[:100]}")
            all_ok = False
        if hit != len(sa):
            for r, sc, rb in zip(ev_atk, sa, rb_atk):
                if not (sc >= args.thr or rb):
                    print(f"    MISS {sc:.3f} rule={bool(rb)} "
                          f"{r.get('path')}?{(r.get('query') or r.get('body'))[:100]}")
            all_ok = False
    print(f"\n[v6-opaque] {'PASS' if all_ok else 'FAIL'}")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())