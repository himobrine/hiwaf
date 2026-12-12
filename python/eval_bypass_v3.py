# -*- coding: utf-8 -*-
"""report1 绕过原语检测评估（v3 修复效果）。

对 eval_attack / eval_benign（traindata/sqli_bypass_v3/）分别跑每个指定 ONNX 模型：
  * 良性阈值：eval_benign 上 1% FPR 分位；
  * 检出：eval_attack 在该阈值下的命中率；
  * 向前兼容：live 模型（v2/80 维）作为「修复前暴露面」对照。

用法：
    py -3.10 eval_bypass_v3.py \
        --model live=artifacts/xgboost_v20261015_001.onnx \
        --model v3=artifacts/staging/waf2026_v3/model.onnx
    :: v2 模型自动用 80 维特征解释；无 meta 时按 96 维（v3）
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

ART = os.path.join(HERE, "artifacts")
CORPUS = os.path.join(os.path.dirname(HERE), "traindata", "sqli_bypass_v3")
DEFAULT_LIVE = os.path.join(ART, "xgboost_v20261015_001.onnx")
LIVE_META = os.path.join(ART, "xgboost_meta.json")


def load_corpus(name: str) -> list:
    rows = []
    with open(os.path.join(CORPUS, f"{name}.jsonl"), encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def probs(sess, X, bs: int = 8192):
    import onnxruntime as ort  # noqa: PLC0415
    iname = sess.get_inputs()[0].name
    outs = sess.get_outputs()
    idx = 0
    for i, o in enumerate(outs):
        shp = list(o.shape or [])
        if len(shp) == 2 and (shp[1] in (5, "5")):
            idx = i
            break
    out = []
    for i in range(0, len(X), bs):
        out.append(sess.run(None, {iname: X[i:i + bs]})[idx])
    p = np.concatenate(out, axis=0).reshape(len(X), -1).astype(np.float64)
    s = p.sum(axis=1, keepdims=True)
    return p / np.maximum(s, 1e-12)


def meta_version(path: str) -> tuple:
    """返回 (features_version, feature_names|None)。"""
    mpath = os.path.join(os.path.dirname(path), "xgboost_meta.json")
    for cand in (mpath, LIVE_META):
        if not os.path.exists(cand):
            continue
        try:
            with open(cand, encoding="utf-8") as f:
                m = json.load(f)
        except (OSError, ValueError):
            continue
        names = m.get("feature_names") or []
        if names and len(names) == len(set(names)) and os.path.samefile(cand, mpath):
            return (m.get("features_version") or ("v6" if len(names) == 128 else
                                                   "v5" if len(names) == 120 else
                                                   ("v4" if len(names) == 112 else "v3"))), names
        if os.path.samefile(cand, mpath):
            return (m.get("features_version") or "v2"), names
    return "v3", None


def main() -> int:
    ap = argparse.ArgumentParser(description="绕过原语检测评估")
    ap.add_argument("--model", action="append", default=[],
                    help="NAME=PATH，可重复；默认评估 live 现役模型")
    ap.add_argument("--out", default=os.path.join(ART, "bypass_v3_eval.json"))
    args = ap.parse_args()
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        pass

    models = {}
    if not args.model and os.path.exists(DEFAULT_LIVE):
        models["live(现役)"] = DEFAULT_LIVE
    for spec in args.model:
        name, _, path = spec.partition("=")
        p = path if os.path.isabs(path) else os.path.join(HERE, path)
        if not os.path.exists(p):
            raise SystemExit(f"模型不存在：{p}")
        models[name] = p
    if not models:
        raise SystemExit("没有可评估的模型")

    ev_atk = load_corpus("eval_attack")
    ev_ben = load_corpus("eval_benign")
    ev_rep = load_corpus("eval_report") if os.path.exists(
        os.path.join(CORPUS, "eval_report.jsonl")) else []
    ev_h_atk = load_corpus("eval_header_attack") if os.path.exists(
        os.path.join(CORPUS, "eval_header_attack.jsonl")) else []
    ev_h_ben = load_corpus("eval_header_benign") if os.path.exists(
        os.path.join(CORPUS, "eval_header_benign.jsonl")) else []
    print(f"[corpus] eval_attack={len(ev_atk)}  eval_report(原文)={len(ev_rep)}  "
          f"header_attack={len(ev_h_atk)} header_benign={len(ev_h_ben)}  "
          f"eval_benign={len(ev_ben)}")

    import onnxruntime as ort  # noqa: PLC0415
    report = {"corpus": {"attack": len(ev_atk), "benign": len(ev_ben)}, "models": {}}

    for name, path in models.items():
        dim0 = ort.InferenceSession(path, providers=["CPUExecutionProvider"]).get_inputs()[0].shape
        in_dim = int(dim0[1]) if len(dim0) > 1 and dim0[1] is not None else None
        ver, names = meta_version(path)
        # 无可靠 meta 时按 ONNX 输入维数决定 v2/v3/v4/v5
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
        print(f"\n=== {name}  ({path})  features={ver}  in_dim={in_dim}  fx={len(fx.names)}")
        if in_dim is not None and in_dim != len(fx.names):
            print(f"  !! ONNX 输入维 {in_dim} 与特征维 {len(fx.names)} 不一致，跳过")
            continue

        sess = ort.InferenceSession(path, providers=["CPUExecutionProvider"])
        p_atk = probs(sess, np.asarray(fx.transform_batch(ev_atk), dtype=np.float32))
        p_ben = probs(sess, np.asarray(fx.transform_batch(ev_ben), dtype=np.float32))
        s_atk = 1.0 - p_atk[:, 0]
        s_ben = 1.0 - p_ben[:, 0]
        s_rep = None
        if ev_rep:
            p_rep = probs(sess, np.asarray(fx.transform_batch(ev_rep), dtype=np.float32))
            s_rep = 1.0 - p_rep[:, 0]
        s_h_atk = s_h_ben = None
        if ev_h_atk:
            p_ha = probs(sess, np.asarray(fx.transform_batch(ev_h_atk), dtype=np.float32))
            s_h_atk = 1.0 - p_ha[:, 0]
        if ev_h_ben:
            p_hb = probs(sess, np.asarray(fx.transform_batch(ev_h_ben), dtype=np.float32))
            s_h_ben = 1.0 - p_hb[:, 0]

        thr = float(np.quantile(s_ben, 0.99)) if len(s_ben) else 0.0
        det = float((s_atk >= thr).mean()) if len(s_atk) else 0.0
        fpr = float((s_ben >= thr).mean())
        det_rep = float((s_rep >= thr).mean()) if s_rep is not None else None
        det_h = float((s_h_atk >= thr).mean()) if s_h_atk is not None else None
        fpr_h = float((s_h_ben >= thr).mean()) if s_h_ben is not None else None
        print(f"  良性阈值(p99)={thr:.4f}  FPR={fpr:.3f}  攻击检出={det:.3f}  "
              f"({int((s_atk >= thr).sum())}/{len(s_atk)})"
              + (f"  原文检出={det_rep:.3f} ({int((s_rep >= thr).sum())}/{len(s_rep)})"
                 if s_rep is not None else "")
              + (f"  头部攻击检出={det_h:.3f} ({int((s_h_atk >= thr).sum())}/{len(s_h_atk)})"
                 if s_h_atk is not None else "")
              + (f"  头部良性FPR={fpr_h:.3f}" if s_h_ben is not None else ""))
        print("  [attack 逐条] score / payload")
        for r, sc in zip(ev_atk, s_atk):
            payload = (r.get("query") or r.get("body") or "")[:70]
            print(f"    {sc:6.3f}  {'HIT ' if sc >= thr else '--- '} {payload}")
        if s_rep is not None:
            print("  [原文载荷(报告)] score / payload")
            for r, sc in zip(ev_rep, s_rep):
                payload = (r.get("query") or r.get("body") or "")[:70]
                print(f"    {sc:6.3f}  {'HIT ' if sc >= thr else '--- '} {payload}  "
                      f"({r.get('source')})")
        if s_h_atk is not None:
            print("  [头部攻击] score / 来源")
            for r, sc in zip(ev_h_atk, s_h_atk):
                src = next((k for k in ("cookie", "ua", "referer", "headers")
                            if r.get(k)), "?")
                val = (r.get(src) or "")[:60]
                print(f"    {sc:6.3f}  {'HIT ' if sc >= thr else '--- '} {src:9s} {val}")
        report["models"][name] = {
            "path": os.path.relpath(path, HERE),
            "features_version": ver,
            "threshold_p99_benign": round(thr, 6),
            "fpr_benign_at_thr": round(fpr, 5),
            "detect_attack_at_thr": round(det, 4),
            "attack_scores": [round(float(x), 4) for x in s_atk],
            "benign_scores": [round(float(x), 4) for x in s_ben],
        }
        if s_rep is not None:
            report["models"][name]["detect_report_original_at_thr"] = round(float(det_rep), 4)
            report["models"][name]["report_scores"] = [round(float(x), 4) for x in s_rep]
        if s_h_atk is not None and s_h_ben is not None:
            report["models"][name]["detect_header_attack_at_thr"] = round(float(det_h), 4)
            report["models"][name]["fpr_header_benign_at_thr"] = round(float(fpr_h), 5)
            report["models"][name]["header_attack_scores"] = [round(float(x), 4) for x in s_h_atk]
            report["models"][name]["header_benign_scores"] = [round(float(x), 4) for x in s_h_ben]

    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print(f"\n[out] {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())