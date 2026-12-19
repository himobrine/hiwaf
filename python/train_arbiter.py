"""S3：训练仲裁器（分歧区二分类）。

输入是 `mine_arbiter_data.py` 产出的 `arbiter_{train,calib,test}.jsonl`：
    label 0 = 现役模型起疑但确实良性（要救回来的误报）
    label 1 = 现役模型起疑且确实是攻击（不许放走）

三个刻意的取舍：

* **不早停**：验证集指标可能滞后于真实泛化（grokking 相关结论），固定轮数 +
  全程曲线，把"什么时候停止变好"留给 `calibrate_arbiter.py` 的权衡曲面判断。
* **不重采样**：只用 `scale_pos_weight` 纠正 1:10 的不平衡。重采样会改变
  先验，让后面共形标定的漏放率失真。
* **特征不新增**：第一版复用 v6（与现役模型同一抽取器），只为回答
  "仅换目标有没有增益"。新增结构性特征属于 M2，会牵动 feature v7 + Rust 门禁。

用法：
    py -3.10 train_arbiter.py
    py -3.10 train_arbiter.py --rounds 400 --depth 5 --out-dir artifacts/staging/arbiter_v1/m1
"""
from __future__ import annotations

import argparse
import json
import os
import time
from collections import Counter

import numpy as np

import arbiter_data as ad
from learning_curve import CurveRecorder
from train_xgboost import export_onnx

HERE = os.path.dirname(os.path.abspath(__file__))
ART = os.path.join(HERE, "artifacts")
DEFAULT_OUT = os.path.join(ART, "staging", "arbiter_v1")


def load_split(out_dir: str, split: str, fx):
    rows = ad.read_jsonl(os.path.join(out_dir, f"arbiter_{split}.jsonl"))
    if not rows:
        raise SystemExit(f"{split} 为空：先跑 mine_arbiter_data.py")
    X = np.asarray(fx.transform_batch(rows), dtype=np.float32)
    y = np.asarray([int(r["label"]) for r in rows])
    return rows, X, y


def train(rows_tr, Xtr, ytr, rows_ca, Xca, yca, args):
    import xgboost as xgb

    n_pos = int((ytr == 1).sum())
    n_neg = int((ytr == 0).sum())
    spw = n_neg / max(n_pos, 1)
    print(f"[data] train label {dict(Counter(ytr.tolist()))}  scale_pos_weight={spw:.2f}")

    clf = xgb.XGBClassifier(
        n_estimators=args.rounds, max_depth=args.depth, learning_rate=args.lr,
        subsample=0.9, colsample_bytree=0.9, min_child_weight=2.0,
        reg_lambda=2.0, reg_alpha=0.0,
        objective="binary:logistic", eval_metric=["logloss", "auc"],
        tree_method="hist", n_jobs=args.jobs, random_state=args.seed,
        scale_pos_weight=spw,
    )
    t0 = time.time()
    clf.fit(Xtr, ytr, eval_set=[(Xtr, ytr), (Xca, yca)], verbose=False)
    train_s = time.time() - t0

    rec = CurveRecorder(args.run_name, out_dir=os.path.join(args.out_dir, "curves"))
    rec.from_evals_result(clf.evals_result(), names={"validation_0": "train",
                                                     "validation_1": "calib"})
    rec.save(meta={"features": "v6", "n_train": int(len(ytr)),
                   "n_calib": int(len(yca)), "spw": round(spw, 4),
                   "rounds": args.rounds, "depth": args.depth, "lr": args.lr,
                   "seed": args.seed,
                   "note": "不早停、不重采样；仅 scale_pos_weight"})
    print(f"[train] {train_s:.1f}s  曲线 -> artifacts/curves/{args.run_name}_curve.*")
    return clf, {"train_seconds": round(train_s, 1), "n_train": len(ytr),
                 "n_calib": len(yca), "n_pos": n_pos, "n_neg": n_neg,
                 "scale_pos_weight": round(spw, 4)}


def main() -> None:
    ap = argparse.ArgumentParser(description="训练分歧区仲裁器（v6 特征，binary:logistic）")
    ap.add_argument("--data-dir", default=DEFAULT_OUT)
    ap.add_argument("--out-dir", default=DEFAULT_OUT)
    ap.add_argument("--rounds", type=int, default=300)
    ap.add_argument("--depth", type=int, default=4)
    ap.add_argument("--lr", type=float, default=0.05)
    ap.add_argument("--seed", type=int, default=20261219)
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 4)
    ap.add_argument("--run-name", default="arbiter_v1")
    ap.add_argument("--artifact-name", default="arbiter.onnx")
    args = ap.parse_args()

    from features import FeatureExtractor
    fx = FeatureExtractor(version="v6")

    rows_tr, Xtr, ytr = load_split(args.data_dir, "train", fx)
    rows_ca, Xca, yca = load_split(args.data_dir, "calib", fx)
    rows_te, Xte, yte = load_split(args.data_dir, "test", fx)
    print(f"[load] train {len(ytr):,} / calib {len(yca):,} / test {len(yte):,}")

    clf, info = train(rows_tr, Xtr, ytr, rows_ca, Xca, yca, args)

    # ---- 导出 ----
    os.makedirs(args.out_dir, exist_ok=True)
    onnx_path = os.path.join(args.out_dir, args.artifact_name)
    export_onnx(clf, len(fx.names), onnx_path)
    print(f"[onnx] {onnx_path} ({os.path.getsize(onnx_path) / 1024:.0f} KB)")
    clf.get_booster().save_model(os.path.join(args.out_dir, "arbiter_model.json"))

    # 导出后自检：ONNX 与 sklearn 概率是否一致（不一致则后面全是错的）
    import onnxruntime as ort
    sess = ort.InferenceSession(onnx_path, providers=["CPUExecutionProvider"])
    iname = sess.get_inputs()[0].name
    outs = [o.name for o in sess.get_outputs()]
    pidx = outs.index("probabilities") if "probabilities" in outs else 1
    p_ort = sess.run(None, {iname: Xte[:200]})[pidx][:, 1]
    p_sk = clf.predict_proba(Xte[:200])[:, 1]
    maxdiff = float(np.max(np.abs(p_ort - p_sk)))
    print(f"[onnx] 200 条自检 max|diff| = {maxdiff:.3e}")

    meta = {
        "schema": "arbiter/1",
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "feature_version": "v6",
        "feature_names": list(fx.names),
        "labels": {"0": "benign", "1": "attack"},
        "objective": "binary:logistic",
        "score_def": "p_attack = P(label=1)；p_benign = 1 - p_attack",
        "input": {"name": iname, "shape": list(sess.get_inputs()[0].shape)},
        "outputs": outs,
        "params": {"rounds": args.rounds, "depth": args.depth, "lr": args.lr,
                   "seed": args.seed, "subsample": 0.9, "colsample_bytree": 0.9,
                   "reg_lambda": 2.0, "min_child_weight": 2.0},
        "training": info,
        "onnx_vs_sklearn_maxdiff_200": maxdiff,
        "note": "不早停、不重采样；阈值/δ 由 calibrate_arbiter.py 标定，本文件不含阈值",
    }
    with open(os.path.join(args.out_dir, "arbiter_meta.json"), "w",
              encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)
    print(f"[meta] {os.path.join(args.out_dir, 'arbiter_meta.json')}")


if __name__ == "__main__":
    main()