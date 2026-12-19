"""S1/S2：挖掘"分歧区"数据 —— 现役模型判疑似攻击（score >= 阈值带）的良性/攻击样本。

仲裁器只该在**现役模型已经起疑**的区间学习区分，所以训练集不是"全部流量"，
而是"现役模型给了高分"的子集：

    benign rows with active_score >= --score-min   -> label 0（应当被放回来的误报）
    attack rows with active_score >= --score-min   -> label 1（不该被放走的攻击）

为什么保留一条**低于现役阈值**的带（默认 0.02）：
    现役阈值 0.42 下，可得的良性几乎全部得 0 分（实测 3,760 条困难良性里
    0 条过 0.42），分歧区是空的，训不出东西。带宽放到低阈值后，
    "把阈值降下来换召回"这件事才有候选样本可评估。这不是放宽验收：
    标定与验收仍然在 `calibrate_arbiter.py` 里按目标阈值重新选点。

用法：
    py -3.10 mine_arbiter_data.py
    py -3.10 mine_arbiter_data.py --score-min 0.02 --no-fur-anomaly
    py -3.10 mine_arbiter_data.py --dry-run          # 只统计不写快照
"""
from __future__ import annotations

import argparse
import json
import os
import time
from collections import Counter, defaultdict

import numpy as np

import arbiter_data as ad

HERE = os.path.dirname(os.path.abspath(__file__))
ART = os.path.join(HERE, "artifacts")
DEFAULT_OUT = os.path.join(ART, "staging", "arbiter_v1")

BANDS = (0.05, 0.1, 0.2, 0.3, 0.42, 0.5)


# ---------------------------------------------------------------------------
def load_policy(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        pol = json.load(f)
    sup = pol["supervised"]
    return {
        "policy_version": pol.get("version"),
        "artifact": sup["artifact"],
        "artifact_sha1_16": sup.get("artifact_sha1_16"),
        "threshold": float(sup["threshold"]),
        "score_def": sup.get("score_def"),
        "calibration_pool_n": (pol.get("calibration_pool") or {}).get("n"),
    }


def make_scorer(artifact: str):
    """返回 score(rows) -> np.ndarray，score 定义与策略文件一致：1 - P(normal)。"""
    import onnxruntime as ort

    from features import FeatureExtractor

    so = ort.SessionOptions()
    so.intra_op_num_threads = 1
    sess = ort.InferenceSession(artifact, so, providers=["CPUExecutionProvider"])
    iname = sess.get_inputs()[0].name
    outs = [o.name for o in sess.get_outputs()]
    idx = outs.index("probabilities") if "probabilities" in outs else 1
    dim = int(sess.get_inputs()[0].shape[1])
    fx = FeatureExtractor(version="v6")
    if len(fx.names) != dim:
        raise SystemExit(f"特征维度不匹配：ONNX 期望 {dim}，v6 抽取器给出 {len(fx.names)}")

    def score(rows, batch: int = 8192):
        out = np.empty(len(rows), dtype=np.float64)
        for i in range(0, len(rows), batch):
            chunk = rows[i:i + batch]
            X = np.asarray(fx.transform_batch(chunk), dtype=np.float32)
            p = sess.run(None, {iname: X})[idx]
            out[i:i + len(chunk)] = 1.0 - p[:, 0]
        return out

    return score, {"feature_version": "v6", "dim": dim, "inspect_outputs": outs}


# ---------------------------------------------------------------------------
def collect_candidates(include_fur_anomaly: bool, verbose: bool = True):
    """收集全部候选请求（未打分、未切分）。返回 [(row, family, label, pool)]。"""
    cands = []
    per_pool: Dict[str, dict] = {}

    fp = ad.load_fingerprints(ART)
    if verbose:
        print(f"[fp] 训练指纹 {len(fp['train']):,} / 校准池 {len(fp['calib']):,} / "
              f"testvec {len(fp['testvec']):,}")

    # ---- 良性：jsonl 家族 ----
    from realdata_waf import benign_suspect
    benign_excl = fp["train"] | fp["calib"] | fp["testvec"]
    for fam, path in ad.benign_sources():
        rows = ad.read_jsonl(path)
        kept, dropped = [], Counter()
        seen = set()
        for r in rows:
            if int(r.get("label", -1)) != 0:
                dropped["not_label_0"] += 1
                continue
            if benign_suspect(r):
                dropped["benign_suspect"] += 1
                continue
            k = ad.req_key_sha1(r)
            if k in seen:
                dropped["dup_in_pool"] += 1
                continue
            seen.add(k)
            if k in benign_excl:
                dropped["in_train_or_calib"] += 1
                continue
            kept.append(r)
        per_pool[f"benign/{fam}"] = {"path": os.path.relpath(path, ad.TRAINDATA),
                                     "rows": len(rows), "kept": len(kept),
                                     **{k: int(v) for k, v in dropped.items()}}
        for r in kept:
            cands.append((r, fam, 0, "benign"))

    # ---- 良性：parquet 留出桶（已扣除校准池）----
    rows, info = ad.load_parquet_holdout(exclude=fp["calib"] | fp["train"] | fp["testvec"])
    kept, dropped = [], Counter()
    for r in rows:
        if benign_suspect(r):
            dropped["benign_suspect"] += 1
            continue
        kept.append(r)
    per_pool["benign/parquet_holdout"] = {"rows": info["holdout_rows"],
                                          "kept": len(kept), **info["parquet_stats"],
                                          **{k: int(v) for k, v in dropped.items()}}
    for r in kept:
        cands.append((r, "parquet_holdout", 0, "benign"))

    # ---- 良性：FUR test normal ----
    fur_normal, fur_anomaly, fur_info = ad.load_fur_test()
    kept, dropped = [], Counter()
    seen = set()
    for r in fur_normal:
        k = ad.req_key_sha1(r)
        if k in seen:
            dropped["dup_in_pool"] += 1
            continue
        seen.add(k)
        if k in benign_excl:
            dropped["in_train_or_calib"] += 1
            continue
        kept.append(r)
    per_pool["benign/fur_test"] = {"rows": len(fur_normal), "kept": len(kept),
                                   **{k: int(v) for k, v in dropped.items()}}
    for r in kept:
        cands.append((r, "fur_test", 0, "benign"))

    # ---- 攻击：jsonl 家族 ----
    attack_excl = fp["train"] | fp["testvec"]     # 不含 calib（校准池全良性）
    for fam, path in ad.attack_sources():
        rows = ad.read_jsonl(path)
        kept, dropped = [], Counter()
        seen = set()
        for r in rows:
            lab = r.get("label", None)
            if lab in (0, None):
                dropped["not_attack_label"] += 1
                continue
            k = ad.req_key_sha1(r)
            if k in seen:
                dropped["dup_in_pool"] += 1
                continue
            seen.add(k)
            if k in attack_excl:
                dropped["in_train_or_testvec"] += 1
                continue
            kept.append(r)
        per_pool[f"attack/{fam}"] = {"path": os.path.relpath(path, ad.TRAINDATA),
                                     "rows": len(rows), "kept": len(kept),
                                     **{k: int(v) for k, v in dropped.items()}}
        for r in kept:
            cands.append((r, fam, 1, "attack"))

    # ---- 攻击：exploit（CVE PoC 拆包后的请求）----
    p = os.path.join(ART, "staging", "exploit", "requests.jsonl")
    if os.path.exists(p):
        rows = ad.read_jsonl(p)
        kept, dropped = [], Counter()
        seen = set()
        for r in rows:
            lab = r.get("label", None)
            if lab in (0, None):
                dropped["not_attack_label"] += 1
                continue
            k = ad.req_key_sha1(r)
            if k in seen:
                dropped["dup_in_pool"] += 1
                continue
            seen.add(k)
            if k in attack_excl:
                dropped["in_train_or_testvec"] += 1
                continue
            kept.append(r)
        per_pool["attack/exploit"] = {"path": "staging/exploit/requests.jsonl",
                                      "rows": len(rows), "kept": len(kept),
                                      **{k: int(v) for k, v in dropped.items()}}
        for r in kept:
            cands.append((r, "exploit", 1, "attack"))

    # ---- 攻击：FUR test anomaly（业务异常，默认纳入，按 family 单列）----
    if include_fur_anomaly and fur_anomaly:
        kept, dropped = [], Counter()
        for row in fur_anomaly:
            k = ad.req_key_sha1(row)
            if k in attack_excl:
                dropped["in_train_or_testvec"] += 1
                continue
            kept.append(row)
        per_pool["attack/fur_anomaly"] = {"rows": fur_info["anomaly"], "kept": len(kept),
                                          **{k: int(v) for k, v in dropped.items()}}
        for r in kept:
            cands.append((r, "fur_anomaly", 1, "attack"))

    return cands, per_pool, fp


def resolve_label_conflicts(cands):
    """同一请求指纹同时被标良性/攻击 —— 数据问题，两侧都丢掉并计数。"""
    by_key = defaultdict(set)
    for r, fam, lab, pool in cands:
        by_key[ad.req_key_sha1(r)].add(lab)
    conflicts = {k for k, v in by_key.items() if len(v) > 1}
    if not conflicts:
        return cands, []
    kept = [c for c in cands if ad.req_key_sha1(c[0]) not in conflicts]
    detail = [{"sha1": k[:16], "n_dropped": sum(
        1 for c in cands if ad.req_key_sha1(c[0]) == k)} for k in sorted(conflicts)]
    return kept, detail


def main() -> None:
    ap = argparse.ArgumentParser(description="挖掘仲裁器分歧区数据")
    ap.add_argument("--policy", default=os.path.join(ART, "decision_policy.json"))
    ap.add_argument("--out-dir", default=DEFAULT_OUT)
    ap.add_argument("--score-min", type=float, default=0.02,
                    help="保留的最低现役分数（默认 0.02；现役阈值见 policy）")
    ap.add_argument("--no-fur-anomaly", action="store_true",
                    help="不把 FUR 业务异常当作'不应放行'样本")
    ap.add_argument("--dry-run", action="store_true", help="只统计，不写快照")
    ap.add_argument("--salt", default="arbiter_v1", help="切分盐，改动会改变三分归属")
    args = ap.parse_args()

    t0 = time.time()
    pol = load_policy(args.policy)
    artifact = os.path.join(ART, pol["artifact"])
    if not os.path.exists(artifact):
        raise SystemExit(f"缺少现役模型 {artifact}")
    print(f"[policy] v{pol['policy_version']} 阈值 {pol['threshold']:.4f}  "
          f"模型 {pol['artifact']} ({pol['artifact_sha1_16']})")

    cands, per_pool, fp = collect_candidates(not args.no_fur_anomaly)
    cands, conflicts = resolve_label_conflicts(cands)
    print(f"[collect] 候选 {len(cands):,} 条；跨标签冲突 {len(conflicts)} 组")

    score, scorer_info = make_scorer(artifact)

    # ---- 先切分（用未过滤的候选集），再按分数带过滤 ----
    rows = []
    for r, fam, lab, pool in cands:
        slim = ad._slim(r, label=lab, family=fam,
                        source=str(r.get("source") or pool))
        rows.append(slim)

    t1 = time.time()
    scores = score(rows)
    print(f"[score] {len(rows):,} 条 / {time.time() - t1:.1f}s")

    for row, s in zip(rows, scores):
        row["active_score"] = round(float(s), 6)
        row["split"] = ad.split_of(row, salt=args.salt)

    # 各家族 × 分桶的**全量**计数（recall 分母）与分数带计数
    full = Counter((r["family"], r["split"]) for r in rows)
    band_ct = Counter()
    for r in rows:
        for b in BANDS:
            if r["active_score"] >= b:
                band_ct[(str(b), r["family"], r["split"])] += 1

    written = [r for r in rows if r["active_score"] >= args.score_min]
    written.sort(key=lambda r: (r["family"], r["split"], -r["active_score"]))

    split_counts = ad.hash_split_report(written)
    print("[split] 写入前（全量）:", dict(full.most_common(6)), "...")

    report = {
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "active": pol,
        "scorer": scorer_info,
        "score_min": args.score_min,
        "salt": args.salt,
        "bands": list(BANDS),
        "pools": per_pool,
        "label_conflicts": conflicts,
        "n_candidates": len(rows),
        "n_written": len(written),
        "full_counts_by_family_split": {f"{f}/{s}": int(v) for (f, s), v in sorted(full.items())},
        "band_counts": {
            f"{b}|{f}|{s}": int(v) for (b, f, s), v in sorted(band_ct.items()) if v
        },
        "written_by_family_split": split_counts,
        "written_by_label": {str(k): int(v) for k, v in
                             Counter(r["label"] for r in written).items()},
        "hygiene": {
            "excluded_training_fingerprints": len(fp["train"]),
            "excluded_calibration_pool": len(fp["calib"]),
            "excluded_testvec": len(fp["testvec"]),
            "overlap_written_with_train": sum(
                1 for r in written if r["sha1"] in fp["train"]),
            "overlap_written_with_calib": sum(
                1 for r in written if r["sha1"] in fp["calib"]),
            "overlap_written_with_testvec": sum(
                1 for r in written if r["sha1"] in fp["testvec"]),
        },
        "elapsed_s": round(time.time() - t0, 1),
    }

    print("[bands] 各家族在各分数带的样本数（written 子集）:")
    for fam in sorted({r["family"] for r in written}):
        sub = [r for r in written if r["family"] == fam]
        line = "  {:18s} n={:6d}".format(fam, len(sub))
        for b in BANDS:
            line += f"  >={b}:{sum(1 for r in sub if r['active_score'] >= b):5d}"
        print(line)

    if args.dry_run:
        print("[dry-run] 不写快照；报告：")
        print(json.dumps({k: report[k] for k in
                          ("n_candidates", "n_written", "written_by_label", "hygiene")},
                         ensure_ascii=False, indent=2))
        return

    os.makedirs(args.out_dir, exist_ok=True)
    for split in ad.SPLITS:
        part = [r for r in written if r["split"] == split]
        n = ad.write_jsonl(os.path.join(args.out_dir, f"arbiter_{split}.jsonl"), part)
        print(f"[write] {split}: {n:,} 条")
    with open(os.path.join(args.out_dir, "mining_report.json"), "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print(f"[write] mining_report.json -> {args.out_dir}")
    print(f"[done] {time.time() - t0:.1f}s")


if __name__ == "__main__":
    main()