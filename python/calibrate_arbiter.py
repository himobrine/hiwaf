"""S4/S5：共形标定 + 阈值-仲裁权衡曲面 + 决策点 D1。

两件事，顺序很重要：

1. **共形标定**（安全的那一侧）：在**攻击标定集**上取 δ 分位，得到
   `q`，规则是 `p_attack <= q` 才放行。于是 `P(放行 | 攻击) <= δ` 由构造保证
   （有限样本用 `(δ(n+1))` 阶次序统计量，见 `conformal_q`）。
   δ 是**产品要认的漏放预算**，不是调参旋钮。

2. **权衡曲面**（值不值得做）：对每个现役阈值 T 与每个漏放预算 δ，
   在**同一个**漏放约束下比较三种放行规则的"能救回多少误报"：
       * arbiter  —— 按仲裁器 p_attack 从小到大放行
       * monotone —— 按现役分数 active_score 从小到大放行（"卡边缘样本"）
       * random   —— 在已拦样本里随机放行（下界，理论期望值）
   `arbiter` 若不能显著超过 `monotone`，说明它只是把现役模型重新学了一遍，
   这个方向就该停（D1）。负结果同样写进卡片。

用法：
    py -3.10 calibrate_arbiter.py
    py -3.10 calibrate_arbiter.py --deltas 0.001,0.005,0.01
"""
from __future__ import annotations

import argparse
import json
import os
import time
from collections import Counter, defaultdict

import numpy as np

import arbiter_data as ad
from thresholds import wilson_upper

HERE = os.path.dirname(os.path.abspath(__file__))
ART = os.path.join(HERE, "artifacts")
DEFAULT_DIR = os.path.join(ART, "staging", "arbiter_v1")

THRESHOLDS = (0.42, 0.30, 0.20, 0.10, 0.05)
DELTAS = (0.001, 0.005, 0.01)


def wilson_interval(k: int, n: int, z: float = 1.959963984540054):
    """二项比例的 Wilson 95% 双侧区间（小样本下比正态近似可靠）。"""
    if n <= 0:
        return 0.0, 1.0
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / denom
    return max(0.0, centre - half), min(1.0, centre + half)


# ---------------------------------------------------------------------------
def load_scores(out_dir: str, split: str, meta: dict):
    import onnxruntime as ort

    from features import FeatureExtractor

    rows = ad.read_jsonl(os.path.join(out_dir, f"arbiter_{split}.jsonl"))
    fx = FeatureExtractor(version=meta["feature_version"])
    X = np.asarray(fx.transform_batch(rows), dtype=np.float32)
    sess = ort.InferenceSession(os.path.join(out_dir, "arbiter.onnx"),
                                providers=["CPUExecutionProvider"])
    iname = sess.get_inputs()[0].name
    outs = [o.name for o in sess.get_outputs()]
    pidx = outs.index("probabilities") if "probabilities" in outs else 1
    p = sess.run(None, {iname: X})[pidx][:, 1].astype(np.float64)
    return rows, p


def conformal_q(attack_scores: np.ndarray, delta: float) -> float:
    """分裂共形：返回分位阈值 q，使 `P(s <= q | 攻击) <= delta`。

    用 `(delta*(n+1))` 阶次序统计量（含有限样本修正）。`k < 1` 时返回 -inf，
    表示样本量不足以在 δ 下放行任何攻击样本 —— 这是**正确**的行为，不是 bug。
    """
    a = np.sort(np.asarray(attack_scores, dtype=np.float64))
    n = len(a)
    if n == 0:
        return float("-inf")
    k = int(np.floor(delta * (n + 1)))
    if k < 1:
        return float("-inf")
    return float(a[min(k, n) - 1])


def rates_at_leak(blocked_benign_p: np.ndarray, blocked_attack_p: np.ndarray,
                  n_benign_total: int, n_attack_total: int, delta: float,
                  rule_order: np.ndarray | None = None):
    """在"漏放 <= δ"约束下，按给定顺序逐个放行，返回最大可救回的良性数。

    `rule_order` 为 None 时用 p_attack 升序（仲裁器）；否则用给定的分数升序。
    `benign_release_rate` 的分母是**被拦良性数**（误报回收率），不是全量良性；
    全量口径的净 FPR 由调用方用 total 计算 —— 两者混用会把 80k parquet
    带来的稀释误读成"仲裁器没用"。
    """
    n_b, n_a = len(blocked_benign_p), len(blocked_attack_p)
    if n_b == 0 or n_attack_total == 0:
        return {"released_benign": 0, "leaked_attack": 0,
                "benign_release_rate": 0.0, "attack_leak_rate": 0.0, "k": 0}
    if rule_order is None:
        order = np.argsort(np.concatenate([blocked_benign_p, blocked_attack_p]))
    else:
        order = rule_order
    labels = np.concatenate([np.zeros(n_b, dtype=int), np.ones(n_a, dtype=int)])[order]

    best_b = best_leak = best_k = 0
    rel_b = leaked = 0
    for i, lab in enumerate(labels):
        if lab == 0:
            rel_b += 1
        else:
            leaked += 1
        if leaked / n_attack_total > delta:
            break
        if rel_b > best_b:
            best_b, best_leak, best_k = rel_b, leaked, i + 1
    return {"released_benign": int(best_b), "leaked_attack": int(best_leak),
            "benign_release_rate": best_b / max(n_b, 1),
            "attack_leak_rate": best_leak / n_attack_total, "k": int(best_k)}


def expected_random(blocked_benign_p, blocked_attack_p, n_benign_total,
                    n_attack_total, delta, k_at_arbiter):
    """随机放行同等数量的期望值（下界基线）。"""
    if k_at_arbiter <= 0:
        return {"released_benign": 0.0, "leaked_attack": 0.0,
                "benign_release_rate": 0.0, "attack_leak_rate": 0.0}
    p_b = len(blocked_benign_p) / max(len(blocked_benign_p) + len(blocked_attack_p), 1)
    rel_b = k_at_arbiter * p_b
    return {"released_benign": round(float(rel_b), 1),
            "leaked_attack": round(float(k_at_arbiter * (1 - p_b)), 1),
            "benign_release_rate": rel_b / max(len(blocked_benign_p), 1),
            "attack_leak_rate": k_at_arbiter * (1 - p_b) / max(n_attack_total, 1)}


# ---------------------------------------------------------------------------
def main() -> None:
    ap = argparse.ArgumentParser(description="仲裁器共形标定 + 权衡曲面")
    ap.add_argument("--dir", default=DEFAULT_DIR)
    ap.add_argument("--deltas", default=",".join(str(d) for d in DELTAS))
    ap.add_argument("--thresholds", default=",".join(str(t) for t in THRESHOLDS))
    args = ap.parse_args()

    deltas = [float(x) for x in args.deltas.split(",") if x.strip()]
    thresholds = [float(x) for x in args.thresholds.split(",") if x.strip()]

    with open(os.path.join(args.dir, "arbiter_meta.json"), "r", encoding="utf-8") as f:
        meta = json.load(f)
    with open(os.path.join(args.dir, "mining_report.json"), "r", encoding="utf-8") as f:
        mining = json.load(f)

    full = Counter()
    for k, v in mining["full_counts_by_family_split"].items():
        fam, split = k.rsplit("/", 1)
        full[(fam, split)] = int(v)

    rows = {}
    p = {}
    for split in ad.SPLITS:
        rows[split], p[split] = load_scores(args.dir, split, meta)
        n = len(rows[split])
        n_pos = int(sum(r["label"] for r in rows[split]))
        print(f"[load] {split:5s} n={n:6d} attack={n_pos:6d} benign={n - n_pos:6d}")

    # ---- 共形标定：只看攻击 calib ----
    ca = rows["calib"]
    p_ca = p["calib"]
    atk_ca = p_ca[[i for i, r in enumerate(ca) if r["label"] == 1]]
    qs = {d: conformal_q(atk_ca, d) for d in deltas}
    print("\n[conformal] 攻击标定样本 n=", len(atk_ca), " q(δ):",
          {d: round(v, 6) for d, v in qs.items()})

    # ---- 测试集分母 ----
    te = rows["test"]
    te_atk_idx = [i for i, r in enumerate(te) if r["label"] == 1]
    te_ben_idx = [i for i, r in enumerate(te) if r["label"] == 0]
    p_te = p["test"]
    score_te = np.asarray([r["active_score"] for r in te], dtype=np.float64)

    # ---- 测试集真实分母：来自 mining_report 的**全量**候选计数 ----
    # mined 快照只保留 score>=score_min，直接拿它当分母会把 FPR/召回算高
    # （幸存者偏差）。良性/攻击的归属由 mining_report.pools 的键前缀决定。
    def pool_kind(fam: str) -> str:
        if f"benign/{fam}" in mining["pools"]:
            return "benign"
        if f"attack/{fam}" in mining["pools"]:
            return "attack"
        return "unknown"

    fam_totals = defaultdict(Counter)
    for (fam, split), n in full.items():
        if split != "test":
            continue
        fam_totals[fam][pool_kind(fam)] += int(n)

    n_atk_total = sum(c["attack"] for c in fam_totals.values())
    n_ben_total = sum(c["benign"] for c in fam_totals.values())
    print(f"[test] 真实分母 attack_total={n_atk_total} benign_total={n_ben_total}")
    print("       良性域分布:", {f: c["benign"] for f, c in sorted(fam_totals.items())
                                if c["benign"]})

    # ---- 曲面 ----
    surface = []
    for T in thresholds:
        ben_T = np.asarray([p_te[i] for i in te_ben_idx if score_te[i] >= T])
        atk_T = np.asarray([p_te[i] for i in te_atk_idx if score_te[i] >= T])
        s_atk_T = np.asarray([score_te[i] for i in te_atk_idx if score_te[i] >= T])
        s_ben_T = np.asarray([score_te[i] for i in te_ben_idx if score_te[i] >= T])

        base = {
            "threshold": T,
            "blocked_benign": int(len(ben_T)),
            "blocked_attack": int(len(atk_T)),
            "recall_no_arbiter": len(atk_T) / max(n_atk_total, 1),
            "fpr_no_arbiter": len(ben_T) / max(n_ben_total, 1),
        }
        for d in deltas:
            # 仲裁器：p_attack 升序
            arb = rates_at_leak(ben_T, atk_T, n_ben_total, n_atk_total, d)
            # 现役分单调：active_score 升序
            order = np.argsort(np.concatenate([s_ben_T, s_atk_T]))
            mon = rates_at_leak(ben_T, atk_T, n_ben_total, n_atk_total, d, order)
            rnd = expected_random(ben_T, atk_T, n_ben_total, n_atk_total, d,
                                  max(arb["k"], 0))

            recall_with = (len(atk_T) - arb["leaked_attack"]) / max(n_atk_total, 1)
            fpr_with = (len(ben_T) - arb["released_benign"]) / max(n_ben_total, 1)
            lo, hi = wilson_interval(arb["released_benign"], len(ben_T))
            surface.append({
                "threshold": T, "delta": d,
                "blocked_benign": base["blocked_benign"],
                "blocked_attack": base["blocked_attack"],
                "recall_no_arbiter": round(base["recall_no_arbiter"], 4),
                "fpr_no_arbiter": round(base["fpr_no_arbiter"], 4),
                "arbiter": {**{k: arb[k] for k in
                               ("released_benign", "leaked_attack", "k")},
                            "benign_release_rate": round(arb["benign_release_rate"], 4),
                            "attack_leak_rate": round(arb["attack_leak_rate"], 4),
                            "leak_95_upper": round(wilson_upper(arb["leaked_attack"],
                                                               max(len(atk_T), 1)), 4)},
                "monotone": {**{k: mon[k] for k in
                                ("released_benign", "leaked_attack", "k")},
                             "benign_release_rate": round(mon["benign_release_rate"], 4),
                             "attack_leak_rate": round(mon["attack_leak_rate"], 4)},
                "random_expected": {k: (round(v, 4) if isinstance(v, float) else v)
                                    for k, v in rnd.items()},
                "recall_with_arbiter": round(recall_with, 4),
                "fpr_with_arbiter": round(fpr_with, 4),
                "release_gain_pp_vs_monotone": round(
                    100 * (arb["benign_release_rate"] - mon["benign_release_rate"]), 2),
                "release_rate_ci95": [round(lo, 4), round(hi, 4)],
            })

    # ---- 分域良性：误报到底集中在哪个域（聚合 FPR 会被 parquet 稀释）----
    T0 = next((t for t in thresholds if abs(t - mining["active"]["threshold"]) < 1e-9),
              thresholds[0])
    benign_domain = []
    for fam, c in sorted(fam_totals.items()):
        if c["benign"] <= 0:
            continue
        idxs = [i for i in te_ben_idx if te[i]["family"] == fam]
        blocked = [i for i in idxs if score_te[i] >= T0]
        released = [i for i in blocked if p_te[i] <= qs[deltas[0]]]
        benign_domain.append({
            "family": fam, "total": int(c["benign"]),
            "blocked_at_T0": len(blocked), "released_at_delta_min": len(released),
            "block_rate": round(len(blocked) / max(c["benign"], 1), 4)})
    print("\n[domain] 良性分域（T0 下）:")
    for d_ in benign_domain:
        print(f"  {d_['family']:18s} total={d_['total']:6d} blocked={d_['blocked_at_T0']:5d} "
              f"({d_['block_rate']:.3%}) released(δ={deltas[0]:g})={d_['released_at_delta_min']}")

    # ---- 分族攻击召回/漏放（阈值下调的真实收益在这里，聚合数被已知家族淹没）----
    attack_family = []
    for T in thresholds:
        for fam in sorted({te[i]["family"] for i in te_atk_idx}):
            total = fam_totals[fam]["attack"]
            if total <= 0:
                continue
            idxs = [i for i in te_atk_idx if te[i]["family"] == fam]
            blocked = [i for i in idxs if score_te[i] >= T]
            leaked = [i for i in blocked if p_te[i] <= qs[deltas[0]]]
            attack_family.append({
                "threshold": T, "family": fam, "total": int(total),
                "blocked": len(blocked),
                "recall": round(len(blocked) / total, 4),
                "leaked_at_delta_min": len(leaked),
                "leak_rate": round(len(leaked) / total, 4)})

    print("\n[family] 攻击分族召回（δ=%g 的漏放一并给出）:" % deltas[0])
    print("  {:10s} {:18s} {:>7s} {:>7s} {:>8s} {:>7s}".format(
        "T", "family", "total", "blocked", "recall", "leaked"))
    for rec in attack_family:
        if abs(rec["threshold"] - T0) > 1e-9 and rec["threshold"] != min(thresholds):
            continue
        print("  {:10} {:18s} {:7d} {:7d} {:8.3%} {:7d}".format(
            rec["threshold"], rec["family"], rec["total"], rec["blocked"],
            rec["recall"], rec["leaked_at_delta_min"]))

    # ---- 分族漏放（在现役阈值 + 各 δ 下）----
    per_family = []
    for d in deltas:
        agg = defaultdict(lambda: {"n": 0, "blocked": 0, "leaked": 0, "released": 0})
        for i in te_atk_idx:
            r = te[i]
            agg[r["family"]]["n"] += 1
        for i in te_atk_idx:
            r = te[i]
            if score_te[i] >= T0:
                agg[r["family"]]["blocked"] += 1
                if p_te[i] <= qs[d]:
                    agg[r["family"]]["leaked"] += 1
        for fam, a in sorted(agg.items()):
            per_family.append({"delta": d, "family": fam, **a,
                               "leak_rate": round(a["leaked"] / max(a["n"], 1), 4)})

    # ---- D1 判决 ----
    verdict = []
    for rec in surface:
        if abs(rec["threshold"] - T0) > 1e-9:
            continue
        gain = rec["release_gain_pp_vs_monotone"]
        ok_gain = gain >= 10.0
        ok_fpr = rec["fpr_with_arbiter"] <= 0.00658
        verdict.append({"delta": rec["delta"], "release_gain_pp": gain,
                        "fpr_with_arbiter": rec["fpr_with_arbiter"],
                        "pass_gain_ge_10pp": ok_gain, "pass_fpr_le_0.658pct": ok_fpr,
                        "pass": bool(ok_gain and ok_fpr)})

    # ---- 控制台表 ----
    print(f"\n[surface] 全表（T0={T0} 为现役阈值）")
    hdr = ("T", "delta", "blocked_b", "blocked_a", "recall_no", "fpr_no",
           "rel_b", "leak", "recall_with", "fpr_with", "gain_pp")
    print("  " + "  ".join(f"{h:>10s}" for h in hdr))
    for rec in surface:
        mark = "*" if abs(rec["threshold"] - T0) < 1e-9 else " "
        print(mark + " " + "  ".join(f"{v:>10}" for v in (
            rec["threshold"], rec["delta"], rec["blocked_benign"], rec["blocked_attack"],
            rec["recall_no_arbiter"], rec["fpr_no_arbiter"],
            rec["arbiter"]["released_benign"], rec["arbiter"]["leaked_attack"],
            rec["recall_with_arbiter"], rec["fpr_with_arbiter"],
            rec["release_gain_pp_vs_monotone"])))

    print("\n[d1] 判决：")
    for v in verdict:
        print(f"  δ={v['delta']}: 良性退回增益 {v['release_gain_pp']:+.2f}pp  "
              f"fpr_with={v['fpr_with_arbiter']:.4%}  -> "
              f"{'PASS' if v['pass'] else 'FAIL'}")

    # ---- 头号结论：降阈值 + 仲裁器 能不能做到"同 FPR 下更高召回"----
    def _exploit_recall(T):
        rec = [r for r in attack_family if r["family"] == "exploit"
               and abs(r["threshold"] - T) < 1e-9]
        return rec[0]["recall"] if rec else None

    base_rec = [r for r in surface if abs(r["threshold"] - T0) < 1e-9]
    base_fpr = base_rec[0]["fpr_no_arbiter"] if base_rec else 0.0
    base_exploit = _exploit_recall(T0) or 0.0
    headline = []
    for rec in surface:
        if abs(rec["threshold"] - T0) < 1e-9:
            continue
        ex = _exploit_recall(rec["threshold"]) or 0.0
        headline.append({
            "T": rec["threshold"], "delta": rec["delta"],
            "fpr_with_arbiter": rec["fpr_with_arbiter"],
            "fpr_no_arbiter": rec["fpr_no_arbiter"],
            "recall_exploit": ex,
            "recall_all": rec["recall_with_arbiter"],
            "vs_baseline": {
                "delta_fpr_pp": round(100 * (rec["fpr_with_arbiter"] - base_fpr), 4),
                "delta_exploit_recall_pp": round(100 * (ex - base_exploit), 2)},
            "pareto_dominates": bool(
                rec["fpr_with_arbiter"] <= base_fpr + 1e-9 and ex > base_exploit),
        })
    print("\n[headline] 相对现役（T=%.2f, 无仲裁器）:" % T0)
    for h in headline:
        if h["pareto_dominates"]:
            print(f"  T={h['T']:.2f} δ={h['delta']}: FPR {h['fpr_with_arbiter']:.4%} "
                  f"(基线 {base_fpr:.4%}) → exploit 召回 {h['recall_exploit']:.2%} "
                  f"(+{h['vs_baseline']['delta_exploit_recall_pp']:.1f}pp)")

    # ---- caveats：写死在卡片里，避免只看 PASS 就下结论 ----
    t0_rec = [r for r in surface if abs(r["threshold"] - T0) < 1e-9]
    n_blocked_b0 = t0_rec[0]["blocked_benign"] if t0_rec else 0
    parquet_share = 0.0
    ben_total_all = sum(c["benign"] for c in fam_totals.values())
    if ben_total_all:
        parquet_share = fam_totals["parquet_holdout"]["benign"] / ben_total_all
    caves = [
        f"T0={T0} 下测试集被拦良性只有 {n_blocked_b0} 条，退回率的 95% 区间很宽；"
        f"D1 的 PASS 是方向性证据，不是稳定效果量。",
        f"良性候选 {parquet_share:.1%} 来自 parquet 留出桶，聚合 FPR 被该域稀释；"
        f"看分域表（benign_domain_at_T0），不要只看总和。",
        "攻击候选几乎全部来自现役模型的已知家族（该集合召回 ~98%），"
        "漏放率对**未见攻击族**是乐观估计；跨族证据应只看 exploit / bypass 分族行。",
        "本卡的 FPR 只含监督通道，不含规则通道，不能与 decision_policy 里的"
        "融合阻断 FPR（0.658%）直接比较。",
        "共形的覆盖率保证针对攻击标定集的整体分布，不保证每个攻击族都在 δ 以内；"
        "分族漏放见 per_family_leak_at_T0。",
    ]

    card = {
        "schema": "arbiter-card/1",
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "active_policy": mining["active"],
        "data": {"score_min": mining["score_min"], "salt": mining["salt"],
                 "n_written": mining["n_written"],
                 "written_by_label": mining["written_by_label"],
                 "test_attack_total": n_atk_total, "test_benign_total": n_ben_total,
                 "hygiene": mining["hygiene"]},
        "arbiter": {"feature_version": meta["feature_version"],
                    "params": meta["params"],
                    "onnx_vs_sklearn_maxdiff_200": meta.get("onnx_vs_sklearn_maxdiff_200")},
        "conformal": {"n_calib_attack": int(len(atk_ca)),
                      "q": {str(d): qs[d] for d in deltas},
                      "note": "放行规则：p_attack <= q(δ)；k<1 时 q=-inf，表示样本量"
                              "不足以在该 δ 下放行任何样本"},
        "surface": surface,
        "headline_vs_active": {"baseline_T": T0, "baseline_fpr": base_fpr,
                               "baseline_exploit_recall": base_exploit,
                               "candidates": headline},
        "attack_family_recall": attack_family,
        "benign_domain_at_T0": benign_domain,
        "per_family_leak_at_T0": {"T0": T0, "rows": per_family},
        "d1": verdict,
        "caveats": caves,
        "d1_criteria": {"release_gain_pp_vs_monotone_ge": 10.0,
                        "fpr_with_arbiter_le": 0.00658,
                        "note": "增益口径：在相同漏放预算 δ 下，仲裁器能退回的良性"
                                "比例 − 按现役分单调退回的比例（百分点）"},
    }
    path = os.path.join(args.dir, "arbiter_card.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(card, f, ensure_ascii=False, indent=2)
    print(f"\n[card] {path}")


if __name__ == "__main__":
    main()