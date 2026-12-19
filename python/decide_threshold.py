"""阈值决策（S5 的落地版）：把**规则通道**也算进去，给出监督阈值建议。

为什么单独一个脚本：
    `calibrate_arbiter.py` 只看监督通道。线上动作是 `规则 OR 监督` 的融合，
    而且规则可能已经拦掉了一部分"监督漏掉"的攻击。要回答"阈值能不能降"，
    必须在**融合口径**下算 FPR 与召回，否则会把规则已经覆盖的收益重复计入。

做法：
    1. 复用 `mine_arbiter_data.collect_candidates` 拿全量候选（不只看分歧区）；
    2. 现役 ONNX 打 `active_score`（唯一通道）；
    3. **Rust 权威实现**给全部请求打规则证据（`waf-ai-proto rules replay`）——
       Python 重写一遍正则会漂（`$` / lookaround / 转义），这里不重写；
    4. 对每个候选阈值 T 算融合动作 = `score>=T OR block_weight>=min_weight_to_block`；
    5. 按"聚合 FPR 不高于现役 **且** 每个良性域 FPR ≤ 上限"选点，输出建议。

不改任何现役产物：只读 `decision_policy.json`，只写 `artifacts/staging/`。

用法：
    py -3.10 decide_threshold.py
    py -3.10 decide_threshold.py --max-domain-fpr 0.01
    py -3.10 decide_threshold.py --dry-run          # 只打印，不写文件
"""
from __future__ import annotations

import argparse
import json
import os
import time
from collections import Counter, defaultdict

import numpy as np

import arbiter_data as ad
import mine_arbiter_data as mining

HERE = os.path.dirname(os.path.abspath(__file__))
ART = os.path.join(HERE, "artifacts")
DEFAULT_OUT = os.path.join(ART, "staging", "arbiter_v1")
CANDIDATES = (0.42, 0.30, 0.20, 0.10, 0.05, 0.02)


def main() -> None:
    ap = argparse.ArgumentParser(description="融合口径下的监督阈值决策")
    ap.add_argument("--policy", default=os.path.join(ART, "decision_policy.json"))
    ap.add_argument("--rules", default=os.path.join(ART, "rules_authoritative.json"))
    ap.add_argument("--out-dir", default=DEFAULT_OUT)
    ap.add_argument("--thresholds", default=",".join(str(t) for t in CANDIDATES))
    ap.add_argument("--max-domain-fpr", type=float, default=0.01,
                    help="单个良性域的 FPR 绝对值上限（默认 1%%）；已有高于该值的域"
                         "按「不回归」处理（小样本域绝对上限没有意义）")
    ap.add_argument("--domain-noise", type=int, default=1,
                    help="小样本良性域（n<200）允许回归的**条数**容差（默认 1 条）。"
                         "n=56 的域上多拦 1 条就是 +1.8pp，不该由它决定阈值。")
    ap.add_argument("--fpr-budget", type=float, default=0.01,
                    help="融合阻断 FPR 预算（默认 1%%，即 decision_policy 的 nominal_target_fpr；"
                         "规则通道从这 1%% 里扣自己的实测误报，见 policy.rules.sup_target_fpr）")
    ap.add_argument("--safety", type=float, default=0.8,
                    help="选点时只用到预算的这个比例（默认 0.8，留 20%% 余量）")
    ap.add_argument("--no-fur-anomaly", action="store_true")
    ap.add_argument("--out-name", default="threshold_decision",
                    help="输出文件名（不含 .json），便于把「现役规则」与「候选规则」两版并存")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    # 相对路径按脚本目录解析（Rust 二进制的工作目录不一定是 python/）
    if not os.path.isabs(args.rules):
        cand = os.path.join(HERE, args.rules)
        if os.path.exists(cand):
            args.rules = cand
    if not os.path.exists(args.rules):
        raise SystemExit(f"规则集不存在：{args.rules}")

    t0 = time.time()
    thresholds = [float(x) for x in args.thresholds.split(",") if x.strip()]
    pol = mining.load_policy(args.policy)
    sup_thr = pol["threshold"]
    rdoc = json.load(open(args.rules, "r", encoding="utf-8"))
    mw = float(rdoc.get("min_weight_to_block", 1.0))
    print(f"[policy] v{pol['policy_version']} 监督阈值 {sup_thr:.4f}；"
          f"规则阻断线 {mw}（{rdoc.get('n_block_rules', '?')} 条 block 规则）")

    # ---- 全量候选 + 监督分数 ----
    cands, pools, fp = mining.collect_candidates(not args.no_fur_anomaly)
    cands, conflicts = mining.resolve_label_conflicts(cands)
    rows = [ad._slim(r, label=lab, family=fam, source=str(r.get("source") or pool))
            for r, fam, lab, pool in cands]
    print(f"[collect] {len(rows):,} 条（冲突 {len(conflicts)} 组）")

    score, _ = mining.make_scorer(os.path.join(ART, pol["artifact"]))
    s = score(rows)
    for r, v in zip(rows, s):
        r["active_score"] = float(v)
    print(f"[score] {time.time() - t0:.0f}s")

    # ---- 规则证据（Rust 权威实现）----
    from export_testvec import rule_evidence
    t1 = time.time()
    ev = rule_evidence(rows, args.rules)
    bw = np.asarray(ev["block_weight"], dtype=float)
    for i, r in enumerate(rows):
        r["rule_block_weight"] = float(bw[i])
    hits = ev.get("hits") or [[] for _ in rows]
    n_rule_hit = int((bw + 1e-9 >= mw).sum())
    print(f"[rules] {time.time() - t1:.0f}s  规则阻断命中 {n_rule_hit:,} / {len(rows):,}")

    # ---- 分母（按家族）----
    def kind(fam):
        return "benign" if f"benign/{fam}" in pools else "attack"

    fam_total = Counter()
    for r in rows:
        fam_total[(kind(r["family"]), r["family"])] += 1
    n_ben = sum(v for (k, _), v in fam_total.items() if k == "benign")
    n_atk = sum(v for (k, _), v in fam_total.items() if k == "attack")
    print(f"[denominator] benign={n_ben:,} attack={n_atk:,}")

    # ---- 每个阈值：融合口径 ----
    def evaluate(T: float) -> dict:
        sup = s >= T
        rule = bw + 1e-9 >= mw
        fused = sup | rule
        ben = np.array([kind(r["family"]) == "benign" for r in rows])
        atk = ~ben

        def rate(mask):
            return float(mask.sum()) / max(len(mask), 1)

        dom = {}
        # 分域良性 FPR
        domain_fpr = {}
        for (k, fam), n in fam_total.items():
            if k != "benign":
                continue
            idx = [i for i, r in enumerate(rows) if r["family"] == fam]
            domain_fpr[fam] = float(fused[idx].sum()) / max(n, 1)
        # 分族攻击召回
        family_recall = {}
        for (k, fam), n in fam_total.items():
            if k != "attack":
                continue
            idx = [i for i, r in enumerate(rows) if r["family"] == fam]
            family_recall[fam] = float(fused[idx].sum()) / max(n, 1)

        return {
            "threshold": T,
            "fpr_fused": rate(fused[ben]),
            "fpr_supervised": rate(sup[ben]),
            "fpr_rules": rate(rule[ben]),
            "recall_fused": rate(fused[atk]),
            "recall_supervised": rate(sup[atk]),
            "recall_rules": rate(rule[atk]),
            "benign_blocked": int(fused[ben].sum()),
            "attack_blocked": int(fused[atk].sum()),
            "blocked_by_rules_only": int((rule & ~sup).sum()),
            "blocked_by_sup_only": int((sup & ~rule).sum()),
            "blocked_by_both": int((sup & rule).sum()),
            "domain_fpr": {k: round(v, 6) for k, v in sorted(domain_fpr.items())},
            "family_recall": {k: round(v, 6) for k, v in sorted(family_recall.items())},
        }

    table = [evaluate(T) for T in thresholds]
    base = next(r for r in table if abs(r["threshold"] - sup_thr) < 1e-9)

    # ---- 选点：预算口径 + 分域不回归（小样本域给条数容差）----
    def allowed_domain_rate(fam: str) -> float:
        """该良性域允许的 FPR 上限。小样本域先按「当前条数 + noise」算，再与绝对上限取大。"""
        n = fam_total[("benign", fam)]
        cur = base["domain_fpr"].get(fam, 0.0)
        allowed = max(cur, args.max_domain_fpr)
        if n and n < 200:
            cur_blocked = int(round(cur * n))
            allowed = max(allowed, (cur_blocked + max(args.domain_noise, 0)) / n)
        return allowed

    def ok(rec, budget_ratio=1.0):
        if rec["fpr_fused"] > args.fpr_budget * budget_ratio + 1e-12:
            return False
        for fam, v in rec["domain_fpr"].items():
            if v > allowed_domain_rate(fam) + 1e-12:
                return False
        return True

    feasible = [r for r in table if ok(r)]
    # 首选：预算的 safety 比例内、且阈值最低（召回最高）
    safe = [r for r in table if ok(r, args.safety)]
    best = min(safe, key=lambda r: r["threshold"]) if safe else (
        min(feasible, key=lambda r: r["threshold"]) if feasible else base)

    print("\n[table] 融合口径（规则 OR 监督）")
    hdr = ("T", "FPR", "sup_only", "rules_only", "recall", "exploit", "benign_blk",
           "rules_only_blk")
    print("  " + "  ".join(f"{h:>12s}" for h in hdr))
    for r in table:
        mark = "*" if abs(r["threshold"] - sup_thr) < 1e-9 else (
            ">" if r is best else " ")
        print(mark + " " + "  ".join(f"{v:>12}" for v in (
            r["threshold"], round(r["fpr_fused"], 5),
            round(r["fpr_supervised"], 5), round(r["fpr_rules"], 5),
            round(r["recall_fused"], 4),
            round(r["family_recall"].get("exploit", float("nan")), 4),
            r["benign_blocked"], r["blocked_by_rules_only"])))

    print("\n[why-not] 每个阈值被拒的原因：")
    for r in table:
        reasons = []
        if r["fpr_fused"] > args.fpr_budget + 1e-12:
            reasons.append(f"聚合 FPR {r['fpr_fused']:.3%} > 预算 {args.fpr_budget:.3%}")
        over = [f"{fam} {v:.2%} (允许 {allowed_domain_rate(fam):.2%})"
                for fam, v in r["domain_fpr"].items()
                if v > allowed_domain_rate(fam) + 1e-12]
        if over:
            reasons.append("分域回归: " + ", ".join(over))
        print(f"  T={r['threshold']:<5} " + ("可接受" if not reasons else "；".join(reasons)))

    print(f"\n[domains @{best['threshold']}] 良性分域 FPR（括号内为现役）：")
    for k, v in best["domain_fpr"].items():
        cur = base["domain_fpr"].get(k, 0.0)
        flag = "  <-- 高于 1%，先查规则误报" if v > args.max_domain_fpr + 1e-12 else ""
        print(f"  {k:18s} {v:.4%} （{cur:.4%}）{flag}")

    # 高 FPR 域的成因拆分（监督 / 规则 / 两者）+ 规则归因
    domain_diag = {}
    for fam, v in best["domain_fpr"].items():
        if v <= args.max_domain_fpr + 1e-12:
            continue
        idx = [i for i, r in enumerate(rows) if r["family"] == fam and kind(fam) == "benign"]
        sup = np.array([s[i] >= best["threshold"] for i in idx])
        rule = np.array([bw[i] + 1e-9 >= mw for i in idx])
        top_rules = Counter()
        for i, hit in zip(idx, rule):
            if hit:
                for rid in hits[i]:
                    if rid:
                        top_rules[rid] += 1
        domain_diag[fam] = {
            "n": len(idx), "blocked_supervised": int(sup.sum()),
            "blocked_rules": int(rule.sum()), "blocked_both": int((sup & rule).sum()),
            "top_block_rules": top_rules.most_common(6)}
        print(f"    {fam}: 共 {len(idx)} 条，监督 {int(sup.sum())} / 规则 {int(rule.sum())} "
              f"/ 两者 {int((sup & rule).sum())}；命中规则 {top_rules.most_common(4)}")

    print(f"\n[budget] 融合 FPR 预算 {args.fpr_budget:.4%}，选点用 {args.safety:.0%} "
          f"= {args.fpr_budget * args.safety:.4%}")
    print(f"[verdict] 建议阈值 **{best['threshold']}**"
          f"（融合 FPR {best['fpr_fused']:.4%} vs 现役 {base['fpr_fused']:.4%}；"
          f"exploit 召回 {best['family_recall'].get('exploit', 0):.2%} vs "
          f"{base['family_recall'].get('exploit', 0):.2%}；"
          f"聚合召回 {best['recall_fused']:.2%} vs {base['recall_fused']:.2%}）")
    if feasible and best is not min(feasible, key=lambda r: r["threshold"]):
        more = min(feasible, key=lambda r: r["threshold"])
        print(f"[note] 若愿意用满预算，最低可行阈值是 {more['threshold']}"
              f"（FPR {more['fpr_fused']:.4%}，exploit "
              f"{more['family_recall'].get('exploit', 0):.2%}）")

    # ---- 策略书账面对不上时要说清楚（手工阈值会留下这个坑）----
    raw_pol = json.load(open(args.policy, "r", encoding="utf-8"))
    sup_blk = raw_pol.get("supervised") or {}
    bookkeeping = {
        "policy_version": raw_pol.get("version"),
        "policy_threshold": sup_blk.get("threshold"),
        "policy_target_fpr": sup_blk.get("target_fpr"),
        "policy_actual_fpr_at_effective": sup_blk.get("actual_fpr_at_effective"),
        "policy_fused_block_fpr_on_pool": raw_pol.get("fused_block_fpr_on_pool"),
        "policy_nominal_target_fpr": (raw_pol.get("rules") or {}).get("nominal_target_fpr"),
        "measured_fused_fpr_at_policy_threshold": round(base["fpr_fused"], 6),
        "note": "policy 里的 fused_block_fpr_on_pool / actual_fpr_at_effective 是按"
                "标定阈值（非 manual 值）算的派生字段；手工改过 threshold 的策略里，"
                "它们不再描述实际工作点。以本行 measured_* 为准。",
    }
    print("\n[bookkeeping] policy 自报 vs 实测：")
    print(f"  policy 记录 fused_block_fpr_on_pool = "
          f"{bookkeeping['policy_fused_block_fpr_on_pool']}")
    print(f"  本次实测（同阈值 {sup_thr}）= {base['fpr_fused']:.4%}"
          f"（分母 {n_ben:,}，口径与 policy 的 12k 池不同）")
    print(f"  policy 的 nominal_target_fpr = {bookkeeping['policy_nominal_target_fpr']}，"
          f"本脚本默认以它为预算")

    result = {
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "active": {**pol, "rules_min_weight_to_block": mw,
                   "rules_n_block": rdoc.get("n_block_rules")},
        "denominators": {"benign": n_ben, "attack": n_atk, "rule_block_hits": n_rule_hit},
        "selection": {"fpr_budget": args.fpr_budget, "safety": args.safety,
                      "max_domain_fpr": args.max_domain_fpr,
                      "domain_noise": args.domain_noise,
                      "feasible": [r["threshold"] for r in feasible]},
        "table": table,
        "domain_diagnostics": domain_diag,
        "policy_bookkeeping": bookkeeping,
        "recommended_threshold": best["threshold"],
        "note": "FPR 分母是本次候选全集（parquet 留出桶为主），与 decision_policy 的"
                "0.658% 不同口径，不可直接比较；看相对变化与分域值。",
        "elapsed_s": round(time.time() - t0, 1),
    }

    if args.dry_run:
        print("\n[dry-run] 不写文件")
        return
    os.makedirs(args.out_dir, exist_ok=True)
    path = os.path.join(args.out_dir, f"{args.out_name}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    print(f"[write] {path}")
    print(f"[hint] 预览策略（不碰现役）：py -3.10 thresholds.py --out "
          f"artifacts/staging/arbiter_v1/decision_policy_T{best['threshold']}.json "
          f"--pool file:artifacts/calibration_pool.jsonl "
          f"--train-keys artifacts/training_keys.txt")


if __name__ == "__main__":
    main()