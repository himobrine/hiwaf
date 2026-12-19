"""导出测试向量：请求 / 特征 / 模型期望输出，供 Rust 侧做一致性验证。

与旧版的区别：
  * **不再重训模型**，而是直接加载已导出的产物（`xgb_model.json` booster +
    `xgboost_v20261015_001.onnx`），因此 `xgb_proba` 与 ONNX 产物严格同源；
  * 请求集 = 合成请求 + **2026-11 新语料**的分组留出 test 各 100 条
    （`--corpus legacy` 可回到旧 HTTP Params，但旧数据已删除，仅用于历史复现）；
  * Isolation Forest 期望值取自精简 ONNX（Rust 使用的同一文件）；
  * **判定策略期望值**取自 `artifacts/decision_policy.json`（两通道阈值 + 融合动作），
    见 `thresholds.py`。Rust 侧必须逐条复现这些标记，阈值决策才受回归门禁保护。

输出 artifacts/testvec.json
"""
from __future__ import annotations

import argparse
import json
import os
import tempfile

import numpy as np

from dataset import generate, split
from features import FeatureExtractor

HERE = os.path.dirname(os.path.abspath(__file__))
ART = os.path.join(HERE, "artifacts")

N_SYNTH = 100
N_PER_CLASS = 20
SEED = 20261112


def sample_waf_requests(n_per_class: int = N_PER_CLASS) -> list:
    """从新语料的分组留出 test 里**每类取前 n 条**（按请求指纹排序，可复现）。

    为什么不用随机：testvec 是回归门禁的基准，样本集每次训练都变的话，
    "这次多了 3 条误判"就分不清是模型变了还是样本换了。
    """
    import realdata_waf as rw

    ds = rw.build_dataset(verbose=False)
    by = {}
    for r in ds["test"]:
        by.setdefault(r["label"], []).append(r)
    out = []
    for lab in sorted(by):
        rows = sorted(by[lab], key=rw.req_key_sha1)
        for r in rows[:n_per_class]:
            out.append({k: r.get(k) or "" for k in ("method", "path", "query", "body")} |
                       {"label": lab})
    print(f"[testvec] 新语料取样 {len(out)} 条（每类 ≤{n_per_class}）")
    return out


def sample_legacy_requests(n: int) -> list:
    """旧 HTTP Params（已删除）的复现路径；找不到就报错，不静默降级。"""
    from realdata import TRAINDATA, load_payloads

    path = os.path.join(TRAINDATA, "payload_test.csv")
    if not os.path.exists(path):
        raise SystemExit(f"[testvec] --corpus legacy 需要旧语料 {path}（已删除）")
    real = load_payloads(path)[:n]
    return [{"method": s["method"], "path": s["path"], "query": s["query"],
             "body": s["body"], "label": int(s["label"])} for s in real]


def rule_evidence(requests: list, ruleset_path: str) -> dict:
    """用 **Rust 权威实现**给这 200 条请求取规则证据（逐样本的命中权重）。

    为什么一定要取：门禁要重放**融合动作**，而融合里有规则通道。没有逐样本证据，
    Rust 侧只能按"规则通道不参与"算 —— 那验证的是一个线上不存在的语义。

    ⚠️ 判定来自 `waf-ai-proto rules replay`，Python 不重写一遍匹配（`re` 与 `regex`
    在 lookaround / 反向引用 / `$` 语义上都不同）。

    返回还带 `hits`（逐样本命中的规则 id 列表），供误报归因使用。
    """
    from service import toolchain

    n = len(requests)
    with tempfile.TemporaryDirectory(prefix="waf_tv_rules_") as td:
        corpus = os.path.join(td, "tv.jsonl")
        with open(corpus, "w", encoding="utf-8") as f:
            for i, r in enumerate(requests):
                f.write(json.dumps({"id": f"tv#{i}", "pool": "testvec",
                                    **{k: r.get(k) or "" for k in
                                       ("method", "path", "query", "body")}},
                                   ensure_ascii=False) + "\n")
        outp = os.path.join(td, "out.jsonl")
        p = toolchain.run_proto(["rules", "replay", "--rules", ruleset_path,
                                 "--in", corpus, "--out", outp], timeout=1200)
        if p.returncode != 0:
            raise SystemExit("[testvec] 规则回放失败：\n" + (p.stdout or "") + (p.stderr or ""))
        tail = (p.stderr or "").strip().splitlines()
        if tail:
            print("  " + tail[-1])
        by_id = {}
        for line in open(outp, encoding="utf-8"):
            o = json.loads(line)
            by_id[o["id"]] = o

    import hashlib
    sha = hashlib.sha1(open(ruleset_path, "rb").read()).hexdigest()[:16]
    ev = {"ruleset_sha1_16": [sha] * n, "weight": [], "block_weight": [], "hits": []}
    for i in range(n):
        o = by_id.get(f"tv#{i}")
        if o is None:
            raise SystemExit(f"[testvec] 规则回放漏了第 {i} 条")
        ev["weight"].append(float(o.get("weight") or 0.0))
        ev["block_weight"].append(float(o.get("block_weight") or 0.0))
        ev["hits"].append([(h.get("id") or h.get("rule") or h.get("name"))
                           for h in (o.get("hits") or [])])
    return ev


def main():
    ap = argparse.ArgumentParser(description="导出 Rust 一致性测试向量")
    ap.add_argument("--corpus", choices=["waf", "legacy"], default="waf",
                    help="请求集来源：waf=2026-11 新语料（默认）/ legacy=旧 HTTP Params（已删除）")
    ap.add_argument("--xgb-model", default=os.path.join(ART, "xgb_model.json"))
    ap.add_argument("--xgb-onnx", default=os.path.join(ART, "xgboost_v20261015_001.onnx"))
    ap.add_argument("--iforest-onnx", default=os.path.join(ART, "iforest_lean_v20261015_001.onnx"))
    ap.add_argument("--policy", default=os.path.join(ART, "decision_policy.json"))
    ap.add_argument("--out", default=os.path.join(ART, "testvec.json"))
    ap.add_argument("--keep-legacy", action="store_true",
                    help="覆盖前把现有 testvec 备份为 testvec_legacy.json（跨代对照用）")
    args = ap.parse_args()

    import onnxruntime as ort
    import xgboost as xgb

    # ---- 请求集：合成 + 真实 ----
    reqs, labels = generate(n_per_class=2000)
    _, _, te_r, te_y = split(reqs, labels)
    synth_r = [{k: r.get(k, "") for k in ("method", "path", "query", "body")}
               for r in te_r[:N_SYNTH]]
    synth_y = list(map(int, te_y[:N_SYNTH]))

    real = (sample_waf_requests() if args.corpus == "waf"
            else sample_legacy_requests(N_SYNTH))
    real_r = [{k: (r.get(k) or "") for k in ("method", "path", "query", "body")}
              for r in real]
    real_y = [int(r["label"]) for r in real]

    requests = synth_r + real_r
    y_true = synth_y + real_y

    # ---- Phase B：头部注入面样例（Cookie / UA / Referer / XFF）进跨语言门禁 ----
    hdr_rows = [
        ({"method": "GET", "path": "/app/login", "query": "", "body": "",
          "cookie": "uname=1' or 1=1-- -"}, 1),
        ({"method": "GET", "path": "/web/ua", "query": "", "body": "",
          "ua": "1' or 1=1-- -"}, 1),
        ({"method": "GET", "path": "/news/ref", "query": "", "body": "",
          "referer": "http://x/next?id=1'||(id=2)||'"}, 1),
        ({"method": "GET", "path": "/edge/xff", "query": "", "body": "",
          "headers": "x-forwarded-for: 0'||'a'='a"}, 1),
        ({"method": "GET", "path": "/page/n", "query": "?a=1", "body": "",
          "ua": "Mozilla/5.0 Chrome/120", "referer": "https://example.com/",
          "cookie": "sid=abc"}, 0),
    ]
    for r, lab in hdr_rows:
        requests.append({k: r.get(k, "") for k in
                         ("method", "path", "query", "body", "cookie", "ua",
                          "referer", "headers")})
        y_true.append(lab)

    import onnxruntime as _ort  # noqa: PLC0415
    _d = int(_ort.InferenceSession(args.xgb_onnx, providers=["CPUExecutionProvider"])
             .get_inputs()[0].shape[1])
    fx = FeatureExtractor(version="v6" if _d >= 128 else ("v5" if _d >= 120 else ("v4" if _d >= 112 else "v3")))
    X = np.asarray(fx.transform_batch(requests), dtype=np.float32)
    print(f"[testvec] {len(requests)} requests ({N_SYNTH} synthetic + {len(real_r)} {args.corpus})"
          f" x {X.shape[1]} features")

    # ---- XGBoost 期望输出：直接用已导出产物 ----
    booster = xgb.Booster()
    booster.load_model(args.xgb_model)
    dm = xgb.DMatrix(X)
    xgb_proba = booster.predict(dm)

    sess_x = ort.InferenceSession(args.xgb_onnx, providers=["CPUExecutionProvider"])
    xgb_ort = sess_x.run(None, {sess_x.get_inputs()[0].name: X})[1]
    xgb_sk_vs_ort = float(np.abs(xgb_proba - xgb_ort).max())
    print(f"[testvec] booster vs onnxruntime max|diff| = {xgb_sk_vs_ort:.6e}")

    # ---- Isolation Forest 期望输出：精简 ONNX（Rust 同一文件）----
    sess = ort.InferenceSession(args.iforest_onnx, providers=["CPUExecutionProvider"])
    E = sess.run(None, {sess.get_inputs()[0].name: X})[0].ravel()

    # ---- 判定策略（S7）：从 decision_policy.json 读取两条通道的阈值 ----
    # 背景见 REALDATA_EVALUATION.md §8.3：argmax 的误报落点不稳，改为「score + 标定阈值」。
    # 策略文件由 thresholds.py 生成（含"校准池不得含训练样本"的代码级守卫）。
    from thresholds import build_decision_block
    policy_path = args.policy
    if not os.path.exists(policy_path):
        raise SystemExit("[testvec] 缺 artifacts/decision_policy.json，请先跑：\n"
                         "         py -3.10 thresholds.py --pool file:... --train-keys ...")
    with open(policy_path, "r", encoding="utf-8") as f:
        policy = json.load(f)
    normal_idx = int(policy["supervised"]["normal_class_index"])
    sup_score = 1.0 - xgb_proba[:, normal_idx]
    zd_score = -E.astype(np.float64)

    # ---- 规则通道（第三通道）的逐样本证据 ----
    # 即使当前策略没启用规则通道也照样取：这样以后单改阈值（refresh_testvec）时，
    # testvec 已经带着证据，不必再重跑本脚本。
    rcfg = policy.get("rules") or {}
    rpath = ""
    if rcfg.get("ruleset_path"):
        rpath = os.path.join(HERE, rcfg["ruleset_path"])
    if not rpath or not os.path.exists(rpath):
        fallback = os.path.join(ART, "rules_authoritative.json")
        rpath = fallback if os.path.exists(fallback) else ""
    if rpath:
        print(f"[testvec] 规则证据 <- {os.path.relpath(rpath, HERE)}（Rust 回放）")
        rule_ev = rule_evidence(requests, rpath)
    else:
        print("[testvec] 无现役规则集 ⇒ 规则证据为空（规则通道被视为未启用）")
        rule_ev = {"ruleset_sha1_16": [""] * len(requests),
                   "weight": [0.0] * len(requests), "block_weight": [0.0] * len(requests)}

    decision = build_decision_block(policy, sup_score, zd_score, rule_ev)
    n_sup = sum(decision["supervised"]["expected_flagged"])
    n_zd = sum(decision["zero_day"]["expected_flagged"])
    n_zd_cross = sum(decision["zero_day"].get("expected_crossed") or [])
    n_rule = sum(decision["rules"]["expected_flagged"])
    counts = {}
    for a in decision["expected_action"]:
        counts[a] = counts.get(a, 0) + 1
    print(f"[testvec] 策略 @{policy['supervised']['target_fpr']}FPR: "
          f"监督 thr={policy['supervised']['threshold']:.6f} (标记 {n_sup}/{len(sup_score)})  "
          f"零日 thr={policy['zero_day']['threshold']:.6f} (标记 {n_zd})  动作 {counts}")
    if rcfg.get("enabled"):
        print(f"[testvec] 规则通道 = 启用（{rcfg.get('n_rules')} 条 / block "
              f"{rcfg.get('n_block_rules')} 条，阻断线 {rcfg.get('min_weight_to_block')}）："
              f"达阻断线 {n_rule} 条，指纹 {decision['rules']['ruleset_sha1_16']}")
        if any(decision["rules"]["weight"]):
            print(f"[testvec]   有规则命中的样本 {sum(1 for w in decision['rules']['weight'] if w):d} 条"
                  f"（这些样本的融合动作里含规则通道的贡献）")
    else:
        print("[testvec] 规则通道 = 未启用（证据已留存，但不影响动作）")
    if not decision["zero_day_enabled"]:
        print(f"[testvec] 零日通道 = **关闭**（安全降级）：原始穿阈 {n_zd_cross} 条仅留证，"
              f"不参与融合 -> 动作里不会有 alert")

    out = {
        "feature_names": fx.names,
        "feature_version": getattr(fx, "version", "v3"),
        "labels": {"0": "normal", "1": "sqli", "2": "xss", "3": "cmdi", "4": "traversal"},
        "requests": requests,
        "labels_true": y_true,
        "features": X.tolist(),
        "xgb_proba": xgb_proba.tolist(),
        "xgb_proba_ort": xgb_ort.tolist(),
        "xgb_sklearn_vs_ort_maxdiff": xgb_sk_vs_ort,
        "iforest_avg_path_len": E.tolist(),
        "decision": decision,
    }
    path = args.out
    if args.keep_legacy and os.path.exists(path):
        legacy = os.path.join(ART, "testvec_legacy.json")
        if not os.path.exists(legacy):
            import shutil
            shutil.copy2(path, legacy)
            print(f"[testvec] 旧向量已备份 -> {os.path.relpath(legacy, HERE)}")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f)
    print(f"[testvec] wrote {path}: {len(requests)} samples, {X.shape[1]} features")
    print("[testvec] note: Rust 侧需从原始 requests 重算特征并与 features / decision 比对")


if __name__ == "__main__":
    main()
