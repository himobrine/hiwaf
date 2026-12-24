"""一次性迁移：把现役 146 条规则统一到 0–100 权重等级 + 统一阻断线 100。

做三件事：
  1. rules_authoritative.json：block 规则统一为 L1=100；alert 规则按
     severity / 旧权重映射到 L2-L6；min_weight_to_block=100；
  2. decision_policy.json：rules.ruleset_sha1_16 / min_weight_to_block / version；
  3. testvec.json：用 Rust 权威回放重算逐样本规则证据，再按新策略重算 decision 块
     （保证 Rust 门禁的“策略 vs testvec”同源断言继续成立）。

幂等：重复执行不会重复加版本号（若已经迁移过则无变化）。
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from service import weight_levels  # noqa: E402

ART = os.path.join(HERE, "artifacts")
RULES = os.path.join(ART, "rules_authoritative.json")
POLICY = os.path.join(ART, "decision_policy.json")
TESTVEC = os.path.join(ART, "testvec.json")


def _write_json(path: str, doc) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, indent=1)
    os.replace(tmp, path)


def _sha1_16(path: str) -> str:
    h = hashlib.sha1()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()[:16]


def _replay_rule_evidence(requests, ruleset_path):
    from service import toolchain

    n = len(requests)
    with tempfile.TemporaryDirectory(prefix="waf_wmig_") as td:
        corpus = os.path.join(td, "tv.jsonl")
        with open(corpus, "w", encoding="utf-8") as f:
            for i, r in enumerate(requests):
                f.write(json.dumps({
                    "id": f"tv#{i}", "pool": "testvec",
                    **{k: r.get(k) or "" for k in ("method", "path", "query", "body")},
                }, ensure_ascii=False) + "\n")
        outp = os.path.join(td, "out.jsonl")
        p = toolchain.run_proto(
            ["rules", "replay", "--rules", ruleset_path, "--in", corpus, "--out", outp],
            timeout=1200,
        )
        if p.returncode != 0:
            raise SystemExit("规则回放失败：\n" + (p.stdout or "") + (p.stderr or ""))
        by_id = {}
        with open(outp, encoding="utf-8") as f:
            for line in f:
                o = json.loads(line)
                by_id[o["id"]] = o
    sha = _sha1_16(ruleset_path)
    ev = {"ruleset_sha1_16": [sha] * n, "weight": [], "block_weight": []}
    for i in range(n):
        o = by_id[f"tv#{i}"]
        ev["weight"].append(float(o.get("weight") or 0.0))
        ev["block_weight"].append(float(o.get("block_weight") or 0.0))
    return ev


def main():
    # 1) authoritative rules
    with open(RULES, "r", encoding="utf-8") as f:
        rdoc = json.load(f)
    old_sha = _sha1_16(RULES)
    already = (
        abs(float(rdoc.get("min_weight_to_block") or 0.0) - weight_levels.BLOCK_LINE) < 1e-9
        and all(weight_levels.is_weight_level(r.get("weight")) for r in (rdoc.get("rules") or []))
    )
    if not already:
        rdoc = weight_levels.normalize_ruleset(rdoc)
        rdoc["ruleset_id"] = f"{rdoc.get('ruleset_id', 'authoritative')}-wlevel1"
        rdoc["generated_at"] = int(time.time() * 1000)
        # 重新计算 counts / 权重分布
        counts = rdoc.setdefault("counts", {})
        counts["block"] = sum(1 for r in rdoc["rules"] if r.get("action") == "block")
        counts["alert"] = len(rdoc["rules"]) - counts["block"]
        counts["by_weight"] = {
            str(int(w)): sum(1 for r in rdoc["rules"] if abs(float(r["weight"]) - w) < 1e-9)
            for w in weight_levels.WEIGHT_LEVELS
        }
        _write_json(RULES, rdoc)
        print(f"[weights] 迁移 {len(rdoc['rules'])} 条规则；阻断线 {rdoc['min_weight_to_block']}")
    else:
        print("[weights] 规则集已是统一等级，无需迁移")
    new_sha = _sha1_16(RULES)
    print(f"[weights] rules sha1_16: {old_sha} -> {new_sha}")

    # 2) decision_policy
    with open(POLICY, "r", encoding="utf-8") as f:
        policy = json.load(f)
    rcfg = policy.setdefault("rules", {})
    changed_policy = False
    if abs(float(rcfg.get("min_weight_to_block") or 0.0) - weight_levels.BLOCK_LINE) > 1e-9:
        rcfg["min_weight_to_block"] = weight_levels.BLOCK_LINE
        changed_policy = True
    if rcfg.get("ruleset_sha1_16") != new_sha:
        rcfg["ruleset_sha1_16"] = new_sha
        changed_policy = True
    rcfg["n_rules"] = len(rdoc["rules"])
    rcfg["n_block_rules"] = sum(1 for r in rdoc["rules"] if r.get("action") == "block")
    rcfg["weight_levels"] = list(weight_levels.WEIGHT_LEVELS)
    if changed_policy:
        policy["version"] = int(policy.get("version") or 1) + 1
        policy["generated_by"] = "python/migrate_unified_weights.py"
        _write_json(POLICY, policy)
        print(f"[weights] policy -> v{policy['version']} min_weight_to_block=100 sha={new_sha}")
    else:
        print("[weights] policy 已迁移，无需修改")

    # 3) testvec
    if not os.path.exists(TESTVEC):
        print("[weights] testvec.json 不存在，跳过")
        return
    with open(TESTVEC, "r", encoding="utf-8") as f:
        tv = json.load(f)
    dec = tv.get("decision") or {}
    reqs = tv.get("requests") or []
    if not dec or not reqs:
        print("[weights] testvec 缺少 decision/requests，跳过")
        return
    if (dec.get("policy_version") == policy.get("version")
            and dec.get("rules", {}).get("ruleset_sha1_16") == new_sha
            and abs(float(dec.get("rules", {}).get("min_weight_to_block") or 0.0)
                    - weight_levels.BLOCK_LINE) < 1e-9):
        print("[weights] testvec 已是新策略，无需重算")
        return
    from thresholds import build_decision_block
    sup_scores = dec["supervised"]["score"]
    zd_scores = dec["zero_day"]["score"]
    rule_ev = _replay_rule_evidence(reqs, RULES)
    tv["decision"] = build_decision_block(policy, sup_scores, zd_scores, rule_ev)
    _write_json(TESTVEC, tv)
    n_rule = sum(1 for x in tv["decision"]["rules"]["expected_flagged"] if x)
    print(f"[weights] testvec decision 已重算：规则达阻断线 {n_rule} 条")


if __name__ == "__main__":
    main()
