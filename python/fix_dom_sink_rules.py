"""候选规则修补：DOM-sink / SQL 函数名 / `'#` 三类误报的定向收窄。

背景（见 `ARBITER_EVALUATION.md` §9）：`domxss_benign` 在现役阈值下就有 21.4% 误报，
全部来自规则通道。逐条看，误报是三类"名字撞车"，不是阈值问题：

    1. `xss_dom_write_sink` / `custom_waf_xss_006`：只要出现 `document.write(` /
       `window.location` 就阻断。良性流量里"用户搜索一段 JS 片段"（`q=document.write('中文')`）
       和"读 `window.location.origin`"是正常业务。**危险的是写到页面的内容带标记**，
       不是调用本身。
    2. `custom_waf_sqli_006`：把 `substring(` / `length(` 等 SQL 函数名当 SQL。
       `location.hash.substring(1)` 是标准 JS，被当成注入。
    3. `custom_waf_sqli_009` / `custom_sqli_quote_comment`：`['"]\\s*(?:--|#|...)`
       把 JS 里的 `'#about'` / `'#/'` 当成 MySQL 注释。`#` 只有后面是引号/空白/结尾
       才是注释符。

本脚本**不改现役规则集**：只把候选写到 `artifacts/staging/`，并用 Rust 权威实现
（`waf-ai-proto rules replay`）在**全部良性池 + 全部攻击池**上做前后对照：

    * 良性阻断率必须下降（否则这次修补没有意义）；
    * 攻击阻断率的损失必须 ≤ `--max-recall-loss`（默认 0，允许 0.1 个百分点级）；
    * 逐条打印"变更后从 block 变 allow 的攻击样本"，人工确认没有真攻击被放走。

采纳代价提醒：`rules_authoritative.json` 是现役产物，改它要连带重跑
`thresholds.py`（ruleset_sha1_16 进策略）、`export_testvec.py`、Rust 门禁与采集器重启。
本脚本只产出候选，不碰这条链。

用法：
    py -3.10 fix_dom_sink_rules.py                  # 只验证，写候选 + 报告
    py -3.10 fix_dom_sink_rules.py --max-recall-loss 0.002
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import sys
import tempfile
import time
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ART = os.path.join(HERE, "artifacts")
DEFAULT_OUT = os.path.join(ART, "staging", "arbiter_v1")
LIVE_RULES = os.path.join(ART, "rules_authoritative.json")

# ---------------------------------------------------------------------------
# 定向修补：id -> (新正则, 理由)
# 每条都写死"旧正则"，若现役规则集已变，脚本直接报错退出而不是静默改错地方。
# ---------------------------------------------------------------------------
EDITS = {
    "xss_dom_write_sink": (
        r"(?i)\b(?:document\s*\.\s*(?:write|writeln)\s*\("
        r"|(?:innerHTML|outerHTML|insertAdjacentHTML)\s*\("
        r"|(?:innerHTML|outerHTML|insertAdjacentHTML)\s*=\s*['\"]?[^;]{0,40}<)",
        "原规则只认 `sink(` 调用形态；补上 `innerHTML='<b>…'` 这类**赋值式** DOM sink"
        "（要求 40 字符内出现 `<`，避免把纯文本赋值当攻击）",
    ),
    "custom_waf_sqli_006": (
        r"(?i)(?:^|[^.\w])(?:concat_ws|group_concat|concat|substring|substr|mid|char|ascii|hex|ord|length)\s*\(",
        "要求函数名不被 `.` 前缀（排除 location.hash.substring(1) 这类 JS 调用）",
    ),
    "custom_waf_sqli_009": (
        "(?i)['\"]\\s*(?:(?:or|and|union|;)\\b|--|/\\*|#(?:['\"]|\\s|\\{|\\(|$))",
        "`#` 只有后面是引号/空白/`{`/`(`/结尾才算 MySQL 注释（排除 '#about' / '#/'，"
        "保留 Solr `\"#{...}\"` 这类模板注入）",
    ),
    "custom_sqli_quote_comment": (
        "(?i)['\"]\\s*(?:--|/\\*|#(?:['\"]|\\s|\\{|\\(|$))",
        "同上：收紧 `#` 注释判定，同时保住 `\"#{...}\"` 模板注入形态",
    ),
}

# 旧正则（必须与现役逐字一致，否则拒绝执行）
EXPECT_OLD = {
    "xss_dom_write_sink":
        "(?i)\\b(?:document\\s*\\.\\s*(?:write|writeln)|(?:innerHTML|outerHTML|insertAdjacentHTML))\\s*\\(",
    "custom_waf_sqli_006":
        "(?i)\\b(?:concat|concat_ws|group_concat|substring|substr|mid|char|ascii|hex|ord|length)\\s*\\(",
    "custom_waf_sqli_009":
        "(?i)['\"]\\s*(?:or|and|union|--|#|;)\\b",
    "custom_sqli_quote_comment":
        "(?i)['\"]\\s*(?:--|#|/\\*)",
}

# 明确**不修**的规则，以及理由（写进报告，避免下次有人"顺手"又改一遍）
NOT_PATCHED = {
    "custom_waf_xss_006": (
        "在 272,740 条良性上只贡献 7 条误报，但收窄后会把 12 条真实 DOM XSS 放走"
        "（document.location= / window.location.href= / document.title=window.name）。"
        "收益太小、代价是漏洞，先不动；要改需要配套「赋值式 sink」规则并单独验证。"
    ),
}


# ---------------------------------------------------------------------------
def replay(rows, ruleset_path: str, tag: str):
    """Rust 权威回放：返回逐条 {block, block_weight, hits}。"""
    from service import toolchain

    with tempfile.TemporaryDirectory(prefix="waf_rule_fix_") as td:
        inp = os.path.join(td, "in.jsonl")
        outp = os.path.join(td, "out.jsonl")
        with open(inp, "w", encoding="utf-8") as f:
            for i, r in enumerate(rows):
                f.write(json.dumps({"id": str(i), "pool": tag,
                                    **{k: r.get(k) or "" for k in
                                       ("method", "path", "query", "body")}},
                                   ensure_ascii=False) + "\n")
        p = toolchain.run_proto(["rules", "replay", "--rules", ruleset_path,
                                 "--in", inp, "--out", outp], timeout=1800)
        if p.returncode != 0:
            raise SystemExit(f"规则回放失败：\n{p.stdout}\n{p.stderr}")
        out = [json.loads(line) for line in open(outp, encoding="utf-8")]
    return out


def summarize(out, rows, rule_ids):
    blocked = 0
    per_rule = Counter()
    by_family = defaultdict(lambda: [0, 0])
    blocked_idx = set()
    for i, o in enumerate(out):
        bw = float(o.get("block_weight") or 0.0)
        fam = rows[i].get("family") or rows[i].get("source") or "?"
        by_family[fam][0] += 1
        hit = False
        for h in (o.get("hits") or []):
            rid = h.get("rule") or h.get("name")
            if rid in rule_ids:
                per_rule[rid] += 1
                hit = True
        if bw >= 1.0:
            blocked += 1
            blocked_idx.add(i)
        if fam:
            by_family[fam][1] += 1 if hit else 0
    return {"blocked": blocked, "per_rule_hits": dict(per_rule),
            "blocked_idx": blocked_idx,
            "target_rule_family_hits": {k: v[1] for k, v in by_family.items() if v[1]}}


def _sha1_16(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha1(f.read()).hexdigest()[:16]


def _load_json(path: str):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def build_candidate(live_path: str, out_path: str, selected=None):
    selected = set(selected or EDITS)
    doc = _load_json(live_path)
    rules = {r.get("id"): r for r in doc.get("rules") or []}
    missing = [k for k in selected if k not in rules]
    if missing:
        raise SystemExit(f"现役规则集缺少 {missing}，规则集已变化，拒绝打补丁")
    drift = [k for k in selected if rules[k].get("regex") != EXPECT_OLD[k]]
    if drift:
        for k in drift:
            print(f"[drift] {k}\n  现役: {rules[k].get('regex')}\n  预期: {EXPECT_OLD[k]}")
        raise SystemExit("现役正则与脚本预期不一致（可能已修过）：拒绝静默覆盖")

    cand = copy.deepcopy(doc)
    for r in cand["rules"]:
        rid = r.get("id")
        if rid in selected:
            new, reason = EDITS[rid]
            r["regex"] = new
            r.setdefault("provenance", {})["fp_patch"] = {
                "patch_id": "dom_sink_and_hash_comment",
                "old_regex": EXPECT_OLD[rid],
                "reason": reason,
                "source": "fix_dom_sink_rules.py（ARBITER_EVALUATION §9 误报归因）",
            }
    cand["ruleset_id"] = f"{doc.get('ruleset_id', 'rules')}-fppatch1"
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    # 与现役文件保持 indent=1：否则一次 4 行正则修补会变成 5 万行的格式 diff。
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(cand, f, ensure_ascii=False, indent=1)
    return cand, doc


def main() -> None:
    ap = argparse.ArgumentParser(description="DOM-sink/SQL 函数/`'#` 三类规则误报的定向修补验证")
    ap.add_argument("--rules", default=LIVE_RULES)
    ap.add_argument("--out-dir", default=DEFAULT_OUT)
    ap.add_argument("--max-recall-loss", type=float, default=0.0,
                    help="允许的攻击阻断率损失（绝对值，默认 0）")
    ap.add_argument("--edits", default=",".join(EDITS),
                    help="只验证列出的规则 id（逗号分隔；默认全部）")
    ap.add_argument("--no-parquet", action="store_true",
                    help="跳过 8 万条 parquet 留出桶（只想快速看困难良性域时用）")
    args = ap.parse_args()

    # 相对路径按脚本目录解析（Rust 二进制的工作目录不一定是 python/）
    if not os.path.isabs(args.rules):
        p = os.path.join(HERE, args.rules)
        if os.path.exists(p):
            args.rules = p
    if not os.path.exists(args.rules):
        raise SystemExit(f"规则集不存在：{args.rules}")

    t0 = time.time()
    selected = [x.strip() for x in args.edits.split(",") if x.strip()]
    unknown = [x for x in selected if x not in EDITS]
    if unknown:
        raise SystemExit(f"--edits 里有未知规则 id：{unknown}")
    cand_path = os.path.join(args.out_dir, "rules_candidate_domsink.json")
    cand, live = build_candidate(args.rules, cand_path, selected)
    print(f"[cand] {cand_path}（{len(selected)} 条规则收窄：{', '.join(selected)}）")

    # ---- 候选池：复用 mining 的采集口径（含良性去污染与训练指纹剔除）----
    import arbiter_data as ad
    import mine_arbiter_data as mining
    cands, pools, fp = mining.collect_candidates(True)
    cands, conflicts = mining.resolve_label_conflicts(cands)
    rows = [ad._slim(r, label=lab, family=fam, source=str(r.get("source") or pool))
            for r, fam, lab, pool in cands]
    if args.no_parquet:
        rows = [r for r in rows if r["family"] != "parquet_holdout"]
    ben = [r for r in rows if r["label"] == 0]
    atk = [r for r in rows if r["label"] == 1]
    print(f"[pool] benign {len(ben):,} / attack {len(atk):,}")

    ids = set(selected)
    print("[replay] 现役 ...")
    b_out = replay(ben, args.rules, "ben")
    a_out = replay(atk, args.rules, "atk")
    print("[replay] 候选 ...")
    b_new = replay(ben, cand_path, "ben")
    a_new = replay(atk, cand_path, "atk")

    sb = summarize(b_out, ben, ids)
    sn = summarize(b_new, ben, ids)
    ab = summarize(a_out, atk, ids)
    an = summarize(a_new, atk, ids)

    ben_rate_b = sb["blocked"] / max(len(ben), 1)
    ben_rate_a = sn["blocked"] / max(len(ben), 1)
    atk_rate_b = ab["blocked"] / max(len(atk), 1)
    atk_rate_a = an["blocked"] / max(len(atk), 1)
    recall_loss = atk_rate_b - atk_rate_a

    print(f"\n[benign] block {sb['blocked']:,}/{len(ben):,} "
          f"({ben_rate_b:.3%}) -> {sn['blocked']:,} ({ben_rate_a:.3%})"
          f"  Δ {100 * (ben_rate_a - ben_rate_b):+.3f}pp")
    print(f"[attack] block {ab['blocked']:,}/{len(atk):,} "
          f"({atk_rate_b:.3%}) -> {an['blocked']:,} ({atk_rate_a:.3%})"
          f"  Δ {100 * (atk_rate_a - atk_rate_b):+.3f}pp")

    print("\n[per-rule] 命中数（良性 / 攻击）：")
    for rid in sorted(ids):
        print(f"  {rid:28s} benign {sb['per_rule_hits'].get(rid, 0):5d} -> "
              f"{sn['per_rule_hits'].get(rid, 0):5d}   "
              f"attack {ab['per_rule_hits'].get(rid, 0):5d} -> "
              f"{an['per_rule_hits'].get(rid, 0):5d}")

    # ---- 变更后从 block 变 allow 的样本（攻击侧要人工看）----
    newly_allow = sorted(ab["blocked_idx"] - an["blocked_idx"])
    print(f"\n[changed] 已拦攻击变为放行：{len(newly_allow)} 条")
    samples = []
    for i in newly_allow[:20]:
        r = atk[i]
        samples.append({"family": r["family"], "method": r.get("method"),
                        "path": r.get("path"), "query": (r.get("query") or "")[:160],
                        "body": (r.get("body") or "")[:160]})
        print(f"  - {r['family']:14s} {r.get('method')} {r.get('path')} "
              f"q={(r.get('query') or '')[:100]!r} b={(r.get('body') or '')[:100]!r}")

    newly_block = sorted(an["blocked_idx"] - ab["blocked_idx"])
    if newly_block:
        print(f"[changed] 新增拦截：{len(newly_block)} 条（应为 0）")

    report = {
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "ruleset_live": os.path.relpath(args.rules, HERE),
        "ruleset_live_sha1_16": _sha1_16(args.rules),
        "ruleset_candidate": os.path.relpath(cand_path, HERE),
        "ruleset_candidate_sha1_16": _sha1_16(cand_path),
        "edits": {k: {"old": EXPECT_OLD[k], "new": EDITS[k][0], "reason": EDITS[k][1]}
                  for k in selected},
        "not_patched": NOT_PATCHED,
        "pools": {"benign": len(ben), "attack": len(atk), "skipped_parquet": args.no_parquet},
        "benign_block": {"before": sb["blocked"], "after": sn["blocked"],
                         "rate_before": ben_rate_b, "rate_after": ben_rate_a},
        "attack_block": {"before": ab["blocked"], "after": an["blocked"],
                         "rate_before": atk_rate_b, "rate_after": atk_rate_a,
                         "recall_loss": recall_loss},
        "per_rule_hits": {k: {"benign_before": sb["per_rule_hits"].get(k, 0),
                              "benign_after": sn["per_rule_hits"].get(k, 0),
                              "attack_before": ab["per_rule_hits"].get(k, 0),
                              "attack_after": an["per_rule_hits"].get(k, 0)}
                          for k in selected},
        "newly_allowed_attacks": samples,
        "n_newly_allowed_attacks": len(newly_allow),
        "n_newly_blocked": len(newly_block),
        "elapsed_s": round(time.time() - t0, 1),
    }
    os.makedirs(args.out_dir, exist_ok=True)
    rpath = os.path.join(args.out_dir, "rules_candidate_report.json")
    with open(rpath, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print(f"\n[report] {rpath}")

    if recall_loss > args.max_recall_loss + 1e-12:
        raise SystemExit(
            f"[gate] 攻击阻断率损失 {recall_loss * 100:.3f}pp > 允许 "
            f"{args.max_recall_loss * 100:.3f}pp：候选不可采纳")
    if ben_rate_a >= ben_rate_b:
        raise SystemExit("[gate] 良性阻断率没有下降：修补无效")
    print("[gate] PASS：良性阻断率下降、攻击阻断率损失在允许范围内")
    print("[adopt] 采纳需要串起：rules_authoritative.json -> thresholds.py（ruleset_sha1_16）"
          " -> export_testvec.py -> rust 门禁 -> 采集器重启")


if __name__ == "__main__":
    main()