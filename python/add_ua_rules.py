# -*- coding: utf-8 -*-
"""向 rules_authoritative.json 注入 UA 作用域 SQLi 规则（report3 修复：
模型不再看 UA，改为规则确定性拦截 UA 携带的攻击）。
"""
import json
import os

PATH = r"F:\waf\python\artifacts\rules_authoritative.json"
UA_RULES = [
    ("sqli_ua_tautology", r"(?i)\b(or|and)\b\s*['\"]?\d+['\"]?\s*=\s*['\"]?\d+"),
    ("sqli_ua_quote_cmp", r"(?i)['\"][A-Za-z0-9_]{1,64}['\"]\s*[=<>!]{1,2}\s*['\"\w]"),
    ("sqli_ua_double_pipe", r"(?i)\|\|"),
    ("sqli_ua_comment_tail", r"(?i)(--[ ]|/\*|#)"),
    ("sqli_ua_union_select", r"(?i)\bunion\b[\s/*+%]{0,4}\bselect\b"),
    ("sqli_ua_time_func", r"(?i)\b(sleep|benchmark|pg_sleep|waitfor\s+delay)\b"),
    # 补（validate 10/12）：引号字面量 + LIKE/R/REGEXP；`'<>'` 相邻比较符
    ("sqli_ua_like_re", r"(?i)\b(like|rlike|regexp)\b\s*['\"]"),
    ("sqli_ua_op_adjacent", r"(?i)['\"]\s*(<>|!=|<=|>=)\s*['\"]"),
]
PROV = {
    "kind": "detector",
    "verdict": "user_override",
    "qualification": "user_override",
    "overridden": True,
    "action_requested": "block",
    "action_forced": "block",
    "note": "UA 作用域：AI 不看 UA（report3），UA 携带攻击改由规则确定性拦截",
}

with open(PATH, "r", encoding="utf-8") as f:
    doc = json.load(f)

existing = {r["id"] for r in doc["rules"]}
added = 0
for rid, rx in UA_RULES:
    if rid in existing:
        # upsert：修正已注入规则的 regex（迭代修改）
        for rr in doc["rules"]:
            if rr["id"] == rid:
                rr["regex"] = rx
        continue
    doc["rules"].append({
        "id": rid, "name": rid, "regex": rx, "scopes": ["ua"],
        "severity": "critical", "weight": 1.0, "action": "block",
        "source": "custom", "provenance": dict(PROV),
    })
    added += 1

amount_block = added
doc["counts"]["total"] = doc["counts"].get("total", 0) + added
doc["counts"]["block"] = doc["counts"].get("block", 0) + amount_block
doc["counts"]["custom"] = doc["counts"].get("custom", 0) + added
doc["counts"]["proven"] = doc["counts"].get("proven", 0) + amount_block
doc["counts"]["by_kind"]["detector"] = doc["counts"]["by_kind"].get("detector", 0) + added

with open(PATH, "w", encoding="utf-8") as f:
    json.dump(doc, f, ensure_ascii=False, indent=1)
print(f"[rules] 新增 UA 作用域规则 {added} 条 -> total={doc['counts']['total']} "
      f"block={doc['counts']['block']}")