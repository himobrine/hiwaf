# -*- coding: utf-8 -*-
"""report4 修复：新增 Referer UNION 规则 与 URL 裸单引号探针规则（upsert 语义）。"""
import json

PATH = r"F:\waf\python\artifacts\rules_authoritative.json"
NEW_RULES = [
    {
        "id": "sqli_union_referer",
        "name": "sqli_union_referer",
        # union(/**/|空白|+)*[(all) ]select —— Referer 来源（full 版规则不覆盖 Referer）
        "regex": r"(?i)\bunion\b[\s/*+%]{0,6}(all\s+)?select\b",
        "scopes": ["referer"],
        "severity": "critical", "weight": 1.0, "action": "block",
        "source": "custom",
        "provenance": {"kind": "detector", "verdict": "user_override",
                       "qualification": "user_override", "overridden": True,
                       "action_requested": "block", "action_forced": "block",
                       "note": "report4: Referer 来源的 UNION 组合（含 /**/ 与大小写）"},
    },
    {
        "id": "sqli_bare_quote_probe",
        "name": "sqli_bare_quote_probe",
        # 数字字面量紧跟裸单引号（可尾随空白/换行/&/;）—— SQL 报错探针
        "regex": r"(?i)\b\d+'\s*(?:[&\n;]|$)",
        "scopes": ["query", "body"],
        "severity": "medium", "weight": 1.0, "action": "block",
        "source": "custom",
        "provenance": {"kind": "detector", "verdict": "user_override",
                       "qualification": "user_override", "overridden": True,
                       "action_requested": "block", "action_forced": "block",
                       "note": "report4: 数值后裸单引号（报错泄漏探针）；误报需随回归验证"},
    },
]

with open(PATH, "r", encoding="utf-8") as f:
    doc = json.load(f)
exists = {r["id"] for r in doc["rules"]}
added = 0
for rr in NEW_RULES:
    if rr["id"] in exists:
        continue
    doc["rules"].append(rr)
    added += 1
    exists.add(rr["id"])
if added:
    doc["counts"]["total"] = doc["counts"].get("total", 0) + added
    doc["counts"]["block"] = doc["counts"].get("block", 0) + added
    doc["counts"]["custom"] = doc["counts"].get("custom", 0) + added
    doc["counts"]["proven"] = doc["counts"].get("proven", 0) + added
    doc["counts"]["by_kind"]["detector"] = doc["counts"]["by_kind"].get("detector", 0) + added
with open(PATH, "w", encoding="utf-8") as f:
    json.dump(doc, f, ensure_ascii=False, indent=1)
print(f"[rules] report4 新增 {added} 条 -> total={doc['counts']['total']} block={doc['counts']['block']}")