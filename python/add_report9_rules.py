# -*- coding: utf-8 -*-
"""report9 修复：非法多字节(GBK) 引号绕过 —— U+FFFD(替换字符)紧跟单引号 即拦。"""
import json

PATH = r"F:\waf\python\artifacts\rules_authoritative.json"
PROV = {"kind": "detector", "verdict": "user_override", "qualification": "user_override",
        "overridden": True, "action_requested": "block", "action_forced": "block",
        "note": "report9: %bf%27/%df%27/%c0%27 非法多字节+引号绕过（解码后为 U+FFFD+引号）"}

NEW = [
    ("sqli_nonascii_quote",
     r"[=&][^&=]{0,200}?\u{FFFD}'",
     ["query", "body"], "critical"),
]

with open(PATH, "r", encoding="utf-8") as f:
    doc = json.load(f)
exists = {r["id"] for r in doc["rules"]}
added = 0
for rid, rx, scopes, sev in NEW:
    if rid in exists:
        for rr in doc["rules"]:
            if rr["id"] == rid:
                rr["regex"] = rx
        continue
    doc["rules"].append({"id": rid, "name": rid, "regex": rx, "scopes": scopes,
                         "severity": sev, "weight": 1.0, "action": "block",
                         "source": "custom", "provenance": dict(PROV)})
    added += 1
    exists.add(rid)
if added:
    doc["counts"]["total"] = doc["counts"].get("total", 0) + added
    doc["counts"]["block"] = doc["counts"].get("block", 0) + added
    doc["counts"]["custom"] = doc["counts"].get("custom", 0) + added
    doc["counts"]["proven"] = doc["counts"].get("proven", 0) + added
    doc["counts"]["by_kind"]["detector"] = doc["counts"]["by_kind"].get("detector", 0) + added
with open(PATH, "w", encoding="utf-8") as f:
    json.dump(doc, f, ensure_ascii=False, indent=1)
print(f"[rules] report9 新增 {added} 条 -> total={doc['counts']['total']} block={doc['counts']['block']}")