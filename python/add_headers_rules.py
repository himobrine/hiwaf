# -*- coding: utf-8 -*-
"""把 Cookie/Headers(XFF) 的经典 SQLi 攻击类固化为确定性规则（report4 回归护栏）。
模型（良性先验重训）可能对个别头部形态掉分，规则层兜底保证行为不回退。"""
import json

PATH = r"F:\waf\python\artifacts\rules_authoritative.json"
TAUTO = r"(?i)\b(or|and)\b\s*['\"]?\w+['\"]?\s*="
UNION = r"(?i)\bunion\b[\s/*+%]{0,6}(all\s+)?select\b"
COMMENT = r"(?i)(--[ ]|#|/\*)"
DBLPIPE = r"(?i)\|\|"
LIKE_RX = r"(?i)\b(like|rlike|regexp)\b\s*['\"]"
PROV = {"kind": "detector", "verdict": "user_override", "qualification": "user_override",
        "overridden": True, "action_requested": "block", "action_forced": "block",
        "note": "report4 回归护栏：Cookie/Headers 经典攻击类走规则，防模型漂移"}

NEW = [
    ("sqli_cookie_tautology", TAUTO, ["cookie"]),
    ("sqli_cookie_union", UNION, ["cookie"]),
    ("sqli_cookie_comment", COMMENT, ["cookie"]),
    ("sqli_cookie_dblpipe", DBLPIPE, ["cookie"]),
    ("sqli_headers_tautology", TAUTO, ["headers"]),
    ("sqli_headers_union", UNION, ["headers"]),
    ("sqli_headers_comment", COMMENT, ["headers"]),
    ("sqli_headers_dblpipe", DBLPIPE, ["headers"]),
    ("sqli_headers_like_re", LIKE_RX, ["headers"]),
]

with open(PATH, "r", encoding="utf-8") as f:
    doc = json.load(f)
exists = {r["id"] for r in doc["rules"]}
# 裸引号探针规则扩展到 cookie 作用域
for rr in doc["rules"]:
    if rr["id"] == "sqli_bare_quote_probe" and "cookie" not in rr["scopes"]:
        rr["scopes"] = list(dict.fromkeys(rr["scopes"] + ["cookie"]))
        print("[update] sqli_bare_quote_probe scopes ->", rr["scopes"])
added = 0
for rid, rx, scopes in NEW:
    if rid in exists:
        continue
    doc["rules"].append({"id": rid, "name": rid, "regex": rx, "scopes": scopes,
                         "severity": "critical", "weight": 1.0, "action": "block",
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
print(f"[rules] 新增 {added} 条 -> total={doc['counts']['total']} block={doc['counts']['block']}")