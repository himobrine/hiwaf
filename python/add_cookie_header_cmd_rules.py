# -*- coding: utf-8 -*-
"""补充：Cookie / 自定义请求头里的命令拼接（v6 评估中暴露的规则缺口）。

背景：v6 opaque-token 评估里，`cookie: x=; whoami` / `x-forwarded-for: | id`
这类攻击不在 query/body，AI 的 C 组关键词特征看不到（H 组只覆盖 SQLi 注入面），
现有规则也没有 cookie/headers 作用域的命令规则。这里用确定性规则补齐。
"""
import json

PATH = r"F:\waf\python\artifacts\rules_authoritative.json"
PROV = {"kind": "detector", "verdict": "user_override", "qualification": "user_override",
        "overridden": True, "action_requested": "block", "action_forced": "block",
        "note": "v6 补漏：Cookie/Headers 命令拼接（AI 只看 query/body，规则兜底）"}

RX = (r"(?i)(?:;|\||&&|\$\(|`)[ ]*"
      r"(?:whoami|wget|curl|bash|sh|cmd\.exe|powershell|nc\b|/bin/sh|id\b|uname|cat\b|ls\b)")
NEW = [
    ("cmd_cookie_shell", RX, ["cookie"], "critical", "block"),
    ("cmd_header_shell", RX, ["headers"], "critical", "block"),
    ("trav_cookie_header",
     r"(?i)(?:\.\.%2f|\.\./|\.\.\\|/etc/passwd|/proc/self|boot\.ini|win\.ini)",
     ["cookie", "headers"], "critical", "block"),
    ("xss_cookie_header_markup",
     r"(?i)<\s*script[\s>]|javascript\s*:"
     r"|\b(?:ontoggle|onbeforetoggle|onanimationstart|onanimationend"
     r"|onpointerover|onpointerenter|onpointerdown|onerror|onload|onclick"
     r"|onfocus|onmouseover|onmouseenter|onsubmit|onchange)\s*=",
     ["cookie", "headers"], "critical", "block"),
]

with open(PATH, "r", encoding="utf-8") as f:
    doc = json.load(f)
exists = {r["id"] for r in doc["rules"]}
added = updated = 0
for rid, rx, scopes, sev, action in NEW:
    if rid in exists:
        for rr in doc["rules"]:
            if rr["id"] == rid:
                rr["regex"] = rx
                rr["scopes"] = list(scopes)
                rr["severity"] = sev
                rr["action"] = action
                updated += 1
                break
        continue
    doc["rules"].append({"id": rid, "name": rid, "regex": rx, "scopes": list(scopes),
                         "severity": sev, "weight": 1.0, "action": action,
                         "source": "custom", "provenance": dict(PROV)})
    exists.add(rid)
    added += 1
    doc["counts"]["total"] = doc["counts"].get("total", 0) + 1
    doc["counts"]["custom"] = doc["counts"].get("custom", 0) + 1
    doc["counts"]["proven"] = doc["counts"].get("proven", 0) + 1
    doc["counts"]["user_override"] = doc["counts"].get("user_override", 0) + 1
    doc["counts"].setdefault("by_kind", {})
    doc["counts"]["by_kind"]["detector"] = doc["counts"]["by_kind"].get("detector", 0) + 1
    doc["counts"][action] = doc["counts"].get(action, 0) + 1

with open(PATH, "w", encoding="utf-8") as f:
    json.dump(doc, f, ensure_ascii=False, indent=1)
print(f"[rules] cookie/header cmd 新增 {added}、更新 {updated} -> "
      f"total={doc['counts']['total']} block={doc['counts']['block']}")