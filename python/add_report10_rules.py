# -*- coding: utf-8 -*-
"""report10 修复：DOM XSS 家族 + 路径形态 + UA 缺口 —— 确定性规则。

三组（各自独立 scope，互不干扰）：
  A. DOM-sink（query/body/headers/cookie）：document.write / innerHTML / location.* /
     document.cookie / eval / 属性注入 —— 覆盖“服务器可见”的 DOM XSS 投递面。
     （真·fragment 投递不经过网络层，由响应侧 CSP/Cookie 硬化兜底，规则管不到。）
  B. 路径形态（path）：敏感路径探测（.htpasswd/.env/.git/config）、webshell。
  C. UA 缺口（ua）：XSS/命令/路径穿越语义写进 User-Agent —— UA 不进 AI 特征
     （report3 不变性），只能靠 UA 作用域规则确定性拦截。

校准池（12,000 真实良性）驱动约束：
  * 管理路径 wp-login/administrator/jenkins 在真实站点是**合法登录页**，不拦；
  * webshell 文件名（c99.php 等）在真实站点可能恰好同名，降为 alert
    （真正的 webshell 载荷由既有 custom_waf_ws_001 block 兜底）。

provenance 与 add_headers_rules/add_report9_rules 一致（user_override）。
"""
import json

PATH = r"F:\waf\python\artifacts\rules_authoritative.json"
PROV = {"kind": "detector", "verdict": "user_override", "qualification": "user_override",
        "overridden": True, "action_requested": "block", "action_forced": "block",
        "note": "report10：DOM-sink 家族 / 路径形态 / UA XSS 缺口的确定性护栏"}

# (id, regex, scopes, severity, action)
NEW = [
    # ---- A. DOM-sink（服务器可见投递面）----
    ("xss_dom_write_sink",
     r"(?i)\b(?:document\s*\.\s*(?:write|writeln)|(?:innerHTML|outerHTML|insertAdjacentHTML))\s*\(",
     ["query", "body"], "critical", "block"),
    ("xss_dom_location_fn",
     r"(?i)\b(?:window\s*\.\s*)?location\s*\.\s*(?:href|assign|replace|hash|search)\s*=\s*(?:javascript:|`|data:)",
     ["query", "body", "headers", "cookie"], "critical", "block"),
    ("xss_dom_document_cookie",
     r"(?i)\bdocument\s*\.\s*cookie\b(?:[^a-z0-9_]|$)",
     ["query", "body", "headers", "cookie"], "critical", "block"),
    ("xss_dom_eval_sink",
     r"(?i)\b(?:eval|new\s+Function|setTimeout|setInterval)\s*\(\s*(?:\x22|\x27)?\s*(?:atob|document|window\.)?",
     ["query", "body"], "critical", "block"),
    ("xss_dom_attr_inject",
     r"(?i)(?:\x27|\x22)\s*on(?:error|load|click|mouseover|focus|blur|submit|change)\s*=?\s*\x22?[a-z]{3,}",
     ["query", "body"], "high", "block"),

    # ---- B. 路径形态（敏感路径探测 / webshell）----
    ("path_sensitive_probe",
     r"(?i)/(?:\.htpasswd|\.htaccess|\.env\b|\.git/config|\.git/HEAD|\.svn/entries|aws\.yml|config\.yml|web\.config|boot\.ini)",
     ["path"], "critical", "block"),
    ("path_webshell",
     r"(?i)(?:\.php\b[^.]{0,40}?(?:cmd|shell|cmd1|pass|c99|r57|b374k|wso)|(?:c99|r57|b374k|wso|phpspy|cmd1)[^a-z0-9]*\.(?:php|phtml|php5|php7)\b)",
     ["path"], "high", "alert"),

    # ---- C. UA 缺口（UA 不进 AI 特征 -> 规则兜底）----
    ("xss_ua_markup",
     r"(?i)<\s*(?:script|img|svg|iframe)[\s>]|on(?:error|load|click|mouseover|focus)\s*=|\bjavascript\s*:",
     ["ua"], "critical", "block"),
    ("xss_ua_dom_sink",
     r"(?i)document\s*\.\s*(?:write|cookie|location)|(?:innerHTML|outerHTML)\s*=",
     ["ua"], "critical", "block"),
    ("cmd_ua_shell",
     r"(?i)(?:;|\||&&|\$\(|`)[ ]*(?:whoami|wget|curl|bash|sh|cmd\.exe|powershell|nc\b|/bin/sh)",
     ["ua"], "critical", "block"),
    ("path_ua_traversal",
     r"(?i)(?:\.\.%2f|\.\./|\.\.\\\\|/etc/passwd|/proc/self|boot\.ini)",
     ["ua"], "critical", "block"),
]

# 误报源规则：从规则集**移除**（合法站点的管理路径/同名文件）
REMOVE = {"path_admin_probe"}

with open(PATH, "r", encoding="utf-8") as f:
    doc = json.load(f)

exists = {r["id"] for r in doc["rules"]}

# ---- 1) 先处理删除 ----
removed_block = 0
removed_total = 0
kept = []
for rr in doc["rules"]:
    if rr["id"] in REMOVE:
        if rr.get("action") == "block":
            removed_block += 1
        removed_total += 1
        continue
    kept.append(rr)
doc["rules"] = kept
if removed_total:
    for key in ("total", "custom", "proven", "block"):
        if key in doc["counts"]:
            doc["counts"][key] = max(0, doc["counts"][key] - removed_total
                                     if key != "block" else removed_block)
    if doc["counts"].get("by_kind", {}).get("detector", 0):
        doc["counts"]["by_kind"]["detector"] = max(
            0, doc["counts"]["by_kind"]["detector"] - removed_total)
    print(f"[remove] {sorted(REMOVE)} -> total-{removed_total} block-{removed_block}")

# ---- 2) upsert 新规则 ----
added = 0
updated = 0
exists = {r["id"] for r in doc["rules"]}
for rid, rx, scopes, sev, action in NEW:
    if rid in exists:
        for rr in doc["rules"]:
            if rr["id"] == rid:
                changed = False
                if rr["regex"] != rx:
                    rr["regex"] = rx
                    changed = True
                if rr.get("severity") != sev:
                    rr["severity"] = sev
                    changed = True
                if rr.get("action") != action:
                    if rr.get("action") == "block" and action != "block":
                        doc["counts"]["block"] = max(0, doc["counts"].get("block", 0) - 1)
                    if rr.get("action") != "block" and action == "block":
                        doc["counts"]["block"] = doc["counts"].get("block", 0) + 1
                    rr["action"] = action
                    changed = True
                if changed:
                    updated += 1
                break
        continue
    doc["rules"].append({"id": rid, "name": rid, "regex": rx, "scopes": scopes,
                         "severity": sev, "weight": 1.0, "action": action,
                         "source": "custom", "provenance": dict(PROV)})
    added += 1
    exists.add(rid)
    doc["counts"]["total"] = doc["counts"].get("total", 0) + 1
    doc["counts"]["custom"] = doc["counts"].get("custom", 0) + 1
    doc["counts"]["proven"] = doc["counts"].get("proven", 0) + 1
    doc["counts"]["by_kind"]["detector"] = doc["counts"]["by_kind"].get("detector", 0) + 1
    if action == "block":
        doc["counts"]["block"] = doc["counts"].get("block", 0) + 1

with open(PATH, "w", encoding="utf-8") as f:
    json.dump(doc, f, ensure_ascii=False, indent=1)
print(f"[rules] report10 新增 {added}、更新 {updated}、删除 {removed_total} "
      f"-> total={doc['counts']['total']} block={doc['counts']['block']}")