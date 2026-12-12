# -*- coding: utf-8 -*-
"""report6 修复：上传作用域规则（webshell 内容 / 可执行扩展名归一 / base64 混淆标记）。"""
import json

PATH = r"F:\waf\python\artifacts\rules_authoritative.json"
PROV = {"kind": "detector", "verdict": "user_override", "qualification": "user_override",
        "overridden": True, "action_requested": "block", "action_forced": "block",
        "note": "report6: multipart 上传——文件内容/webShell/扩展名(尾点大小写)/base64 混淆"}

NEW = [
    ("upload_webshell_rce",
     # PHP WebShell：<?php ... (system|exec|eval|...)(
     r"(?i)<\?(php|=)?[\s\S]{0,300}?\b(system|exec|shell_exec|passthru|popen|proc_open|assert|eval|create_function)\b\s*\(",
     "upload", "critical"),
    ("upload_ext_php",
     # 可执行扩展名归一（含尾点/空格，如 wsh.php. / POC.PHP）
     r'(?i)filename="[^"]*?\.(ph[p3][37]?|phtml|pht)([ .]*|")',
     "upload", "critical"),
    ("upload_b64_php_tag",
     # base64("<?php") 前缀 -> WebShell 混淆
     r"(?i)PD9waHA[=\s]?",
     "upload", "critical"),
    ("upload_php_obfuscated",
     # php filter / base64_decode / eval(base64( 混淆标记
     r"(?i)(php://filter[^\s]*base64|base64_decode\s*\(|eval\s*\(\s*base64|\\x[0-9a-f]{2}<?php)",
     "upload", "critical"),
]

with open(PATH, "r", encoding="utf-8") as f:
    doc = json.load(f)
exists = {r["id"] for r in doc["rules"]}
added = 0
for rid, rx, scope, sev in NEW:
    if rid in exists:
        for rr in doc["rules"]:
            if rr["id"] == rid:
                rr["regex"] = rx
        continue
    doc["rules"].append({"id": rid, "name": rid, "regex": rx, "scopes": [scope],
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
print(f"[rules] report6 新增 {added} 条 -> total={doc['counts']['total']} block={doc['counts']['block']}")