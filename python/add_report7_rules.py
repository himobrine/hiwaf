# -*- coding: utf-8 -*-
"""report7 修复：.htaccess 等配置文件 / AddType / 上传内容脚本标签 的拦截规则。"""
import json

PATH = r"F:\waf\python\artifacts\rules_authoritative.json"
PROV = {"kind": "detector", "verdict": "user_override", "qualification": "user_override",
        "overridden": True, "action_requested": "block", "action_forced": "block",
        "note": "report7: .htaccess/配置上传、AddType 图片马、上传内容脚本标签"}

NEW = [
    ("upload_config_file",
     r'(?i)filename="[^"]*?(\.htaccess|\.htpasswd|\.user\.ini|web\.config)([ .]*|"|[;])',
     "upload", "critical"),
    ("upload_htaccess_addtype",
     r"(?i)AddType\s+application/x-httpd-php",
     "upload", "critical"),
    ("upload_content_script",
     r"(?i)<\?(php|=)|<%|\bzscript\b|<script",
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
print(f"[rules] report7 新增 {added} 条 -> total={doc['counts']['total']} block={doc['counts']['block']}")