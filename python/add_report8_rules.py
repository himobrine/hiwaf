# -*- coding: utf-8 -*-
"""report8 修复：双 upload 字段 / 反斜杠路径穿越 / 命令值(URL解码+^转义) 拦截规则。"""
import json

PATH = r"F:\waf\python\artifacts\rules_authoritative.json"
PROV = {"kind": "detector", "verdict": "user_override", "qualification": "user_override",
        "overridden": True, "action_requested": "block", "action_forced": "block",
        "note": "report8: 双 uploaded 字段、FI 反斜杠路径、命令关键字(编码/^转义)"}

NEW = [
    ("upload_multi_fileparts",
     r'(?i)(?:filename="[^"]*")[\s\S]{0,300}?(?:filename="[^"]*")',
     "upload", "critical"),
    ("trav_file_param",
     r'(?i)[?&](page|file|include|inc|src|template|view|load|path|dir)=[^&#]*(\\|\\.{2,})',
     "full", "critical"),
    ("trav_abs_path",
     r'(?i)(?:[a-z]:[\\/]|\\\\[a-z][a-z0-9_.\\ -]*[\\/])',
     "full", "critical"),
    ("cmd_value_known",
     r'(?i)[?&]c=[^&#]*(whoami|ipconfig|hostname|net|systeminfo|tasklist|ver|type|dir|echo|set|powershell)\b',
     "full", "critical"),
    ("cmd_caret_escape",
     r'(?i)[?&]c=[^&#]*(\\^[a-z]|\^[a-z])',
     "full", "critical"),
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
print(f"[rules] report8 新增 {added} 条 -> total={doc['counts']['total']} block={doc['counts']['block']}")