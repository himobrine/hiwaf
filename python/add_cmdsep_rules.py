# -*- coding: utf-8 -*-
"""report5（DVWA 命令注入）修复：裸 `&` 分隔符 + 分隔符后已知命令的确定性规则。"""
import json

PATH = r"F:\waf\python\artifacts\rules_authoritative.json"
PROV = {"kind": "detector", "verdict": "user_override", "qualification": "user_override",
        "overridden": True, "action_requested": "block", "action_forced": "block",
        "note": "report5: 单 & 是 DOS 命令分隔符；屏蔽常规 a=1&b=2 误伤"}

NEW = [
    ("cmd_sep_amp",
     # &(/%26) 后跟独立 token，随后为分隔符或"行尾(含尾部空格)"（full_view 拼串带尾空格）
     r"(?i)(?:%26|&)[ ]*[a-z0-9_\-.]{1,32}(?:[&;|]|[ ]*$)",
     "critical", "block"),
    ("cmd_sep_known",
     # | ; && & 后跟已知命令，随后为空白/结束/引号/路径（命令调用形态）
     r"(?i)(?:\||;|&&|&)[ ]*(whoami|ipconfig|net|type|echo|dir|del|copy|ver|calc|tasklist|systeminfo|powershell|reg|sc|nc|ncat)(?:[ &/\\\"]|$)",
     "critical", "block"),
    ("cmd_sep_amp_param",
     # 分隔符后跟"命令形态"参数（盘符/系统目录/环境变量展开）
     r"(?i)(?:&|;|\|)[ ]*(?:[a-z]:\\|\\windows\\|\\system32\\|%[a-z_]+%)",
     "critical", "block"),
]

with open(PATH, "r", encoding="utf-8") as f:
    doc = json.load(f)
exists = {r["id"] for r in doc["rules"]}
added = 0
for rid, rx, sev, act in NEW:
    if rid in exists:
        # upsert：修正已注入规则的 regex
        for rr in doc["rules"]:
            if rr["id"] == rid:
                rr["regex"] = rx
        continue
    doc["rules"].append({"id": rid, "name": rid, "regex": rx, "scopes": ["full"],
                         "severity": sev, "weight": 1.0, "action": act,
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
print(f"[rules] report5 新增 {added} 条 -> total={doc['counts']['total']} block={doc['counts']['block']}")