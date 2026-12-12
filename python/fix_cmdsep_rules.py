# -*- coding: utf-8 -*-
"""report5 规则修正（v2）：
  1) 删除过宽 cmd_sep_amp（校准池 12 误报，超 0.4% 规则预算）；
  2) 扩展 cmd_sep_known（含 %26、更多已知命令）；
  3) cmd_sep_amp_param 增补 %26。
随后在 calibration_pool 上量规则阻断误报（须 ≤0.4% Wilson95 上限）。
"""
import json

PATH = r"F:\waf\python\artifacts\rules_authoritative.json"
KNOWN = (r"(?i)(?:%26|&)[ ]*"
         r"(whoami|ipconfig|net|type|echo|ver|dir|cd|del|copy|move|set|tasklist"
         r"|systeminfo|powershell|cmd|calc|reg|sc|wmic|taskkill|shutdown|nc|ncat|time|date)"
         r"(?:[ &.\\/\"]|$|%[a-z]+%)")
AMP_PARAM = r"(?i)(?:%26|&|;|\|)[ ]*(?:[a-z]:\\|\\windows\\|\\system32\\|%[a-z_]+%)"

with open(PATH, "r", encoding="utf-8") as f:
    doc = json.load(f)

# 1) 删除 cmd_sep_amp
before = len(doc["rules"])
doc["rules"] = [r for r in doc["rules"] if r["id"] != "cmd_sep_amp"]
removed = before - len(doc["rules"])
for k in ("total", "block", "custom", "proven"):
    if removed:
        doc["counts"][k] = doc["counts"].get(k, 0) - removed
if removed:
    doc["counts"]["by_kind"]["detector"] = doc["counts"]["by_kind"].get("detector", 0) - removed

# 2/3 upsert 已知命令/参数规则
updates = {"cmd_sep_known": KNOWN, "cmd_sep_amp_param": AMP_PARAM}
for r in doc["rules"]:
    if r["id"] in updates:
        r["regex"] = updates[r["id"]]

with open(PATH, "w", encoding="utf-8") as f:
    json.dump(doc, f, ensure_ascii=False, indent=1)
print(f"[rules] 删除 cmd_sep_amp（{-removed}），upsert 2 条 -> "
      f"total={doc['counts']['total']} block={doc['counts']['block']}")