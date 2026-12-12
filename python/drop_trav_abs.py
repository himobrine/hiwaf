# -*- coding: utf-8 -*-
import json
PATH = r"F:\waf\python\artifacts\rules_authoritative.json"
with open(PATH, "r", encoding="utf-8") as f:
    doc = json.load(f)
before = len(doc["rules"])
doc["rules"] = [r for r in doc["rules"] if r["id"] != "trav_abs_path"]
removed = before - len(doc["rules"])
for k in ("total", "block", "custom", "proven"):
    if removed:
        doc["counts"][k] = doc["counts"].get(k, 0) - removed
if removed:
    doc["counts"]["by_kind"]["detector"] = doc["counts"]["by_kind"].get("detector", 0) - removed
with open(PATH, "w", encoding="utf-8") as f:
    json.dump(doc, f, ensure_ascii=False, indent=1)
print(f"[rules] 删除 trav_abs_path -> total={doc['counts']['total']} block={doc['counts']['block']}")