# -*- coding: utf-8 -*-
"""补齐事件属性规则：report11 的 ontoggle/pointer/animation 等遗漏事件。

模型通道在 v6 重训后对 `<button ontoggle=...>` 出现 0.395 的边界漏放；
事件属性本身是确定性危险语法，用规则兜底（不依赖模型分数）。
"""
import json

PATH = r"F:\waf\python\artifacts\rules_authoritative.json"
PROV = {"kind": "detector", "verdict": "user_override", "qualification": "user_override",
        "overridden": True, "action_requested": "block", "action_forced": "block",
        "note": "report11/12 补漏：ontoggle/pointer/animation 等事件属性确定性拦截"}

EVENTS = [
    "ontoggle", "onbeforetoggle", "onanimationstart", "onanimationend",
    "onanimationiteration", "ontransitionend", "ontransitionstart",
    "onpointerover", "onpointerenter", "onpointerdown", "onpointerup",
    "onpointerout", "onpointerleave", "onpointermove", "onpointercancel",
    "onpointerrawupdate", "onfocusin", "onfocusout", "onauxclick",
    "onwheel", "ontouchstart", "ontouchend", "ontouchmove",
    "ondragstart", "ondragover", "ondrop", "ondragend",
    "oncontextmenu", "onsearch", "onvisibilitychange", "onbeforeunload",
    "onhashchange", "onpopstate", "onpageshow", "onpagehide",
    "onresize", "onscroll", "oncopy", "onpaste", "oncut",
]
RX = "(?i)\\b(?:" + "|".join(EVENTS) + r")\s*="
RID = "xss_event_attribute_all"

with open(PATH, "r", encoding="utf-8") as f:
    doc = json.load(f)
exists = {r["id"] for r in doc["rules"]}
if RID in exists:
    for rr in doc["rules"]:
        if rr["id"] == RID:
            rr["regex"] = RX
            rr["scopes"] = ["full"]
            rr["action"] = "block"
    print(f"[rules] {RID} 已更新")
else:
    doc["rules"].append({"id": RID, "name": RID, "regex": RX, "scopes": ["full"],
                         "severity": "critical", "weight": 1.0, "action": "block",
                         "source": "custom", "provenance": dict(PROV)})
    doc["counts"]["total"] = doc["counts"].get("total", 0) + 1
    doc["counts"]["custom"] = doc["counts"].get("custom", 0) + 1
    doc["counts"]["proven"] = doc["counts"].get("proven", 0) + 1
    doc["counts"]["user_override"] = doc["counts"].get("user_override", 0) + 1
    doc["counts"].setdefault("by_kind", {})
    doc["counts"]["by_kind"]["detector"] = doc["counts"]["by_kind"].get("detector", 0) + 1
    doc["counts"]["block"] = doc["counts"].get("block", 0) + 1
    print(f"[rules] {RID} 新增")

with open(PATH, "w", encoding="utf-8") as f:
    json.dump(doc, f, ensure_ascii=False, indent=1)
print(f"[rules] total={doc['counts']['total']} block={doc['counts']['block']}")