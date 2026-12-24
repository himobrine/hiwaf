"""统一权重等级（PRD 扫描器规则/现有规则/行为评分共用）。

等级表（0–100，离散）：
  L1 100  阻断级：强指纹 / OOB / 直接阻断 / 所有 action=block 规则
  L2  60  高危级
  L3  40  中等级：高置信弱指纹 / 强行为信号
  L4  30  中低级：弱指纹 / 一般行为
  L5  20  低级
  L6  10  提示级

统一阻断线固定为 100；扫描器规则包不允许另设 `score_to_block`。
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, Tuple

WEIGHT_LEVELS: Tuple[float, ...] = (100.0, 60.0, 40.0, 30.0, 20.0, 10.0)
BLOCK_LINE = 100.0

TIER_BY_WEIGHT: Dict[float, str] = {
    100.0: "L1",
    60.0: "L2",
    40.0: "L3",
    30.0: "L4",
    20.0: "L5",
    10.0: "L6",
}
TIER_LABELS = {
    "L1": "L1 阻断级(100)",
    "L2": "L2 高危级(60)",
    "L3": "L3 中等级(40)",
    "L4": "L4 中低级(30)",
    "L5": "L5 低级(20)",
    "L6": "L6 提示级(10)",
}


def is_weight_level(w: Any) -> bool:
    try:
        x = float(w)
    except (TypeError, ValueError):
        return False
    return any(abs(x - v) < 1e-9 for v in WEIGHT_LEVELS)


def tier_of(w: Any) -> str:
    try:
        x = float(w)
    except (TypeError, ValueError):
        return "-"
    for v in WEIGHT_LEVELS:
        if abs(x - v) < 1e-9:
            return TIER_BY_WEIGHT[v]
    return "-"


def normalize_weight(weight: Any, *, severity: str = "medium", action: str = "alert") -> float:
    """把旧权重（1/3/4/5）收敛到统一等级；已是等级值则保持。"""
    try:
        w = float(weight)
    except (TypeError, ValueError):
        w = 1.0
    if action == "block":
        # 统一语义：所有直接阻断规则都是 L1=100（等价于迁移前的单条阻断）。
        return 100.0
    if is_weight_level(w):
        return w
    # 旧 wafjson 映射：5→100 / 4→60 / 3→30；旧 1 按 severity 分级。
    if abs(w - 5.0) < 1e-9:
        return 100.0
    if abs(w - 4.0) < 1e-9:
        return 60.0
    if abs(w - 3.0) < 1e-9:
        return 30.0
    sev = (severity or "medium").strip().lower()
    return {"critical": 100.0, "high": 60.0, "medium": 30.0, "low": 10.0}.get(sev, 30.0)


def normalize_rule(rule: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(rule)
    action = str(out.get("action") or "alert").lower()
    out["weight"] = normalize_weight(
        out.get("weight", 1.0),
        severity=str(out.get("severity") or "medium"),
        action=action,
    )
    return out


def normalize_ruleset(doc: Dict[str, Any]) -> Dict[str, Any]:
    """迁移整份规则集：权重等级化 + 统一阻断线 100。"""
    out = dict(doc)
    out["min_weight_to_block"] = BLOCK_LINE
    out["weight_levels"] = list(WEIGHT_LEVELS)
    out["rules"] = [normalize_rule(r) for r in (doc.get("rules") or []) if isinstance(r, dict)]
    return out
