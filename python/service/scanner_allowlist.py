"""授权扫描白名单（PRD FR-07）。

与 `ip_lists` 的区别：这里的条目只豁免**扫描器规则**阻断（保留日志/审计），
并且支持 IP/CIDR + UA + 路径 + 有效期 + 审批信息的组合；现有 IP 全局白名单语义不变。
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import config, db

_LOCK = threading.Lock()


def now_ms() -> int:
    return db.now_ms()


def _audit(actor: str, action: str, target: Optional[str], detail: Any) -> None:
    try:
        db.execute(
            "INSERT INTO audit(ts, actor, action, target, detail) VALUES(?,?,?,?,?)",
            (now_ms(), actor, action, target,
             json.dumps(detail, ensure_ascii=False) if not isinstance(detail, str) else detail),
        )
    except Exception:
        pass


def _clean_cidr(v: Optional[str]) -> Optional[str]:
    s = (v or "").strip()
    if not s:
        return None
    try:
        net = ipaddress.ip_network(s, strict=False)
    except ValueError:
        raise ValueError(f"非法 CIDR：{s}")
    return str(net)


def _clean_ip(v: Optional[str]) -> Optional[str]:
    s = (v or "").strip()
    if not s:
        return None
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        raise ValueError(f"非法 IP：{s}")
    return str(ip)


def _shape(row: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(row)
    out["enabled"] = bool(out.get("enabled"))
    exp = out.get("expires_at")
    out["expired"] = bool(exp and int(exp) <= now_ms())
    out["active"] = bool(out["enabled"] and not out["expired"])
    return out


def validate_fields(*, ip: Optional[str], cidr: Optional[str], ua_contains: Optional[str],
                    path_regex: Optional[str], expires_at: Optional[int],
                    require_expiry: bool = True) -> Dict[str, Any]:
    ip_c = _clean_ip(ip)
    cidr_c = _clean_cidr(cidr)
    ua_c = (ua_contains or "").strip() or None
    path_c = (path_regex or "").strip() or None
    if not any([ip_c, cidr_c, ua_c, path_c]):
        raise ValueError("至少需要一个条件：IP / CIDR / UA / 路径")
    if path_c:
        try:
            re.compile(path_c)
        except re.error as e:
            raise ValueError(f"路径正则非法：{e}")
    if require_expiry:
        if expires_at is None:
            raise ValueError("授权扫描白名单必须填写有效期 expires_at")
        if int(expires_at) <= now_ms():
            raise ValueError("有效期必须晚于当前时间")
    return {
        "ip": ip_c, "cidr": cidr_c, "ua_contains": ua_c,
        "path_regex": path_c,
        "expires_at": int(expires_at) if expires_at is not None else None,
    }


def _get(uid: int) -> Dict[str, Any]:
    row = db.one("SELECT * FROM scanner_allowlist WHERE id=?", (uid,))
    if not row:
        raise ValueError(f"白名单条目不存在：{uid}")
    return _shape(row)


def _artifact_doc() -> Dict[str, Any]:
    rows = db.rows("SELECT * FROM scanner_allowlist WHERE enabled=1 ORDER BY id")
    entries = []
    for r in rows:
        entries.append({
            "id": str(r["id"]),
            "enabled": True,
            "ip": r.get("ip") or None,
            "cidr": r.get("cidr") or None,
            "ua_contains": r.get("ua_contains") or None,
            "path_regex": r.get("path_regex") or None,
            "expires_at": r.get("expires_at"),
            "approver": r.get("approver") or "",
            "reason": r.get("reason") or "",
            "note": r.get("note") or "",
        })
    return {
        "schema": 1,
        "updated_at": now_ms(),
        "entries": entries,
    }


def write_artifact() -> Dict[str, Any]:
    with _LOCK:
        doc = _artifact_doc()
        path = Path(config.SCANNER_ALLOWLIST)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = str(path) + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(doc, f, ensure_ascii=False, indent=1)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, str(path))
        return {"path": str(path), "n_entries": len(doc["entries"]), "updated_at": doc["updated_at"]}


def list_items(q: Optional[str] = None, include_disabled: bool = True,
               limit: int = 500) -> List[Dict[str, Any]]:
    where = ["1=1"]
    params: List[Any] = []
    if not include_disabled:
        where.append("enabled=1")
    if q:
        where.append("(COALESCE(ip,'') LIKE ? OR COALESCE(cidr,'') LIKE ? "
                     "OR COALESCE(ua_contains,'') LIKE ? OR COALESCE(path_regex,'') LIKE ? "
                     "OR COALESCE(reason,'') LIKE ? OR COALESCE(approver,'') LIKE ?)")
        params += [f"%{q}%"] * 6
    rows = db.rows(
        f"SELECT * FROM scanner_allowlist WHERE {' AND '.join(where)} "
        "ORDER BY id DESC LIMIT ?", params + [max(1, min(int(limit), 2000))])
    return [_shape(r) for r in rows]


def counts() -> Dict[str, int]:
    rows = list_items(limit=2000)
    return {
        "total": len(rows),
        "active": sum(1 for r in rows if r.get("active")),
        "expired": sum(1 for r in rows if r.get("expired")),
    }


def add(*, ip: Optional[str] = None, cidr: Optional[str] = None,
        ua_contains: Optional[str] = None, path_regex: Optional[str] = None,
        expires_at: Optional[int] = None, approver: str = "", reason: str = "",
        note: str = "", actor: str = "system") -> Dict[str, Any]:
    f = validate_fields(ip=ip, cidr=cidr, ua_contains=ua_contains,
                        path_regex=path_regex, expires_at=expires_at)
    if not (approver or actor):
        raise ValueError("授权扫描必须记录审批人")
    now = now_ms()
    uid = db.execute(
        "INSERT INTO scanner_allowlist(ip, cidr, ua_contains, path_regex, enabled, "
        "expires_at, approver, reason, note, created_by, created_at, updated_at) "
        "VALUES(?,?,?,?,1,?,?,?,?,?,?,?)",
        (f["ip"], f["cidr"], f["ua_contains"], f["path_regex"], f["expires_at"],
         approver or actor, reason or None, note or None, actor, now, now),
    )
    write_artifact()
    _audit(actor, "scanner_allowlist_add", f"allow:{uid}", {
        **f, "approver": approver or actor, "reason": reason or "",
    })
    return _get(int(uid))


def update(uid: int, **patch) -> Dict[str, Any]:
    cur = _get(uid)
    merged = {
        "ip": patch.get("ip", cur.get("ip")),
        "cidr": patch.get("cidr", cur.get("cidr")),
        "ua_contains": patch.get("ua_contains", cur.get("ua_contains")),
        "path_regex": patch.get("path_regex", cur.get("path_regex")),
        "expires_at": patch.get("expires_at", cur.get("expires_at")),
        "approver": patch.get("approver", cur.get("approver") or ""),
        "reason": patch.get("reason", cur.get("reason") or ""),
        "note": patch.get("note", cur.get("note") or ""),
        "enabled": bool(patch.get("enabled", cur.get("enabled"))),
    }
    f = validate_fields(
        ip=merged["ip"], cidr=merged["cidr"], ua_contains=merged["ua_contains"],
        path_regex=merged["path_regex"], expires_at=merged["expires_at"],
        require_expiry=True)
    db.execute(
        "UPDATE scanner_allowlist SET ip=?, cidr=?, ua_contains=?, path_regex=?, "
        "expires_at=?, approver=?, reason=?, note=?, enabled=?, updated_at=? WHERE id=?",
        (f["ip"], f["cidr"], f["ua_contains"], f["path_regex"], f["expires_at"],
         merged["approver"] or None, merged["reason"] or None, merged["note"] or None,
         1 if merged["enabled"] else 0, now_ms(), uid),
    )
    write_artifact()
    _audit(patch.get("actor") or "system", "scanner_allowlist_update", f"allow:{uid}",
           {k: merged.get(k) for k in ("ip", "cidr", "ua_contains", "path_regex",
                                       "expires_at", "enabled")})
    return _get(uid)


def delete(uid: int, actor: str = "system") -> Dict[str, Any]:
    row = _get(uid)
    db.execute("DELETE FROM scanner_allowlist WHERE id=?", (uid,))
    write_artifact()
    _audit(actor, "scanner_allowlist_delete", f"allow:{uid}",
           {k: row.get(k) for k in ("ip", "cidr", "ua_contains", "path_regex", "expires_at")})
    return row


def artifact_state() -> Dict[str, Any]:
    path = Path(config.SCANNER_ALLOWLIST)
    return {"path": str(path), "exists": path.exists(), "counts": counts()}
