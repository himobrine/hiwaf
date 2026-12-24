"""扫描器规则包管理（PRD FR-01 / FR-09 / FR-10）。"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from . import config, db, weight_levels

MATCH_TYPES = (
    "ua_contains", "ua_regex", "header_contains", "param_contains",
    "path_regex", "oob_domain", "behavior_window", "conditions",
)
ACTIONS = ("block", "score", "log")
CATEGORIES = ("scanner", "oob", "behavior")
BEHAVIOR_METRICS = (
    "not_found_ratio_high", "path_entropy_low", "rate_per_min_high",
    "missing_browser_headers", "template_path_hit",
)
#: 公开源许可证白名单（宽松/可兼容许可证；未知许可证不自动导入启用）。
ALLOWED_LICENSES = {
    "internal", "mit", "apache-2.0", "bsd-2-clause", "bsd-3-clause",
    "isc", "cc0-1.0", "unlicense",
}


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


def _sha1_bytes(raw: bytes) -> str:
    return hashlib.sha1(raw).hexdigest()[:16]


def _sha1_file(path: Path) -> Optional[str]:
    try:
        return _sha1_bytes(path.read_bytes())
    except OSError:
        return None


def _write_json_atomic(path: Path, doc: Any) -> bytes:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = str(path) + ".tmp"
    raw = json.dumps(doc, ensure_ascii=False, indent=1).encode("utf-8")
    with open(tmp, "wb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, str(path))
    return raw


def _canonical_key(rule: Dict[str, Any]) -> str:
    conds = rule.get("conditions") or []
    ckey = ",".join(
        f"{str(c.get('match_type', '')).lower()}:{c.get('pattern', '')}"
        for c in conds if isinstance(c, dict)
    )
    return f"{str(rule.get('match_type', '')).lower()}|{rule.get('pattern', '')}|{ckey}|{rule.get('condition_op', 'all')}"


def validate_package(doc: Any) -> List[str]:
    """静态校验规则包；空列表 = 通过。运行时最终权威仍是 Rust 编译器。"""
    errs: List[str] = []
    if not isinstance(doc, dict):
        return ["规则包必须是 JSON 对象"]
    if int(doc.get("schema") or 0) != 1:
        errs.append("schema 必须为 1")
    if not str(doc.get("package_id") or "").strip():
        errs.append("package_id 不能为空")
    if not str(doc.get("version") or "").strip():
        errs.append("version 不能为空")
    if abs(float(doc.get("block_line") or 0.0) - weight_levels.BLOCK_LINE) > 1e-9:
        errs.append(f"block_line 必须为统一阻断线 {int(weight_levels.BLOCK_LINE)}")
    rules = doc.get("rules")
    if not isinstance(rules, list) or not rules:
        errs.append("rules 不能为空")
        return errs
    seen: set = set()
    keys: set = set()
    for i, r in enumerate(rules):
        if not isinstance(r, dict):
            errs.append(f"rules[{i}] 必须是对象")
            continue
        rid = str(r.get("id") or "").strip()
        if not rid:
            errs.append(f"rules[{i}] 缺少 id")
        elif rid in seen:
            errs.append(f"规则 id 重复：{rid}")
        seen.add(rid)
        key = _canonical_key(r)
        if key in keys:
            errs.append(f"重复规则（match_type/pattern/conditions 相同）：{rid}")
        keys.add(key)
        cat = str(r.get("category") or "").strip().lower()
        if cat and cat not in CATEGORIES:
            errs.append(f"{rid}: category 非法 {cat!r}（只支持 scanner/oob/behavior）")
        action = str(r.get("action") or "").strip().lower()
        if action not in ACTIONS:
            errs.append(f"{rid}: action 非法 {action!r}（只支持 block/score/log）")
        try:
            w = float(r.get("weight"))
        except (TypeError, ValueError):
            errs.append(f"{rid}: weight 必须是数字")
            w = -1.0
        if w >= 0 and not weight_levels.is_weight_level(w):
            errs.append(f"{rid}: weight={w} 不在统一等级 {list(weight_levels.WEIGHT_LEVELS)}")
        if action == "block" and abs(w - weight_levels.BLOCK_LINE) > 1e-9:
            errs.append(f"{rid}: action=block 权重必须为 L1=100")
        if action == "score" and abs(w - weight_levels.BLOCK_LINE) < 1e-9:
            errs.append(f"{rid}: action=score 不能使用 100（请用 action=block）")
        mt = str(r.get("match_type") or "").strip().lower()
        if mt and mt not in MATCH_TYPES:
            errs.append(f"{rid}: match_type 非法 {mt!r}")
        pat = str(r.get("pattern") or "")
        conds = r.get("conditions") or []
        if mt == "conditions" or conds:
            if not isinstance(conds, list) or not conds:
                errs.append(f"{rid}: conditions 不能为空")
            else:
                if str(r.get("condition_op") or "all").lower() not in ("all", "any"):
                    errs.append(f"{rid}: condition_op 只支持 all/any")
                for j, c in enumerate(conds):
                    if not isinstance(c, dict):
                        errs.append(f"{rid}: conditions[{j}] 必须是对象")
                        continue
                    cm = str(c.get("match_type") or "").lower()
                    if cm not in MATCH_TYPES or cm in ("conditions",):
                        errs.append(f"{rid}: conditions[{j}] match_type 非法 {cm!r}")
                    if not str(c.get("pattern") or "").strip():
                        errs.append(f"{rid}: conditions[{j}] pattern 不能为空")
                    _check_pattern(errs, f"{rid}.conditions[{j}]", cm, str(c.get("pattern") or ""))
        elif not mt:
            errs.append(f"{rid}: 缺少 match_type")
        elif mt not in ("conditions",):
            if mt != "behavior_window" and not pat.strip():
                errs.append(f"{rid}: pattern 不能为空")
            _check_pattern(errs, rid, mt, pat)
        if mt == "behavior_window" and pat not in BEHAVIOR_METRICS:
            errs.append(f"{rid}: behavior_window 指标未知 {pat!r}")
        if r.get("enabled") is None:
            pass
        # 类型检查 tags
        if r.get("tags") is not None and not isinstance(r.get("tags"), list):
            errs.append(f"{rid}: tags 必须是数组")
    obs = doc.get("observation_groups") or []
    if not isinstance(obs, list):
        errs.append("observation_groups 必须是数组")
    beh = doc.get("behavior") or {}
    if not isinstance(beh, dict):
        errs.append("behavior 必须是对象")
    else:
        if beh.get("window_sec") is not None:
            try:
                if int(beh["window_sec"]) < 1 or int(beh["window_sec"]) > 3600:
                    errs.append("behavior.window_sec 必须在 1..=3600")
            except (TypeError, ValueError):
                errs.append("behavior.window_sec 必须是整数")
        if beh.get("max_entries") is not None:
            try:
                if int(beh["max_entries"]) < 64 or int(beh["max_entries"]) > 200000:
                    errs.append("behavior.max_entries 必须在 64..=200000")
            except (TypeError, ValueError):
                errs.append("behavior.max_entries 必须是整数")
    return errs


def _check_pattern(errs: List[str], rid: str, mt: str, pat: str) -> None:
    if mt in ("ua_regex", "path_regex"):
        try:
            re.compile(pat)
        except re.error as e:
            errs.append(f"{rid}: 正则编译失败：{e}")
    if mt == "oob_domain":
        p = pat.strip().lower()
        if not p or any(ch.isspace() for ch in p):
            errs.append(f"{rid}: oob_domain pattern 非法")


# --------------------------------------------------------------------------- 读写现役包
def load_current() -> Optional[Dict[str, Any]]:
    try:
        with open(config.SCANNER_RULES, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def _counts(doc: Dict[str, Any]) -> Dict[str, Any]:
    rules = [r for r in (doc.get("rules") or []) if isinstance(r, dict)]
    by_cat: Dict[str, int] = {}
    by_action: Dict[str, int] = {}
    by_weight: Dict[str, int] = {}
    for r in rules:
        c = str(r.get("category") or "unknown")
        a = str(r.get("action") or "unknown")
        w = str(int(float(r.get("weight") or 0)))
        by_cat[c] = by_cat.get(c, 0) + 1
        by_action[a] = by_action.get(a, 0) + 1
        by_weight[w] = by_weight.get(w, 0) + 1
    return {
        "total": len(rules),
        "enabled": sum(1 for r in rules if r.get("enabled", True)),
        "disabled": sum(1 for r in rules if not r.get("enabled", True)),
        "by_category": by_cat,
        "by_action": by_action,
        "by_weight": by_weight,
    }


def current_info() -> Dict[str, Any]:
    path = Path(config.SCANNER_RULES)
    doc = load_current()
    if not doc:
        return {"present": False, "path": str(path), "sha1_16": None,
                "weight_levels": list(weight_levels.WEIGHT_LEVELS),
                "block_line": weight_levels.BLOCK_LINE,
                "note": "尚无扫描器规则包；采集器按「无扫描器规则」运行。"}
    try:
        mtime = int(path.stat().st_mtime * 1000)
    except OSError:
        mtime = None
    return {
        "present": True,
        "path": str(path),
        "sha1_16": _sha1_file(path),
        "package_id": doc.get("package_id"),
        "name": doc.get("name"),
        "version": doc.get("version"),
        "author": doc.get("author"),
        "updated_at": doc.get("updated_at"),
        "license": doc.get("license"),
        "block_line": doc.get("block_line"),
        "weight_levels": doc.get("weight_levels") or list(weight_levels.WEIGHT_LEVELS),
        "observation_groups": doc.get("observation_groups") or [],
        "behavior": doc.get("behavior") or {},
        "counts": _counts(doc),
        "mtime": mtime,
    }


def _versions_dir() -> Path:
    return Path(config.SCANNER_VERSIONS)


def _snapshot_current(doc: Dict[str, Any], actor: str, note: str) -> Optional[str]:
    raw = json.dumps(doc, ensure_ascii=False, indent=1).encode("utf-8")
    sha = _sha1_bytes(raw)
    d = _versions_dir()
    d.mkdir(parents=True, exist_ok=True)
    # 相同内容不重复快照
    for fp in d.glob("*.json"):
        try:
            obj = json.loads(fp.read_text(encoding="utf-8"))
            if (obj.get("sha1_16") == sha) and isinstance(obj.get("package"), dict):
                return fp.name
        except Exception:
            continue
    name = f"{str(doc.get('package_id') or 'scanner')}__{str(doc.get('version') or '0')}__{now_ms()}.json"
    wrapper = {
        "saved_at": now_ms(),
        "actor": actor,
        "note": note or "",
        "sha1_16": sha,
        "package": doc,
    }
    raw2 = json.dumps(wrapper, ensure_ascii=False, indent=1).encode("utf-8")
    tmp = d / (name + ".tmp")
    tmp.write_bytes(raw2)
    os.replace(tmp, d / name)
    return name


def save_package(doc: Dict[str, Any], actor: str, note: str = "") -> Dict[str, Any]:
    errs = validate_package(doc)
    if errs:
        raise ValueError("规则包校验失败：" + "；".join(errs[:10]))
    cur = load_current()
    if cur:
        _snapshot_current(cur, actor, "自动快照（覆盖前）")
    raw = _write_json_atomic(Path(config.SCANNER_RULES), doc)
    sha = _sha1_bytes(raw)
    _snapshot_current(doc, actor, note or "保存/发布")
    _audit(actor, "scanner_package_save", str(doc.get("package_id")),
           {"version": doc.get("version"), "sha1_16": sha, "n_rules": len(doc.get("rules") or []),
            "note": note or ""})
    return {"info": current_info(), "sha1_16": sha}


def list_versions() -> List[Dict[str, Any]]:
    d = _versions_dir()
    if not d.exists():
        return []
    out: List[Dict[str, Any]] = []
    for fp in sorted(d.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True):
        try:
            obj = json.loads(fp.read_text(encoding="utf-8"))
        except Exception:
            continue
        pkg = obj.get("package") if isinstance(obj.get("package"), dict) else {}
        out.append({
            "name": fp.name,
            "saved_at": obj.get("saved_at"),
            "actor": obj.get("actor"),
            "note": obj.get("note") or "",
            "sha1_16": obj.get("sha1_16"),
            "package_id": pkg.get("package_id") or obj.get("package_id"),
            "version": pkg.get("version") or obj.get("version"),
            "n_rules": len(pkg.get("rules") or []),
            "size": fp.stat().st_size,
        })
    return out


def rollback(name: str, actor: str, note: str = "") -> Dict[str, Any]:
    if "/" in name or "\\" in name or not name.endswith(".json") or name.startswith("."):
        raise ValueError("版本文件名非法")
    fp = _versions_dir() / name
    if not fp.exists():
        raise ValueError(f"版本快照不存在：{name}")
    obj = json.loads(fp.read_text(encoding="utf-8"))
    pkg = obj.get("package") if isinstance(obj, dict) else None
    if not isinstance(pkg, dict):
        raise ValueError("快照缺少 package 内容")
    errs = validate_package(pkg)
    if errs:
        raise ValueError("快照校验失败：" + "；".join(errs[:10]))
    cur = load_current()
    if cur:
        _snapshot_current(cur, actor, "回滚前自动快照")
    raw = _write_json_atomic(Path(config.SCANNER_RULES), pkg)
    sha = _sha1_bytes(raw)
    _audit(actor, "scanner_package_rollback", str(pkg.get("package_id")),
           {"from": name, "version": pkg.get("version"), "sha1_16": sha, "note": note or ""})
    return {"info": current_info(), "sha1_16": sha, "restored_from": name}


def export_text(doc: Optional[Dict[str, Any]] = None) -> str:
    doc = doc if doc is not None else load_current()
    if not doc:
        raise ValueError("尚无扫描器规则包可导出")
    return json.dumps(doc, ensure_ascii=False, indent=1)


# --------------------------------------------------------------------------- 公开源候选（FR-10）
def _license_ok(lic: Optional[str]) -> bool:
    return str(lic or "").strip().lower() in ALLOWED_LICENSES


def _candidate_fingerprint(rule: Dict[str, Any]) -> str:
    raw = json.dumps(rule, ensure_ascii=False, sort_keys=True).encode("utf-8")
    return hashlib.sha1(raw).hexdigest()[:16]


def import_candidates(source: str, license_name: str, rules: Iterable[Dict[str, Any]],
                      actor: str, *, source_url: str = "") -> Dict[str, Any]:
    """导入候选规则：**只入候选池 pending，不直接启用**（FR-10）。"""
    source = (source or "manual").strip()
    lic = str(license_name or "").strip()
    ok = 1 if _license_ok(lic) else 0
    added = 0
    skipped = 0
    rejected_license = 0
    for item in rules:
        if not isinstance(item, dict):
            continue
        rule = dict(item)
        rule.setdefault("id", f"import-{_candidate_fingerprint(rule)}")
        rule.setdefault("name", rule["id"])
        rule.setdefault("category", "scanner")
        rule.setdefault("enabled", False)
        rule.setdefault("version", "1.0")
        rule.setdefault("source", source)
        rule.setdefault("license", lic)
        fp = _candidate_fingerprint(rule)
        status = "pending" if ok else "rejected"
        if not ok:
            rejected_license += 1
        try:
            cur = db.execute(
                "INSERT OR IGNORE INTO scanner_candidates(source, source_url, license, license_ok, "
                "rule_json, fingerprint, status, note, created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                (source, source_url or None, lic or None, ok,
                 json.dumps(rule, ensure_ascii=False), fp, status,
                 None if ok else "许可证不在允许清单内", now_ms()),
            )
            if cur:
                added += 1
            else:
                skipped += 1
        except Exception:
            skipped += 1
    _audit(actor, "scanner_candidates_import", source,
           {"added": added, "skipped": skipped, "license": lic,
            "license_ok": bool(ok), "rejected_license": rejected_license})
    return {"ok": True, "source": source, "license": lic, "license_ok": bool(ok),
            "added": added, "skipped": skipped, "rejected_license": rejected_license,
            "note": "候选规则只进入审核池，不会自动启用；需人工审核后才会进入规则包（默认 disabled）。"}


def _shape_candidate(row: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(row)
    try:
        out["rule"] = json.loads(out.pop("rule_json", "{}") or "{}")
    except Exception:
        out["rule"] = {}
    out["license_ok"] = bool(out.get("license_ok"))
    return out


def list_candidates(status: Optional[str] = None, limit: int = 200) -> List[Dict[str, Any]]:
    if status:
        rows = db.rows(
            "SELECT * FROM scanner_candidates WHERE status=? ORDER BY created_at DESC LIMIT ?",
            (status, max(1, min(int(limit), 1000))),
        )
    else:
        rows = db.rows(
            "SELECT * FROM scanner_candidates ORDER BY created_at DESC LIMIT ?",
            (max(1, min(int(limit), 1000)),),
        )
    return [_shape_candidate(r) for r in rows]


def review_candidates(ids: List[int], op: str, actor: str, note: str = "") -> Dict[str, Any]:
    if op not in ("approve", "reject"):
        raise ValueError("op 只支持 approve / reject")
    status = "approved" if op == "approve" else "rejected"
    changed: List[int] = []
    missing: List[int] = []
    for cid in ids or []:
        row = db.one("SELECT * FROM scanner_candidates WHERE id=?", (cid,))
        if not row:
            missing.append(cid)
            continue
        if not row.get("license_ok"):
            raise ValueError(f"候选 {cid} 许可证未通过校验，不能审核通过")
        db.execute(
            "UPDATE scanner_candidates SET status=?, reviewed_by=?, reviewed_at=?, note=? WHERE id=?",
            (status, actor, now_ms(), note or row.get("note"), cid),
        )
        changed.append(cid)
    _audit(actor, f"scanner_candidates_{op}", f"n={len(changed)}",
           {"ids": changed, "missing": missing, "note": note or ""})
    return {"ok": True, "changed": changed, "missing": missing}


def apply_approved_candidates(actor: str) -> Dict[str, Any]:
    """把 approved 候选合并进当前规则包（强制 enabled=false，灰度观察后再人工启用）。"""
    doc = load_current()
    if not doc:
        raise ValueError("尚无扫描器规则包，无法合并候选")
    rows = db.rows("SELECT * FROM scanner_candidates WHERE status='approved' ORDER BY id")
    if not rows:
        return {"ok": True, "added": [], "skipped": 0, "note": "没有已审核通过的候选"}
    existing = {_canonical_key(r) for r in (doc.get("rules") or []) if isinstance(r, dict)}
    existing_ids = {str(r.get("id")) for r in (doc.get("rules") or []) if isinstance(r, dict)}
    added: List[str] = []
    skipped = 0
    for row in rows:
        try:
            rule = json.loads(row["rule_json"])
        except Exception:
            skipped += 1
            continue
        key = _canonical_key(rule)
        rid = str(rule.get("id") or "")
        if key in existing or rid in existing_ids:
            skipped += 1
            db.execute("UPDATE scanner_candidates SET status='imported', reviewed_at=? WHERE id=?",
                       (now_ms(), row["id"]))
            continue
        rule["enabled"] = False  # 导入不直接启用；必须人工灰度观察后启用
        rule.setdefault("source", row.get("source") or "import")
        rule["license"] = row.get("license") or ""
        doc["rules"].append(rule)
        existing.add(key)
        existing_ids.add(rid)
        added.append(rid)
        db.execute("UPDATE scanner_candidates SET status='imported', reviewed_at=? WHERE id=?",
                   (now_ms(), row["id"]))
    if added:
        # 版本号追加 .import.N，便于审计追溯
        base = str(doc.get("version") or "1.0.0").split(".import.")[0]
        n = sum(1 for r in doc.get("rules") or [] if r.get("enabled") is False)
        doc["version"] = f"{base}.import.{n}"
        doc["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        save_package(doc, actor, note=f"合并 {len(added)} 条已审核候选（disabled）")
    return {"ok": True, "added": added, "skipped": skipped}


def ingest_scanner_hit(conn, rid: int, ts: int, scanner_out: Any) -> int:
    """把原始记录的 `scanner` 块写入 event_scanner_hits（由 ingest 调用）。"""
    if not isinstance(scanner_out, dict):
        return 0
    hits = scanner_out.get("hits") or []
    if not isinstance(hits, list) or not hits:
        return 0
    pkg_id = scanner_out.get("package_id")
    pkg_ver = scanner_out.get("package_version")
    pkg_sha = scanner_out.get("package_sha1_16")
    score = scanner_out.get("score")
    would_block = 1 if scanner_out.get("would_block") else 0
    n = 0
    for h in hits[:100]:
        if not isinstance(h, dict) or not h.get("rule_id"):
            continue
        ws = h.get("window_stats")
        conn.execute(
            """INSERT OR REPLACE INTO event_scanner_hits(
                 event_id, rule_id, rule_name, category, match_type, matched_field,
                 matched_value_masked, weight, action, effective_action, observed,
                 score, would_block, package_id, package_version, package_sha1_16,
                 window_stats_json)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                rid, str(h.get("rule_id")), h.get("rule_name"), h.get("category"),
                h.get("match_type"), h.get("matched_field"),
                (str(h.get("matched_value_masked") or ""))[:200],
                h.get("weight"), h.get("action"), h.get("effective_action"),
                1 if h.get("observed") else 0,
                score, would_block, pkg_id, pkg_ver, pkg_sha,
                json.dumps(ws, ensure_ascii=False) if ws is not None else None,
            ),
        )
        n += 1
    return n


def hits_for_event(event_id: int) -> List[Dict[str, Any]]:
    rows = db.rows(
        "SELECT * FROM event_scanner_hits WHERE event_id=? ORDER BY rule_id", (event_id,)
    )
    for r in rows:
        try:
            r["window_stats"] = json.loads(r.pop("window_stats_json", None) or "null")
        except Exception:
            r["window_stats"] = None
        r["observed"] = bool(r.get("observed"))
        r["would_block"] = bool(r.get("would_block"))
    return rows


def reports_summary(days: int = 7, limit: int = 50) -> Dict[str, Any]:
    days = max(1, min(int(days or 7), 90))
    since = now_ms() - days * 86400 * 1000
    total = db.scalar(
        "SELECT COUNT(*) AS n FROM event_scanner_hits h JOIN events e ON e.id=h.event_id "
        "WHERE e.ts>=?", (since,), default=0)
    events = db.scalar(
        "SELECT COUNT(DISTINCT h.event_id) AS n FROM event_scanner_hits h JOIN events e ON e.id=h.event_id "
        "WHERE e.ts>=?", (since,), default=0)
    observed = db.scalar(
        "SELECT COUNT(*) AS n FROM event_scanner_hits h JOIN events e ON e.id=h.event_id "
        "WHERE e.ts>=? AND h.observed=1", (since,), default=0)
    blocked = db.scalar(
        "SELECT COUNT(DISTINCT h.event_id) AS n FROM event_scanner_hits h JOIN events e ON e.id=h.event_id "
        "WHERE e.ts>=? AND h.effective_action='block'", (since,), default=0)
    by_rule = db.rows(
        """SELECT h.rule_id, h.rule_name, h.category, h.action, h.effective_action,
                  COUNT(*) AS hits, COUNT(DISTINCT h.event_id) AS events,
                  SUM(CASE WHEN h.observed=1 THEN 1 ELSE 0 END) AS observed_hits
           FROM event_scanner_hits h JOIN events e ON e.id=h.event_id
           WHERE e.ts>=? GROUP BY h.rule_id, h.rule_name, h.category, h.action, h.effective_action
           ORDER BY hits DESC LIMIT ?""", (since, max(1, min(int(limit), 200))),
    )
    by_category = db.rows(
        """SELECT COALESCE(h.category,'') AS category, COUNT(*) AS hits,
                  COUNT(DISTINCT h.event_id) AS events
           FROM event_scanner_hits h JOIN events e ON e.id=h.event_id
           WHERE e.ts>=? GROUP BY COALESCE(h.category,'') ORDER BY hits DESC""", (since,),
    )
    by_action = db.rows(
        """SELECT COALESCE(h.effective_action,'') AS action, COUNT(*) AS hits,
                  COUNT(DISTINCT h.event_id) AS events
           FROM event_scanner_hits h JOIN events e ON e.id=h.event_id
           WHERE e.ts>=? GROUP BY COALESCE(h.effective_action,'') ORDER BY hits DESC""", (since,),
    )
    by_package = db.rows(
        """SELECT COALESCE(h.package_id,'') AS package_id, COALESCE(h.package_version,'') AS package_version,
                  COUNT(*) AS hits FROM event_scanner_hits h JOIN events e ON e.id=h.event_id
           WHERE e.ts>=? GROUP BY h.package_id, h.package_version ORDER BY hits DESC""", (since,),
    )
    feedback_fp = db.scalar(
        """SELECT COUNT(*) AS n FROM event_scanner_hits h
           JOIN feedback f ON f.event_id=h.event_id
           WHERE f.verdict='confirmed_benign' AND f.ts>=?""", (since,), default=0)
    by_day = report_rows(days)
    return {
        "window_days": days,
        "since_ms": since,
        "total_hits": total,
        "hit_events": events,
        "blocked_events": blocked,
        "observed_hits": observed,
        "false_positive_feedback": feedback_fp,
        "by_rule": by_rule,
        "by_category": by_category,
        "by_action": by_action,
        "by_package": by_package,
        "by_day": by_day,
        "info": current_info(),
    }


def report_rows(days: int = 7, limit: int = 5000) -> List[Dict[str, Any]]:
    """按日/规则/动作聚合明细（供日报、周报、CSV/JSON 导出）。"""
    days = max(1, min(int(days or 7), 90))
    since = now_ms() - days * 86400 * 1000
    rows = db.rows(
        """SELECT strftime('%Y-%m-%d', e.ts/1000, 'unixepoch') AS day,
                  COALESCE(h.package_id,'') AS package_id,
                  COALESCE(h.package_version,'') AS package_version,
                  h.rule_id, COALESCE(h.rule_name,'') AS rule_name,
                  COALESCE(h.category,'') AS category,
                  COALESCE(h.action,'') AS action,
                  COALESCE(h.effective_action,'') AS effective_action,
                  COUNT(*) AS hits,
                  COUNT(DISTINCT h.event_id) AS events,
                  SUM(CASE WHEN h.observed=1 THEN 1 ELSE 0 END) AS observed_hits,
                  COUNT(DISTINCT CASE WHEN h.effective_action='block' THEN h.event_id END) AS blocked_events
           FROM event_scanner_hits h JOIN events e ON e.id=h.event_id
           WHERE e.ts>=?
           GROUP BY day, h.package_id, h.package_version, h.rule_id, h.rule_name,
                    h.category, h.action, h.effective_action
           ORDER BY day DESC, hits DESC LIMIT ?""",
        (since, max(1, min(int(limit), 20000))),
    )
    return rows


def report_export(days: int = 7, fmt: str = "csv") -> Tuple[str, str, str]:
    """导出日报/周报。返回 (content, media_type, filename)。"""
    days = max(1, min(int(days or 7), 90))
    period = "daily" if days == 1 else ("weekly" if days == 7 else f"{days}d")
    stamp = time.strftime("%Y%m%d", time.gmtime())
    summary = reports_summary(days=days, limit=200)
    if fmt == "json":
        content = json.dumps({
            "generated_at": now_ms(),
            "period": period,
            "window_days": days,
            "summary": summary,
            "rows": report_rows(days),
        }, ensure_ascii=False, indent=1)
        return content, "application/json", f"scanner_report_{period}_{stamp}.json"
    if fmt != "csv":
        raise ValueError("format 只支持 csv / json")
    import csv
    import io
    buf = io.StringIO()
    fields = [
        "day", "package_id", "package_version", "rule_id", "rule_name",
        "category", "action", "effective_action", "hits", "events",
        "observed_hits", "blocked_events",
    ]
    w = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    w.writeheader()
    for r in report_rows(days):
        w.writerow(r)
    content = "\ufeff" + buf.getvalue()  # UTF-8 BOM 便于 Excel 直接打开中文
    return content, "text/csv", f"scanner_report_{period}_{stamp}.csv"


def search_hits(rule: Optional[str] = None, category: Optional[str] = None,
                action: Optional[str] = None, src_ip: Optional[str] = None,
                days: int = 7, limit: int = 200) -> List[Dict[str, Any]]:
    """按规则 ID/工具类别/动作/源 IP 检索扫描器命中（FR-08 可解释性）。"""
    since = now_ms() - max(1, min(int(days or 7), 90)) * 86400 * 1000
    where = ["e.ts>=?"]
    params: List[Any] = [since]
    if rule:
        where.append("(h.rule_id LIKE ? OR h.rule_name LIKE ?)")
        params += [f"%{rule}%", f"%{rule}%"]
    if category:
        where.append("h.category=?")
        params.append(category)
    if action:
        where.append("(h.effective_action=? OR h.action=?)")
        params += [action, action]
    if src_ip:
        where.append("e.src_ip=?")
        params.append(src_ip)
    rows = db.rows(
        f"""SELECT h.event_id, e.ts, e.src_ip, e.method, e.path, e.action AS event_action,
                   h.rule_id, h.rule_name, h.category, h.match_type, h.matched_field,
                   h.matched_value_masked, h.weight, h.action, h.effective_action,
                   h.observed, h.score, h.would_block, h.package_id, h.package_version
            FROM event_scanner_hits h JOIN events e ON e.id=h.event_id
            WHERE {' AND '.join(where)}
            ORDER BY e.ts DESC, h.event_id DESC LIMIT ?""",
        params + [max(1, min(int(limit), 1000))],
    )
    for r in rows:
        r["observed"] = bool(r.get("observed"))
        r["would_block"] = bool(r.get("would_block"))
    return rows
