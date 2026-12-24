"""公开特征源解析（PRD FR-10）。

支持：
  * JSON 数组（字符串或对象）/ JSON 对象（rules/user_agents）/ JSONL
  * 每行一条 UA 的纯文本
  * Suricata `http.user_agent` 规则（content / pcre）
只负责解析与规范化候选规则，**不直接启用**；是否允许进入候选池由许可证校验决定。
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, Iterable, List, Optional

# Suricata 规则里的 content:"..."
_SURI_CONTENT_RE = re.compile(r'content:\s*"((?:\\.|[^"\\])*)"')
_SURI_PCRE_RE = re.compile(r'pcre:\s*"/((?:\\.|[^/\\])*)/([a-zA-Z]*)"')


def _slug(s: str) -> str:
    out = re.sub(r"[^a-z0-9]+", "-", (s or "source").lower()).strip("-")
    return out[:24] or "source"


def _looks_regex(p: str) -> bool:
    # 只把明显的正则模式交给 ua_regex，普通 UA 字符串保持字面 contains，
    # 避免把 "Mozilla/5.0 (compatible; Nmap)" 当成正则误读。
    return (
        p.startswith("(?")
        or ".*" in p
        or "\\d" in p
        or "\\s" in p
        or "\\w" in p
        or "[" in p
        or "|" in p
    )


def _make_rule(pattern: str, *, source: str, license_name: str,
               match_type: Optional[str] = None, weight: float = 30.0,
               comment: str = "") -> Optional[Dict[str, Any]]:
    p = (pattern or "").strip()
    if not p or len(p) > 400 or "\n" in p or "\r" in p:
        return None
    mt = match_type or ("ua_regex" if _looks_regex(p) else "ua_contains")
    if mt == "ua_regex":
        try:
            re.compile(p)
        except re.error:
            return None
    src_slug = _slug(source)
    fp = hashlib.sha1(f"{mt}|{p}".encode("utf-8", "replace")).hexdigest()[:10]
    return {
        "id": f"import-{src_slug}-{fp}",
        "name": f"{source} 导入候选",
        "category": "scanner",
        "match_type": mt,
        "pattern": p,
        "weight": float(weight),
        "action": "score",
        "enabled": False,
        "tags": ["scanner", "ua", "weak", "imported"],
        "source": source,
        "license": license_name,
        "version": "1.0",
        "comment": (comment or f"imported from {source}")[:200],
    }


def _normalize_item(item: Any, *, source: str, license_name: str) -> Optional[Dict[str, Any]]:
    if isinstance(item, str):
        return _make_rule(item, source=source, license_name=license_name)
    if isinstance(item, dict):
        # 已经是扫描器规则形态（带 match_type/pattern/action/weight）
        if item.get("match_type") and item.get("pattern"):
            r = dict(item)
            r.setdefault("id", None)
            r.setdefault("name", str(r.get("pattern"))[:60])
            r.setdefault("category", "scanner")
            r.setdefault("weight", 30.0)
            r.setdefault("action", "score")
            r["enabled"] = False
            r.setdefault("tags", ["scanner", "ua", "weak", "imported"])
            r["source"] = source
            r["license"] = license_name
            if not r.get("id"):
                mt = str(r.get("match_type"))
                fp = hashlib.sha1(f"{mt}|{r.get('pattern')}".encode("utf-8", "replace")).hexdigest()[:10]
                r["id"] = f"import-{_slug(source)}-{fp}"
            return r
        for k in ("pattern", "user_agent", "useragent", "ua", "regex", "value", "value_regex"):
            if isinstance(item.get(k), str):
                mt = "ua_regex" if ("regex" in k or k == "value_regex" or _looks_regex(item[k])) else None
                return _make_rule(item[k], source=source, license_name=license_name,
                                  match_type=mt,
                                  comment=str(item.get("comment") or item.get("name") or "")[:200])
    return None


def parse_candidate_text(text: str, *, source: str = "manual",
                         license_name: str = "") -> List[Dict[str, Any]]:
    raw = (text or "").strip()
    if not raw:
        return []
    # 1) JSON 整体解析
    try:
        data = json.loads(raw)
    except Exception:
        data = None
    if data is not None:
        items: Iterable[Any]
        if isinstance(data, list):
            items = data
        elif isinstance(data, dict):
            if isinstance(data.get("rules"), list):
                items = data["rules"]
            elif isinstance(data.get("user_agents"), list):
                items = data["user_agents"]
            elif isinstance(data.get("data"), list):
                items = data["data"]
            else:
                # dict 形态：值里是字符串/对象时按值解析（常见 UA -> 描述 列表）
                items = list(data.values())
        else:
            items = []
        out: List[Dict[str, Any]] = []
        for it in items:
            r = _normalize_item(it, source=source, license_name=license_name)
            if r:
                out.append(r)
        return out

    # 2) 文本 / JSONL / Suricata
    out = []
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("alert ") and "http.user_agent" in s:
            m = _SURI_PCRE_RE.search(s)
            if m:
                pat = m.group(1).replace("\\/", "/")
                flags = m.group(2) or ""
                if "i" in flags and not pat.startswith("(?i)"):
                    pat = "(?i)" + pat
                r = _make_rule(pat, source=source, license_name=license_name,
                               match_type="ua_regex",
                               comment="suricata pcre http.user_agent")
                if r:
                    out.append(r)
                continue
            for cm in _SURI_CONTENT_RE.finditer(s):
                val = cm.group(1).replace('\\"', '"').replace("\\\\", "\\")
                r = _make_rule(val, source=source, license_name=license_name,
                               comment="suricata content http.user_agent")
                if r:
                    out.append(r)
            continue
        if s.startswith("{") and s.endswith("}"):
            try:
                r = _normalize_item(json.loads(s), source=source, license_name=license_name)
                if r:
                    out.append(r)
                continue
            except Exception:
                pass
        r = _make_rule(s, source=source, license_name=license_name)
        if r:
            out.append(r)
    return out


def fetch_url(url: str, *, timeout: float = 20.0, max_bytes: int = 2_000_000) -> str:
    """拉取公开源文本（仅 http/https；有大小与超时上限）。"""
    from urllib.parse import urlparse
    import urllib.request

    u = urlparse(url)
    if u.scheme not in ("http", "https"):
        raise ValueError("只支持 http/https URL")
    req = urllib.request.Request(url, headers={"User-Agent": "hiwaf-scanner-import/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"源内容超过上限 {max_bytes} 字节")
    return data.decode("utf-8-sig", errors="replace")
