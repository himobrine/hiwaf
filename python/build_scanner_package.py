"""生成首版扫描器规则包 artifacts/scanner_fingerprint_v1.json（PRD FR-01/02/03/04/05）。

说明：
  * 所有规则共用统一权重等级（100/60/40/30/20/10）与统一阻断线 100；
  * 强指纹 / OOB = L1 100 + action=block；
  * 弱指纹 = L3-L5（40/30/20）+ action=score（单独命中不阻断）；
  * 行为评分 = L3-L6（30/20/10）+ action=score，与弱指纹叠加达到 100 才阻断；
  * 规则包只包含内部自写特征，来源/许可证字段显式写入，便于后续公开源导入审计。
"""
from __future__ import annotations

import json
import os
import time

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "artifacts", "scanner_fingerprint_v1.json")
BLOCK_LINE = 100.0


def _rule(rid, name, category, match_type, pattern, weight, action, tags,
          *, threshold=None, min_requests=None, window_sec=None, comment=""):
    d = {
        "id": rid,
        "name": name,
        "category": category,
        "match_type": match_type,
        "pattern": pattern,
        "weight": float(weight),
        "action": action,
        "enabled": True,
        "tags": list(tags),
        "source": "internal",
        "version": "1.0",
        "comment": comment,
    }
    if threshold is not None:
        d["threshold"] = float(threshold)
    if min_requests is not None:
        d["min_requests"] = int(min_requests)
    if window_sec is not None:
        d["window_sec"] = int(window_sec)
    return d


STRONG = [
    # sqlmap
    ("sqlmap", ["sqlmap/", "sqlmap.org", "sqlmap (", "sqlmap -u", "sqlmapapi"]),
    # Nikto
    ("nikto", ["Nikto", "Nikto/2", "nikto-", "Nikto2"]),
    # Acunetix
    ("acunetix", ["Acunetix", "Acunetix-Product", "Acunetix Web Vulnerability Scanner",
                  "Acunetix SiteAudit"]),
    # Nessus
    ("nessus", ["Nessus", "Nessus SOAP", "NessusClient"]),
    # OpenVAS
    ("openvas", ["OpenVAS", "openvas-client", "OpenVAS Manager", "OpenVAS-Client"]),
    # gobuster
    ("gobuster", ["gobuster/", "gobuster v", "gobuster -m"]),
    # ffuf
    ("ffuf", ["ffuf/", "Fuzz Faster U Fool", "ffuf -", "ffuf v"]),
    # masscan
    ("masscan", ["masscan/", "masscan -", "masscan v"]),
    # Metasploit
    ("metasploit", ["Metasploit", "MetasploitFramework", "msfconsole", "Metasploit Pro"]),
    # nmap
    ("nmap", ["nmap/", "Nmap Scripting Engine", "nmap -", "nmap NSE"]),
]

OOB = [
    "burpcollaborator.net",
    "interactsh.com",
    "interactsh.net",
    "interactsh.org",
    "oastify.com",
    # `oast.*` 覆盖 oast.pro/live/site/online/fun 等 Interactsh 公共域，避免与单域名规则重复命中。
    "oast.*",
]

WEAK = [
    ("nuclei", "Nuclei", 40, "可随机 UA 的模板扫描器；仅评分，需行为叠加"),
    ("dirsearch", "dirsearch", 30, "目录枚举；仅评分"),
    ("wpscan", "WPScan", 30, "WordPress 扫描器；仅评分"),
    ("httpx", "httpx", 20, "HTTP 探测工具；仅评分"),
    ("zgrab", "ZGrab", 20, "网络指纹扫描；仅评分"),
]

BEHAVIOR = [
    ("behavior-404-high", "404 比例高且请求数达标",
     "not_found_ratio_high", 30, {"threshold": 0.8, "min_requests": 100, "window_sec": 60},
     "窗口内 404 比例 > 0.8 且请求数 >= 100（窗口 60s）"),
    ("behavior-entropy-low", "路径熵低（目录枚举特征）",
     "path_entropy_low", 20, {"threshold": 1.5, "min_requests": 30, "window_sec": 60},
     "窗口内路径分布熵低于阈值"),
    ("behavior-missing-headers", "缺少 Accept/Accept-Language 常规头",
     "missing_browser_headers", 10, {}, "请求头缺失浏览器常规头"),
    ("behavior-template-paths", "命中枚举模板路径",
     "template_path_hit", 10, {}, "命中 /.git/、/wp-json/、/backup、/admin 等路径"),
    ("behavior-rate-high", "请求速率异常",
     "rate_per_min_high", 20, {"threshold": 300.0, "min_requests": 1, "window_sec": 60},
     "窗口内请求速率超过阈值"),
]


def build():
    rules = []
    n = 0
    for tool, patterns in STRONG:
        for i, pat in enumerate(patterns, 1):
            n += 1
            rules.append(_rule(
                f"scanner-ua-{tool}-{i:02d}",
                f"{tool} UA 强指纹 #{i}",
                "scanner", "ua_contains", pat, 100, "block",
                ["scanner", "ua", "strong"],
                comment=f"source=internal; tool={tool}; tier=L1",
            ))
    for i, pat in enumerate(OOB, 1):
        rules.append(_rule(
            f"scanner-oob-{i:02d}",
            f"OOB 回连域名 {pat}",
            "oob", "oob_domain", pat, 100, "block",
            ["scanner", "oob", "strong"],
            comment=f"source=internal; pattern={pat}; tier=L1",
        ))
    for tool, pat, w, comment in WEAK:
        rules.append(_rule(
            f"scanner-ua-{tool}-weak",
            f"{tool} 弱指纹",
            "scanner", "ua_contains", pat, w, "score",
            ["scanner", "ua", "weak"],
            comment=f"source=internal; tool={tool}; {comment}",
        ))
    for rid, name, metric, w, extra, comment in BEHAVIOR:
        rules.append(_rule(
            rid, name, "behavior", "behavior_window", metric, w, "score",
            ["scanner", "behavior"], comment=f"source=internal; tier score; {comment}",
            **extra,
        ))
    doc = {
        "schema": 1,
        "package_id": "scanner-fingerprint-v1",
        "name": "hiwaf 主流扫描器特征规则包",
        "version": "1.0.0",
        "author": "hiwaf",
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "license": "internal",
        "block_line": BLOCK_LINE,
        "weight_levels": [100, 60, 40, 30, 20, 10],
        "observation_groups": [],
        "behavior": {"window_sec": 60, "max_entries": 4096},
        "rules": rules,
    }
    return doc


def main():
    doc = build()
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    tmp = OUT + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, indent=1)
    os.replace(tmp, OUT)
    print(f"wrote {OUT}: {len(doc['rules'])} rules "
          f"(strong={sum(1 for r in doc['rules'] if 'strong' in r['tags'] and r['category']=='scanner')}, "
          f"oob={sum(1 for r in doc['rules'] if r['category']=='oob')}, "
          f"weak={sum(1 for r in doc['rules'] if 'weak' in r['tags'])}, "
          f"behavior={sum(1 for r in doc['rules'] if r['category']=='behavior')})")


if __name__ == "__main__":
    main()
