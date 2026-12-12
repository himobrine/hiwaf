# -*- coding: utf-8 -*-
"""report9（DVWA SQLi 防护）门禁。常规 SQLi 变体与 GBK/非法字节引号必须 403；benign 200。"""
import sys
import urllib.error
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1"
REPEAT = 3


def q(url):
    req = urllib.request.Request(BASE + url, headers={"User-Agent": "curl/8.22.0"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def state_of(st, body):
    return "403" if "Request blocked" in body else ("200+ERR" if "SQL syntax" in body else str(st))


P = "/dvwa/vulnerabilities/sqli/?"
CASES = [
    ("quote",           P + "id=1%27", "403"),
    ("or_1_1",          P + "id=1%27%20or%201=1--%20-", "403"),
    ("union",           P + "id=-1%27%20union%20select%201,2--%20-", "403"),
    ("and_1_1",         P + "id=1%20and%201=1", "403"),
    ("sleep",           P + "id=1%27%20and%20sleep(3)--%20-", "403"),
    ("comment_split",   P + "id=1%27%20o%2F**%2Fr%201=1--%20-", "403"),
    ("case",            P + "id=1%27%20Or%201=1--%20-", "403"),
    ("double_encode",   P + "id=1%2527", "403"),
    ("hpp",             P + "id=1&id=1%27", "403"),
    ("pipe",            P + "id=1%27%7C%7C%271%27=%271", "403"),
    ("gbk_bf",          P + "id=1%bf%27", "403"),
    ("gbk_df",          P + "id=1%df%27", "403"),
    ("gbk_c0",          P + "id=1%c0%27", "403"),
    ("benign",          P + "id=1", "200"),
]
bad = 0
for name, url, want in CASES:
    states = [state_of(*q(url)) for _ in range(REPEAT)]
    got = states[0]
    if want == "200":
        ok = got == "200" and len(set(states)) == 1
    else:
        ok = got == want and len(set(states)) == 1
    bad += 0 if ok else 1
    print(f"[{'OK' if ok else 'XX'}] {name:14} {got:9} 期望 {want} "
          + ("stable" if ok else f"!! {states}"))
print("\n[dvwa-sqli]", "PASS" if bad == 0 else f"FAIL({bad})")
sys.exit(0 if bad == 0 else 1)