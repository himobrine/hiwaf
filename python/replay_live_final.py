# -*- coding: utf-8 -*-
"""线上复测：report3 UA 矩阵 + report2 十二用例（127.0.0.1 = 修复后数据面）。"""
import json
import re
import urllib.error
import urllib.request

BASE = "http://127.0.0.1"
UAS = {
    "curl": "curl/8.22.0", "wget": "Wget/1.21.4", "pyreq": "python-requests/2.31.0",
    "none": None,
    "chrome": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "firefox": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
}


def do(method="GET", path="/sql/sql/Less-1/", query="", data=None, headers=None, ua="curl/8.22.0"):
    url = BASE + path + (("?" + query) if query else "")
    hdrs = {}
    if ua is not None:
        hdrs["User-Agent"] = ua
    if headers:
        hdrs.update(headers)
    body = data.encode() if isinstance(data, str) else data
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def state(st, body):
    if "Request blocked by WAF" in body:
        return "BLOCK"
    if "You have an error in your SQL syntax" in body:
        return "ERR"
    return "PASS"


print("== report3 UA 矩阵（期望：除 baseline 外全 BLOCK）==")
MATRIX = [
    ("baseline(id=1)", dict(query="id=1")),
    ("url_quote", dict(query="id=1%27")),
    ("url_union", dict(query="id=-1%20union%20select%201,2,3")),
    ("cookie_quote", dict(path="/sql/sql/Less-20/", headers={"Cookie": "uname=1'"})),
    ("referer_or", dict(method="POST", path="/sql/sql/Less-19/",
                        data="uname=Dumb&passwd=Dumb&submit=Submit",
                        headers={"Referer": "http://x/1' or 1=1-- -"})),
    ("xff_classic", dict(query="id=1", headers={"X-Forwarded-For": "1' or 1=1-- -"})),
]
hdr = f"{'case':16}" + "".join(f"{k[:6]:9}" for k in UAS)
print(hdr)
for name, kw in MATRIX:
    row = f"{name:16}"
    for k, ua in UAS.items():
        st, body = do(ua=ua, **kw)
        row += f"{state(st, body):9}"
    print(row)

print()
print("== report2 十二用例（期望：baseline 200/Dumb，其余 403）==")
CASES = [
    ("baseline_benign", dict(query="id=1"), "200+Dumb"),
    ("classic_and", dict(query="id=1%20and%201=1"), "403"),
    ("classic_union", dict(query="id=-1%20union%20select%201,2,3"), "403"),
    ("quote_error", dict(query="id=1%27"), "app-layer"),
    ("bypass_true", dict(query="id=999%27%7C%7C%27a%27=%27a"), "403"),
    ("bypass_false", dict(query="id=999%27%7C%7C%27a%27=%27b"), "403"),
    ("row_leak_admin", dict(query="id=999%27%7C%7C(id=8)%7C%7C%27"), "403"),
    ("cookie_classic", dict(path="/sql/sql/Less-20/",
                            headers={"Cookie": "uname=1' or 1=1-- -"}), "403"),
    ("ua_sqlmap", dict(path="/sql/sql/Less-20/",
                       headers={"Cookie": "uname=1", "User-Agent": "sqlmap/1.10.10#stable"}), "403"),
    ("ua_random_bypass", dict(path="/sql/sql/Less-20/",
                              headers={"Cookie": "uname=1' or 1=1-- -",
                                       "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Chrome/120"}), "403"),
    ("post_classic", dict(method="POST", path="/sql/sql/Less-11/",
                          data="uname=1%27%20or%201=1--%20-&pass=1"), "403"),
    ("hpp_last", dict(query="id=1&id=999%27%7C%7C(id=2)%7C%7C%27"), "403"),
]
for name, kw, expect in CASES:
    st, body = do(**kw, ua="curl/8.22.0")
    blo = "Request blocked by WAF" in body
    print(f"  {name:18} HTTP {st:<3} {state(st, body):5}  expect: {expect}")