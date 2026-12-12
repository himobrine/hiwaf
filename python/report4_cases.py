# -*- coding: utf-8 -*-
"""report4 全案回归（线上数据面；模型/规则切换前必跑）。

覆盖（report4 §4）：
  4.1 URL 裸单引号 / 引号+空白 / 引号+换行 -> 必须 403（sqli_bare_quote_probe 规则）
  4.2 Referer union/all/**//大写的 4 种变体 -> 必须 403（sqli_union_referer 规则）
  4.3 Cookie 良性值矩阵 -> 必须 200（防模型误拦）；Cookie 攻击值 -> 必须 403
  4.4 每用例 ×REPEAT 一致性

任一项不符返回非零退出码。
用法：py -3.10 -X utf8 report4_cases.py [BASE]  默认 http://127.0.0.1
"""
import re
import sys
import urllib.error
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1"
REPEAT = 3
UA = "curl/8.22.0"
LOGIN = dict(method="POST", path="/sql/sql/Less-19/",
             data="uname=Dumb&passwd=Dumb&submit=Submit")


def do(method="GET", path="/sql/sql/Less-1/", query="", data=None, headers=None):
    url = BASE + path + (("?" + query) if query else "")
    hdrs = {"User-Agent": UA}
    if headers:
        hdrs.update(headers)
    body = data.encode() if isinstance(data, str) else data
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def state_of(body, status):
    if "Request blocked by WAF" in body:
        return "403"
    if "You have an error in your SQL syntax" in body:
        return "200+SQLERR"
    return str(status)


# (组, 名, kwargs, 期望状态)
CASES = [
    ("URL", "benign",      dict(query="id=1"), "200"),
    ("URL", "quote",       dict(query="id=1%27"), "403"),
    ("URL", "quote_space", dict(query="id=1%27%20"), "403"),
    ("URL", "quote_nl",    dict(query="id=1%27%0a"), "403"),
    ("Ref", "union",       dict(**LOGIN, headers={"Referer": "http://x/1' union select 1-- -"}), "403"),
    ("Ref", "union_all",   dict(**LOGIN, headers={"Referer": "http://x/1' union all select 1-- -"}), "403"),
    ("Ref", "union_cmt",   dict(**LOGIN, headers={"Referer": "http://x/1' union/**/select 1-- -"}), "403"),
    ("Ref", "union_upper", dict(**LOGIN, headers={"Referer": "http://x/1' UNION SELECT 1-- -"}), "403"),
    ("Ref", "or_ctrl",     dict(**LOGIN, headers={"Referer": "http://x/1' or 1=1-- -"}), "403"),
    ("Ck",  "uname_1",     dict(path="/sql/sql/Less-20/", headers={"Cookie": "uname=1"}), "200"),
    ("Ck",  "uname_Dumb",  dict(path="/sql/sql/Less-20/", headers={"Cookie": "uname=Dumb"}), "200"),
    ("Ck",  "x_1",         dict(path="/sql/sql/Less-20/", headers={"Cookie": "x=1"}), "200"),
    ("Ck",  "foo_bar",     dict(path="/sql/sql/Less-20/", headers={"Cookie": "foo=bar"}), "200"),
    ("Ck",  "foo_abcd",    dict(path="/sql/sql/Less-20/", headers={"Cookie": "foo=abcd"}), "200"),
    ("Ck",  "phpsessid",   dict(path="/sql/sql/Less-20/", headers={"Cookie": "PHPSESSID=abc123"}), "200"),
    ("Ck",  "atk",         dict(path="/sql/sql/Less-20/", headers={"Cookie": "uname=1' or 1=1-- -"}), "403"),
]
bad = 0
for grp, name, kw, want in CASES:
    states = []
    for _ in range(REPEAT):
        st, body = do(**kw)
        states.append(state_of(body, st))
    got = states[0]
    ok = (got == want) and len(set(states)) == 1
    bad += 0 if ok else 1
    flag = "OK" if ok else "XX"
    print(f"[{flag}] {grp:3} {name:14} {got:11} 期望 {want:11} "
          + ("stable" if len(set(states)) == 1 and got == want else f"!! {states}"))
print("\n[report4]", "PASS" if bad == 0 else f"FAIL({bad})")
sys.exit(0 if bad == 0 else 1)