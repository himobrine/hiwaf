#!/usr/bin/env python3
"""Current WAF issues probe (2026-12-10 snapshot).

Covers only the issues that are still open:
  1. URL bare quote / quote+whitespace -> MySQL error disclosure
  2. Referer UNION payloads reach Less-19
  3. Benign Cookie values are inconsistently blocked
  4. Verdict consistency (3 runs per case)

Outputs: report/current_issues_evidence.txt / .json
"""
import json
import urllib.error
import urllib.request

BASE = "http://192.168.140.172"
OUT_TXT = "/root/Desktop/baji/report/current_issues_evidence.txt"
OUT_JSON = "/root/Desktop/baji/report/current_issues_evidence.json"
REPEAT = 3
UA = "curl/8.22.0"

LOGIN = dict(method="POST", path="/sql/sql/Less-19/",
             data="uname=Dumb&passwd=Dumb&submit=Submit")

CASES = [
    ("URL", "benign", dict(query="id=1")),
    ("URL", "quote", dict(query="id=1%27")),
    ("URL", "quote_space", dict(query="id=1%27%20")),
    ("URL", "quote_newline", dict(query="id=1%27%0a")),

    ("Cookie", "no_cookie", dict(path="/sql/sql/Less-20/")),
    ("Cookie", "uname_1", dict(path="/sql/sql/Less-20/", headers={"Cookie": "uname=1"})),
    ("Cookie", "uname_Dumb", dict(path="/sql/sql/Less-20/", headers={"Cookie": "uname=Dumb"})),
    ("Cookie", "x_1", dict(path="/sql/sql/Less-20/", headers={"Cookie": "x=1"})),
    ("Cookie", "foo_bar", dict(path="/sql/sql/Less-20/", headers={"Cookie": "foo=bar"})),
    ("Cookie", "foo_abcd", dict(path="/sql/sql/Less-20/", headers={"Cookie": "foo=abcd"})),
    ("Cookie", "phpsessid", dict(path="/sql/sql/Less-20/", headers={"Cookie": "PHPSESSID=abc123"})),

    ("Referer", "union_select", dict(**LOGIN, headers={"Referer": "http://x/1' union select 1-- -"})),
    ("Referer", "union_all", dict(**LOGIN, headers={"Referer": "http://x/1' union all select 1-- -"})),
    ("Referer", "union_comment", dict(**LOGIN, headers={"Referer": "http://x/1' union/**/select 1-- -"})),
    ("Referer", "union_upper", dict(**LOGIN, headers={"Referer": "http://x/1' UNION SELECT 1-- -"})),
    ("Referer", "or_control", dict(**LOGIN, headers={"Referer": "http://x/1' or 1=1-- -"})),

    ("XFF", "classic", dict(query="id=1", headers={"X-Forwarded-For": "1' or 1=1-- -"})),
]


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


def main():
    rows, lines = [], ["# Current WAF issues", ""]
    for group, name, kw in CASES:
        states = []
        for _ in range(REPEAT):
            st, body = do(**kw)
            states.append(state_of(body, st))
        consistent = len(set(states)) == 1
        rows.append({"group": group, "case": name, "states": states,
                     "consistent": consistent})
        line = f"{group:8} {name:14} {states[0]:12} " + ("stable" if consistent else f"FLAKY {states}")
        print(line)
        lines.append(line)
    with open(OUT_TXT, "w") as fh:
        fh.write("\n".join(lines) + "\n")
    with open(OUT_JSON, "w") as fh:
        json.dump(rows, fh, indent=2)
    print("\nwritten:", OUT_TXT)


if __name__ == "__main__":
    main()