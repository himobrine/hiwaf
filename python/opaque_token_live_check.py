# -*- coding: utf-8 -*-
"""v6 opaque-token 线上复核：正常 token 不误拦 + token+攻击仍拦截。"""
from __future__ import annotations

import argparse
import re
import sys

import requests

TOK = "38581812b435834ebf84ebcc2c6424d6"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk"


def blocked(r: requests.Response) -> bool:
    return r.status_code == 403 or "Request blocked by WAF" in r.text


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", default="password")
    args = ap.parse_args()
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        pass
    base = args.base.rstrip("/")
    s = requests.Session()
    s.headers["User-Agent"] = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                               "AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36")
    r = s.get(base + "/dvwa/login.php", timeout=15)
    m = re.search(r"name='user_token' value='([a-f0-9]+)'", r.text)
    if m:
        s.post(base + "/dvwa/login.php",
               data={"username": args.user, "password": args.password,
                     "Login": "Login", "user_token": m.group(1)}, timeout=15)
    host = base.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
    s.cookies.set("security", "low", domain=host, path="/")

    cases = [
        # 正常 token
        ("dvwa_get_token", lambda: s.get(
            base + "/dvwa/vulnerabilities/javascript/",
            params={"phrase": "success", "token": TOK, "send": "Submit"}, timeout=15), False),
        ("dvwa_post_token", lambda: s.post(
            base + "/dvwa/vulnerabilities/javascript/",
            data={"phrase": "success", "token": TOK, "send": "Submit"}, timeout=15), False),
        ("generic_hash", lambda: s.get(
            base + "/app/verify", params={"hash": TOK}, timeout=15), False),
        ("generic_uuid_state", lambda: s.get(
            base + "/auth/callback",
            params={"code": "SGVsbG8gV29ybGQh", "state": "550e8400-e29b-41d4-a716-446655440000"},
            timeout=15), False),
        ("header_jwt", lambda: s.get(
            base + "/api/v2/orders", headers={"Authorization": "Bearer " + JWT}, timeout=15), False),
        # token + 攻击
        ("tok_sqli", lambda: s.get(
            base + "/dvwa/vulnerabilities/sqli/",
            params={"id": "1' OR 1=1--", "token": TOK}, timeout=15), True),
        ("tok_xss", lambda: s.get(
            base + "/dvwa/vulnerabilities/xss_r/",
            params={"name": "<script>alert(1)</script>", "token": TOK}, timeout=15), True),
        ("tok_cookie_cmd", lambda: s.get(
            base + "/dvwa/vulnerabilities/javascript/",
            params={"token": TOK}, headers={"Cookie": "x=; whoami"}, timeout=15), True),
        ("tok_header_trav", lambda: s.get(
            base + "/dvwa/vulnerabilities/javascript/",
            params={"token": TOK}, headers={"X-Forwarded-For": "../../etc/passwd"}, timeout=15), True),
        # 回归
        ("report11_ontoggle", lambda: s.get(
            base + "/dvwa/vulnerabilities/xss_r/",
            params={"name": "<details open ontoggle=document.title=1>"}, timeout=15), True),
        ("report12_csp_include", lambda: s.post(
            base + "/dvwa/vulnerabilities/csp/",
            data={"include": base + "/dvwa/hackable/uploads/csp_payload.js"},
            allow_redirects=False, timeout=15), True),
    ]
    bad = 0
    for name, fn, want in cases:
        r = fn()
        got = blocked(r)
        ok = got == want
        bad += 0 if ok else 1
        print(f"  [{'OK' if ok else 'XX'}] {name:24} HTTP {r.status_code:3} "
              f"blocked={got!s:5} want={want!s:5}")
    print(f"[v6-live] {'PASS' if bad == 0 else f'FAIL({bad})'}")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())