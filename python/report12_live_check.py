# -*- coding: utf-8 -*-
"""report12 线上复核：经 WAF 复现 CSP 同源上传脚本链，并确认合法请求不误伤。

默认目标 `http://127.0.0.1`（WAF 监听 80，上游 DVWA 在 8080）。
可用 `--base` 指向其它入口；`--user/--password` 登录 DVWA。

用法：
    py -3.10 report12_live_check.py
    py -3.10 report12_live_check.py --base http://192.168.123.172
"""
from __future__ import annotations

import argparse
import re
import sys

import requests


def blocked(r: requests.Response) -> bool:
    return r.status_code == 403 or "Request blocked by WAF" in r.text


def main() -> int:
    ap = argparse.ArgumentParser(description="report12 live check through WAF")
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
        ("csp_page_baseline", lambda: s.get(base + "/dvwa/vulnerabilities/csp/", timeout=15), False),
        ("upload_js", lambda: s.post(
            base + "/dvwa/vulnerabilities/upload/",
            files={"uploaded": ("csp_payload.js", b"document.title='CSP_XSS_OK';",
                                "application/javascript")},
            data={"Upload": "Upload"}, timeout=15), True),
        ("include_same_origin_js", lambda: s.post(
            base + "/dvwa/vulnerabilities/csp/",
            data={"include": base + "/dvwa/hackable/uploads/csp_payload.js"},
            allow_redirects=False, timeout=15), True),
        ("get_uploaded_js", lambda: s.get(
            base + "/dvwa/hackable/uploads/csp_payload.js",
            allow_redirects=False, timeout=15), True),
        ("include_cdn_jsdelivr", lambda: s.post(
            base + "/dvwa/vulnerabilities/csp/",
            data={"include": "https://cdn.jsdelivr.net/gh/digininja/csp_bypass/alert.js"},
            allow_redirects=False, timeout=15), False),
        ("static_js", lambda: s.get(base + "/dvwa/dvwa/js/dvwaPage.js", timeout=15), False),
        ("upload_benign_jpg", lambda: s.post(
            base + "/dvwa/vulnerabilities/upload/",
            files={"uploaded": ("photo.jpg", b"\xff\xd8\xff\xe0JFIF", "image/jpeg")},
            data={"Upload": "Upload"}, timeout=15), False),
        ("report11_ontoggle", lambda: s.get(
            base + "/dvwa/vulnerabilities/xss_r/",
            params={"name": "<details open ontoggle=document.title=1>"}, timeout=15), True),
    ]

    bad = 0
    for name, fn, want in cases:
        r = fn()
        got = blocked(r)
        ok = got == want
        bad += 0 if ok else 1
        print(f"  [{'OK' if ok else 'XX'}] {name:26} HTTP {r.status_code:3} "
              f"blocked={got!s:5} want={want!s:5}")
    print(f"[report12-live] {'PASS' if bad == 0 else f'FAIL({bad})'}")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())