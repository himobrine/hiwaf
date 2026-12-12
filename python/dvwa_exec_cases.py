# -*- coding: utf-8 -*-
"""report5（DVWA cmd-inject）线上回归门禁。

不再依赖真实 DVWA 登录/靶场，直接按 WAF 判定语义发请求：
  * ip=127.0.0.1                       -> 200（放行）
  * ip 拼接 &whoami 等命令分隔符        -> 403（拦截）
每条 ×3 次必须一致；POST/GET、编码(%26)、有/无空格都要覆盖。
用法：py -3.10 -X utf8 dvwa_exec_cases.py [BASE]
"""
import sys
import urllib.error
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1"
REPEAT = 3
UA = "curl/8.22.0"


def post(path, form_kw):
    body = "&".join(f"{k}={v}" for k, v in form_kw.items()).encode()
    req = urllib.request.Request(BASE + path, data=body,
                                 headers={"Content-Type": "application/x-www-form-urlencoded",
                                          "User-Agent": UA},
                                 method="POST")
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def get(path):
    req = urllib.request.Request(BASE + path, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def state_of(body, status):
    if "Request blocked" in body:
        return "403"
    return str(status)


CASES = [
    ("benign_ip",      "/dvwa/vulnerabilities/exec/", {"ip": "127.0.0.1", "Submit": "Submit"}, "ALLOW"),
    ("amp_whoami",     "/dvwa/vulnerabilities/exec/", {"ip": "127.0.0.1&whoami", "Submit": "Submit"}, "403"),
    ("amp_ipconfig",   "/dvwa/vulnerabilities/exec/", {"ip": "127.0.0.1&ipconfig", "Submit": "Submit"}, "403"),
    ("amp_net_user",   "/dvwa/vulnerabilities/exec/", {"ip": "127.0.0.1&net user", "Submit": "Submit"}, "403"),
    ("amp_echo_space", "/dvwa/vulnerabilities/exec/", {"ip": "127.0.0.1 & echo PWNED", "Submit": "Submit"}, "403"),
    ("semi_whoami",    "/dvwa/vulnerabilities/exec/", {"ip": "127.0.0.1;whoami", "Submit": "Submit"}, "403"),
    ("pipe_whoami",    "/dvwa/vulnerabilities/exec/", {"ip": "127.0.0.1|whoami", "Submit": "Submit"}, "403"),
    ("dblamp_whoami",  "/dvwa/vulnerabilities/exec/", {"ip": "127.0.0.1&&whoami", "Submit": "Submit"}, "403"),
    ("amp_enc_whoami", "/dvwa/vulnerabilities/exec/", {"ip": "127.0.0.1%26whoami", "Submit": "Submit"}, "403"),
    ("get_amp_whoami", "/dvwa/vulnerabilities/exec/?ip=127.0.0.1%26whoami&Submit", None, "403"),
]

def expect_ok(got, want):
    # 本地上游非 DVWA：ALLOW=非 403（200 或 404 皆属放行）；攻击必须 403
    if want == "ALLOW":
        return got != "403"
    return got == want

bad = 0
for name, path, form, want in CASES:
    states = []
    for _ in range(REPEAT):
        st, body = (get(path) if form is None else post(path, form))
        states.append(state_of(body, st))
    got = states[0]
    ok = expect_ok(got, want) and len(set(states)) == 1
    bad += 0 if ok else 1
    print(f"[{'OK' if ok else 'XX'}] {name:18} {got:5} 期望 {want:5} "
          + ("stable" if len(set(states)) == 1 and ok else f"!! {states}"))
print("\n[dvwa-exec]", "PASS" if bad == 0 else f"FAIL({bad})")
sys.exit(0 if bad == 0 else 1)