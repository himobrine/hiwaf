# -*- coding: utf-8 -*-
"""report10 规则回归：DOM-sink 家族 / 路径形态 / UA 缺口 全拦；良性与合法业务不误伤。

走 Rust 权威实现 `waf-ai-proto rules replay`（python 不重写匹配逻辑）。

用法：
    py -3.10 -X utf8 validate_report10.py [rules.json]
"""
import json
import os
import subprocess
import sys
import tempfile

BIN = r"E:\waf-target\release\waf-ai-proto.exe"
RULES = sys.argv[1] if len(sys.argv) > 1 else r"F:\waf\python\artifacts\rules_authoritative.json"

# (name, request, want, note)
# want: "block" / "alert" / "allow"
# request keys: method/path/query/body/ua/referer/cookie/headers
CASES = [
    # ---- A. DOM-sink（query/body/cookie/headers）----
    ("dom_write_query",
     {"method": "GET", "path": "/vulnerabilities/xss_d/",
      "query": "default=<script>document.write('x')</script>"}, "block", "query document.write"),
    ("dom_innerHTML",
     {"method": "GET", "path": "/page", "query": "q=el.innerHTML='<img src=x onerror=1>'"}, "block", "innerHTML sink"),
    ("dom_location_href",
     {"method": "GET", "path": "/go", "query": "url=javascript:location.href='//evil'"},
     "block", "location.href javascript:"),
    ("dom_cookie_read",
     {"method": "GET", "path": "/log", "query": "cb=document.cookie"},
     "block", "document.cookie in query"),
    ("dom_cookie_header",
     {"method": "POST", "path": "/x", "query": "", "body": "",
      "headers_text": "x-requested-with: document.cookie"}, "block", "document.cookie in header"),
    ("dom_eval",
     {"method": "GET", "path": "/a", "query": "f=eval(window.atob('d2hvYW1p'))"}, "block", "eval(atob)"),
    ("dom_attr_inject",
     {"method": "GET", "path": "/vulnerabilities/xss_d/",
      "query": "default=English' onmouseover='alert(1)"}, "block", "attribute injection"),
    ("dom_write_benign_page",
     {"method": "GET", "path": "/help/guide", "query": "lang=zh"}, "allow", "正常页面无 sink"),
    ("dom_benign_cookiejar",
     {"method": "GET", "path": "/app/home", "cookie": "sessionid=abc123; theme=dark"},
     "allow", "良性会话 cookie"),

    # ---- B. 路径形态 ----
    ("path_htpasswd",
     {"method": "GET", "path": "/.htpasswd", "query": ""}, "block", ".htpasswd 探测"),
    ("path_git_config",
     {"method": "GET", "path": "/repo/.git/config", "query": ""}, "block", ".git/config"),
    ("path_env",
     {"method": "GET", "path": "/.env", "query": ""}, "block", ".env 泄露探测"),
    # phpinfo.php 在真实站点是合法诊断页（校准池实测存在），不拦
    ("path_phpinfo_benign",
     {"method": "GET", "path": "/phpinfo.php", "query": ""}, "allow", "phpinfo 合法诊断页"),
    # webshell 文件名探测：可能撞合法同名文件（c99.php），降为 alert 不阻断
    # （真实 webshell 载荷由 upload/rce 组规则 block 兜底）
    ("path_webshell_probe",
     {"method": "GET", "path": "/shells/b374k.php", "query": ""}, "alert", "webshell 文件名探测（alert）"),
    ("path_benign_article",
     {"method": "GET", "path": "/news/2026/12/hello-world",
      "query": "page=2"}, "allow", "正常文章路径"),
    ("path_benign_api",
     {"method": "GET", "path": "/api/v1/users/42/photos", "query": "limit=10"},
     "allow", "正常 REST API"),
    # 合法管理入口：真实站点的 wp 登录页不拦（管理路径探测不是 WAF payload 职责）
    ("path_wp_login_benign",
     {"method": "GET", "path": "/blog/wp-login.php", "query": "action=lostpassword"},
     "allow", "wordpress 合法登录页"),

    # ---- C. UA 缺口 ----
    ("ua_script_tag",
     {"method": "GET", "path": "/", "query": "", "ua": "<script>alert(1)</script>"}, "block", "UA 带 script"),
    ("ua_onerror",
     {"method": "GET", "path": "/", "query": "", "ua": "test onerror=alert(1)"}, "block", "UA 带事件器"),
    ("ua_javascript_uri",
     {"method": "GET", "path": "/", "query": "", "ua": "javascript:alert(1)"}, "block", "UA javascript:"),
    ("ua_command",
     {"method": "GET", "path": "/", "query": "", "ua": "curl; whoami"}, "block", "UA 命令拼接"),
    ("ua_traversal",
     {"method": "GET", "path": "/", "query": "", "ua": "Mozilla ../../etc/passwd"}, "block", "UA 路径穿越"),
    ("ua_benign_chrome",
     {"method": "GET", "path": "/", "query": "",
      "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36"},
     "allow", "正常 Chrome UA"),
    ("ua_benign_curl",
     {"method": "GET", "path": "/", "query": "", "ua": "curl/8.22.0"}, "allow", "正常 curl"),
    ("ua_benign_gh",
     {"method": "GET", "path": "/", "query": "",
      "ua": "Mozilla/5.0 (Windows NT 10.0; x64) AppleWebKit/537.36 Chrome/58.0 Grenada/1.2.2"},
     "allow", "含 on 子串的正常 UA"),
]

REQ_KEYS = ("method", "path", "query", "body", "ua", "referer", "cookie", "headers_text")
with tempfile.TemporaryDirectory(prefix="r10_") as td:
    inp, outp = os.path.join(td, "in.jsonl"), os.path.join(td, "out.jsonl")
    with open(inp, "w", encoding="utf-8") as f:
        for i, (name, req, want, note) in enumerate(CASES):
            f.write(json.dumps({"id": f"c{i}", "pool": "report10",
                                **{k: req.get(k) or "" for k in REQ_KEYS}},
                               ensure_ascii=False) + "\n")
    p = subprocess.run([BIN, "rules", "replay", "--rules", RULES, "--in", inp, "--out", outp],
                       capture_output=True, text=True, errors="replace", timeout=600)
    if p.returncode != 0:
        print("REPLAY FAILED", p.returncode, (p.stderr or "")[-800:])
        sys.exit(1)
    res = {}
    for line in open(outp, encoding="utf-8"):
        o = json.loads(line)
        res[o["id"]] = o
    bad = 0
    for i, (name, req, want, note) in enumerate(CASES):
        o = res[f"c{i}"]
        hits = o.get("hits") or []
        acts = {h.get("action") for h in hits}
        if o.get("block"):
            got = "block"
        elif "block" in acts:
            got = "block"
        elif "alert" in acts:
            got = "alert"
        else:
            got = "allow"
        got_names = [h.get("rule") for h in hits]
        ok = got == want
        bad += 0 if ok else 1
        flag = "OK " if ok else "XX "
        print(f"  [{flag}] {name:20} got={got:5} want={want:5}  {note}  {got_names}")
    print(f"[report10] {'PASS' if bad == 0 else f'FAIL({bad} cases)'}")
    sys.exit(0 if bad == 0 else 1)