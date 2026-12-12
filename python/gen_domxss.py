# -*- coding: utf-8 -*-
"""report10 修复：生成 v4 特征（I 组 DOM-sink + J 组路径形态）的训练/留出语料。

输出到 traindata/domxss_v4/：
  attack_train.jsonl    label=1（进训练）
  benign_train.jsonl    label=0（进训练）
  eval_attack.jsonl     label=1（独立留出，绝不进训练）
  eval_benign.jsonl     label=0（独立留出）

设计：
  * 攻击只覆盖 **服务器可见** 的 DOM XSS 投递面（query/body/cookie/headers 里的
    DOM-sink 载荷）与路径形态攻击（敏感后缀/反斜杠穿越/探测路径）。真·fragment
    投递不跨网络层，由响应侧 CSP/Cookie 硬化兜底（features.py 里 dom_frag_marker
    只覆盖编码 fragment + 代码段的可见投递）。
  * 良性刻意包含「正常代码里合法使用 DOM API」的串（document.write 渲染、location
    跳转、innerHTML 提示），把 I 组的误报压到最低；路径也用与攻击同池的正常
    API/文章路径，避免「路径=攻击」混淆。
"""
from __future__ import annotations

import json
import os
import random

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "traindata", "domxss_v4")
os.makedirs(OUT, exist_ok=True)

# ---------------- 攻击模板（label=1） ----------------
DOM_ATK_QUERY = [
    # I 组：写 sink / 读 sink / cookie / eval / URI / 属性注入 / fragment 编码
    "q=document.write('<img src=x onerror=alert(1)>')",
    "q=el.innerHTML='<span onclick=steal()>x</span>'",
    "page=document.writeln(location.href)",
    "u=window.location.href='//evil.example/fish'",
    "cb=document.cookie",
    "cb=document.cookie.split(';')[0]",
    "f=eval(window.atob('ZG9jdW1lbnQuY29va2ll'))",
    "f=new Function('return document.cookie')()",
    "src=javascript:document.write('<script>s=1</scr'+'ipt>')",
    "url=javascript:location.replace('//evil')",
    "x=data:text/html,<script>alert(1)</script>",
    "default=English' onmouseover='alert(1)' style='x",
    "default=a\" autofocus onfocus=\"alert(1)",
    "go=1%23<svg onload=alert(1)>",          # 编码 fragment + 代码
    "next=%23document.body.innerHTML='pwned'",
    "a=1&v=document.querySelector('#x').innerHTML='<b>y</b>'",
]
DOM_ATK_BODY = [
    "search=document.write(location.hash)",
    "data=document.cookie+location.search",
    "url=javascript:eval('document.title')",
    "field=el.outerHTML=document.cookie",
]
DOM_ATK_HEADER = [
    "document.cookie", "location.href=javascript:alert(1)",
    "eval(atob('YWxlcnQoMSk='))", "el.innerHTML='<svg onload=alert(1)>'",
]
PATH_ATK = [
    # J 组：敏感后缀 / 反斜杠穿越 / 探测路径
    "/.env", "/.htpasswd", "/.git/config", "/.git/HEAD", "/phpinfo.php",
    "/wp-login.php", "/xmlrpc.php", "/.svn/entries", "/web.config",
    "/shells/b374k.php", "/shells/c99.php?id=1", "/uploads/r57.php",
    r"/\phpStudy/PHPTutorial/WWW/index.php", r"/\windows/system32/cmd.exe",
    "/backup/db.sql", "/app/source.tar.gz", "/config.php.bak",
    "/data/app.zip?id=1", "/news/index.php.old",
]
PATH_ATK_QS = ["", "id=1", "page=2&lang=en", "d=2026-12-12"]

UA_POOL = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "curl/8.22.0", "python-requests/2.31.0", "Wget/1.21.4",
    "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 Chrome/119.0 Mobile",
]
COOKIE_BENIGN = [
    "sessionid=abc12345; csrftoken=xxxxx; theme=dark",
    "PHPSESSID=deadbeef0123; lang=zh-CN",
    "sid=xyz789; pref=zh; utm_source=news",
]

NORMAL_PATHS = [
    "/", "/index.php", "/home", "/about", "/news/2026/12/12/hello-world",
    "/api/v1/users/42/photos", "/api/v2/items?limit=10", "/search?q=waf",
    "/product/12345", "/order/98765/status", "/list?page=2", "/blog/hello",
    "/help/guide", "/download/file.pdf", "/assets/app.js",
    "/docker-registry/v2/_catalog?n=100",
]


def _row(method, path, query="", body="", cookie="", headers="", label=None, source="report10-dom"):
    # label 约定（与 LABEL_NAMES 一致）：0=normal 1=sqli 2=xss 3=cmdi 4=traversal
    if label is None:
        label = 2 if source.startswith("report10-path") else 2  # DOM XSS / 路径探测都归 XSS 类
    return {"method": method, "path": path, "query": query, "body": body,
            "cookie": cookie, "ua": UA_POOL[random.randrange(len(UA_POOL))],
            "referer": ("https://example.com/" if random.random() < 0.7 else ""),
            "headers": headers, "label": label, "source": source}


def attack_train():
    rows = []
    for q in DOM_ATK_QUERY:
        rows.append(_row("GET", "/app", q))
        rows.append(_row("GET", "/vulnerabilities/xss_d/", q))
    for b in DOM_ATK_BODY:
        rows.append(_row("POST", "/app", "", b))
        rows.append(_row("POST", "/page", "", b))
    for h in DOM_ATK_HEADER:
        rows.append(_row("POST", "/api/echo", "", "x=1", headers=f"x-custom: {h}"))
    for i, p in enumerate(PATH_ATK):
        rows.append(_row("GET", p, PATH_ATK_QS[i % len(PATH_ATK_QS)]))
    return rows


def benign_train():
    rows = []
    # 正常代码里合法使用 DOM API（写进参数/文本，不是注入）
    dom_ok = [
        "q=document.write('可访问性小部件已加载')",
        "js=document.write(advertisementSnippet())",
        "next=location.hash.substring(1)",          # SPA 路由读 hash
        "tab=location.hash==='#about'&&'selected'",
        "ctx=window.location.origin",               # 读 origin，非注入
        "msg=el.innerHTML||'暂无内容'",
        "status=document.readyState",
        "t=document.title"
    ]
    for q in dom_ok:
        rows.append(_row("GET", "/app/main", q, label=0, source="report10-dom-benign"))
        rows.append(_row("GET", "/static/js/app.js", q, label=0, source="report10-dom-benign"))
    # 正常路径 + 正常查询（路径与攻击探测同池的"正常侧"）
    for p in NORMAL_PATHS:
        rows.append(_row("GET", p, label=0, source="report10-dom-benign"))
        rows.append(_row("GET", p, "q=hello&page=1", label=0, source="report10-dom-benign"))
    # 带良性 Cookie 的正常请求
    for c in COOKIE_BENIGN:
        rows.append(_row("GET", "/app/home", "nav=1", cookie=c, label=0,
                         source="report10-dom-benign"))
    # 数字型路径（path_digit_run 不该误伤正常新 ID / 时间戳）
    for p in ("/order/20261212000001/status", "/job/90348579012", "/logs/2026121208/app.log"):
        rows.append(_row("GET", p, label=0, source="report10-path-benign"))
    return rows


# ---------------- 独立留出（评估；模板形状与训练区分） ----------------
def eval_attack():
    rows = [
        _row("GET", "/app", "q=document.write('<script>s=2</script>')", source="report10-dom-eval"),
        _row("GET", "/page", "cbv=document.cookie+';'+location.href", source="report10-dom-eval"),
        _row("GET", "/go", "u=javascript:location.assign('/api/steal?c='+document.cookie)",
             source="report10-dom-eval"),
        _row("POST", "/vuln", "", "x=document.getElementById('a').innerHTML='<svg onload=pwn()>'",
             source="report10-dom-eval"),
        _row("POST", "/api", "", "y=eval('alert(1)')", source="report10-dom-eval"),
        _row("GET", "/synergy/.git/config", source="report10-path-eval"),
        _row("GET", "/admin/.env", source="report10-path-eval"),
        _row("GET", r"/\phpStudy/PHPTutorial/WWW/login.php", source="report10-path-eval"),
        _row("GET", "/uploads/x.php.bak", source="report10-path-eval"),
        _row("GET", "/wiki", "page=1%23<iframe src=//evil>", source="report10-dom-eval"),
        _row("POST", "/x", "", "a=b", cookie="k=document.cookie", source="report10-dom-eval"),
        _row("GET", "/probe", "q=' onfocus='s=/css/shell.asp", source="report10-dom-eval"),
    ]
    return rows


def eval_benign():
    rows = [
        _row("GET", "/app/main", "q=document.write('footer 已加载')", label=0,
             source="report10-dom-eval-ben"),
        _row("GET", "/router", "tab=location.hash.replace('#/', '/')", label=0,
             source="report10-dom-eval-ben"),
        _row("GET", "/post/2026/12/12", "page=2", label=0, source="report10-path-eval-ben"),
        _row("GET", "/api/v2/orders/998877/items", "limit=50", label=0,
             source="report10-path-eval-ben"),
        _row("GET", "/docs", "id=1", cookie="sid=abc", label=0, source="report10-path-eval-ben"),
        _row("POST", "/app/search", "", "q=hello world", label=0, source="report10-dom-eval-ben"),
    ]
    return rows


def main():
    random.seed(20261212)
    for name, rows in (("attack_train", attack_train()),
                       ("benign_train", benign_train()),
                       ("eval_attack", eval_attack()),
                       ("eval_benign", eval_benign())):
        path = os.path.join(OUT, f"{name}.jsonl")
        with open(path, "w", encoding="utf-8") as f:
            for r in rows:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        n_atk = sum(1 for r in rows if r["label"] != 0)
        n_ben = sum(1 for r in rows if r["label"] == 0)
        print(f"[out] {os.path.relpath(path, ROOT)}  {len(rows)} 行  "
              f"攻击={n_atk}  良性={n_ben}")


if __name__ == "__main__":
    main()