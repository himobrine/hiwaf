# -*- coding: utf-8 -*-
"""DVWA 登录/首页真实良性语料（v5 误报复核用）。

背景：report10 的 `login.php` 误封修复把监督阈值定在 0.42，但 v5 复核发现
`GET /dvwa/login.php?id=1` 这类「同源 referer + 数字参数」仍会被模型打高
（referer 进 H 组头部特征，属于训练分布外形态）。本语料把真实 DVWA 导航
形态（login / index / security / 功能页入口）作为良性样本加入 v5 训练，
并单独留出一份 eval 变体用于复核。

输出 `traindata/dvwa_login_v5/`：
  benign_train.jsonl  label=0（进训练）
  eval_benign.jsonl   label=0（复核，不进训练）
"""
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "traindata", "dvwa_login_v5")
os.makedirs(OUT, exist_ok=True)

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
REF = "http://192.168.123.172/dvwa/login.php"
COOKIES = ["", "PHPSESSID=abc1234567890123456789012",
           "PHPSESSID=abc1234567890123456789012; security=low",
           "PHPSESSID=abc1234567890123456789012; security=medium"]

TRAIN_QS = [
    "id=1", "id=2", "id=14", "page=1", "page=2", "session=xyz",
    "user_token=", "Login=Login", "login=on", "lang=en", "lang=zh",
    "id=3&Submit=Submit", "id=9&Submit=Submit", "name=admin", "name=test",
    "default=English", "default=French", "csp=0", "csp=1", "csp=2",
    "PHPSESSID=abc1234567890123456789012",
    "PHPSESSID=deadbeef0123456789abcdef01234567",
    "PHPSESSID=abc1234567890123456789012&security=low",
    "JSESSIONID=ABC123456789012345678901234567",
    "sessionid=abc1234567890123456789012",
    "sessid=deadbeefdeadbeefdeadbeefdeadbeef",
]
EVAL_QS = ["id=7", "id=21", "session=abc", "user_token=abc123",
           "Login=login", "lang=zh-CN", "page=3", "name=guest",
           "PHPSESSID=0123456789abcdef0123456789abcdef",
           "JSESSIONID=9876543210abcdef9876543210abcdef"]

PATHS = [
    "/dvwa/login.php", "/dvwa/index.php", "/dvwa/security.php",
    "/dvwa/about.php", "/dvwa/instructions.php", "/dvwa/help.php",
    "/dvwa/vulnerabilities/sqli/", "/dvwa/vulnerabilities/xss_r/",
    "/dvwa/vulnerabilities/csp/", "/dvwa/vulnerabilities/upload/",
    "/dvwa/vulnerabilities/exec/", "/dvwa/vulnerabilities/fi/",
]
EVAL_PATHS = ["/dvwa/login.php", "/dvwa/index.php", "/dvwa/security.php",
              "/dvwa/vulnerabilities/sqli/", "/dvwa/vulnerabilities/csp/"]


def make(qs, paths, referers):
    rows = []
    seen = set()
    for p in paths:
        for q in qs:
            for ref in referers:
                for ck in (COOKIES[0], COOKIES[1], COOKIES[3]):
                    key = (p, q, ref, ck)
                    if key in seen:
                        continue
                    seen.add(key)
                    rows.append({"method": "GET", "path": p, "query": q, "body": "",
                                 "label": 0, "ua": UA, "cookie": ck, "referer": ref,
                                 "source": "dvwa-login-ben"})
    return rows


train = make(TRAIN_QS, PATHS, [REF, "http://192.168.123.172/dvwa/index.php"])
# 登录 POST 与空 referer 补充
for body in ("username=admin&password=password&Login=Login",
             "username=admin&password=password&user_token=abc123&Login=Login",
             "username=admin&password=password&Login=Login&user_token="):
    for ref in ("", REF):
        train.append({"method": "POST", "path": "/dvwa/login.php", "query": "",
                      "body": body, "label": 0, "ua": UA,
                      "cookie": COOKIES[0], "referer": ref,
                      "source": "dvwa-login-ben"})

ev = make(EVAL_QS, EVAL_PATHS, [REF, "", "http://192.168.123.172/dvwa/index.php"])

for name, rows in (("benign_train", train), ("eval_benign", ev)):
    with open(os.path.join(OUT, f"{name}.jsonl"), "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
print(f"[dvwa-login] benign_train={len(train)} eval_benign={len(ev)} -> {OUT}")