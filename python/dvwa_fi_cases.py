# -*- coding: utf-8 -*-
"""report8（DVWA 上传+文件包含链）门禁。对本地 WAF：
  * 双 uploaded 字段（第二段藏 PHP）-> 403
  * FI page=\\反斜杠 绝对路径 / ../  -> 403；page=page1.php -> 非403
  * 命令 c=whoami / who%61mi / who^ami / echo%20HELLO -> 403；c=abc -> 非403
每条 ×3 一致。用法：py -3.10 -X utf8 dvwa_fi_cases.py [BASE]
"""
import sys
import urllib.error
import urllib.parse
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1"
REPEAT = 3
UA = "curl/8.22.0"


def request(path, query="", headers=None):
    url = BASE + path + (("?" + query) if query else "")
    h = {"User-Agent": UA}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def upload_dup(fn):
    boundary = "----fi8"
    part = lambda c: (  # noqa: E731
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="uploaded"; filename="{fn}"\r\n'
        "Content-Type: image/jpeg\r\n\r\n" + c + "\r\n").encode()
    body = (part("\xff\xd8\xff\xe0JFIF") + part('<?php system($_GET["c"]); ?>')
            + f"--{boundary}\r\nUpload\r\n--{boundary}--\r\n".encode())
    req = urllib.request.Request(BASE + "/dvwa/vulnerabilities/upload/", data=body,
                                 headers={"Content-Type": f"multipart/form-data; boundary={boundary}",
                                          "User-Agent": UA},
                                 method="POST")
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def state_of(st, body):
    return "403" if "Request blocked" in body else str(st)


bad = 0
# 上传：双字段藏 PHP
states = [state_of(*upload_dup("chainE.jpg")) for _ in range(REPEAT)]
ok = all(s == "403" for s in states)
bad += 0 if ok else 1
print(f"[{'OK' if ok else 'XX'}] upload_dup_field  {'/'.join(states)} 期望 403")

# FI + 命令
for name, path, query, want in [
    ("fi_backslash", "/dvwa/vulnerabilities/fi/",
     "page=%5CphpStudy/PHPTutorial/WWW/dvwa/hackable/uploads/chainE.jpg", "403"),
    ("fi_dotdot", "/dvwa/vulnerabilities/fi/", "page=../../hackable/uploads/chainE.jpg", "403"),
    ("fi_ok", "/dvwa/vulnerabilities/fi/", "page=page1.php", "!=403"),
    ("cmd_whoami", "/dvwa/vulnerabilities/exec/", "ip=1&c=whoami", "403"),
    ("cmd_enc", "/dvwa/vulnerabilities/exec/", "c=who%61mi", "403"),
    ("cmd_caret", "/dvwa/vulnerabilities/exec/", "c=who^ami", "403"),
    ("cmd_echo", "/dvwa/vulnerabilities/exec/", "c=echo%20HELLO", "403"),
    ("cmd_ok", "/dvwa/vulnerabilities/exec/", "c=abc123", "!=403"),
]:
    states = [state_of(*request(path, query)) for _ in range(REPEAT)]
    got = states[0]
    ok = ((got != "403") if want == "!=403" else got == "403") and len(set(states)) == 1
    bad += 0 if ok else 1
    print(f"[{'OK' if ok else 'XX'}] {name:12} {'/'.join(states)} 期望 {want}")

print("\n[dvwa-fi]", "PASS" if bad == 0 else f"FAIL({bad})")
sys.exit(0 if bad == 0 else 1)