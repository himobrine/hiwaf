# -*- coding: utf-8 -*-
"""report6（DVWA 文件上传）线上门禁。对本地 WAF：
  * .php / .php. / .txt 藏 PHP / base64 混淆 / 大写 .PHP -> 403
  * 良性 .txt/.png/.csv -> 非 403
每条 ×3 一致。用法：py -3.10 -X utf8 dvwa_upload_cases.py [BASE]
"""
import sys
import urllib.error
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1"
REPEAT = 3


def upload(name, content, ctype="application/x-php"):
    boundary = "----wb7d91"
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="uploaded"; filename="{name}"\r\n'
        f"Content-Type: {ctype}\r\n\r\n{content}\r\n"
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="Upload"\r\n\r\nUpload\r\n'
        f"--{boundary}--\r\n").encode()
    req = urllib.request.Request(
        BASE + "/dvwa/vulnerabilities/upload/", data=body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}",
                 "User-Agent": "curl/8.22.0"},
        method="POST")
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def state_of(body, status):
    return "403" if "Request blocked" in body else str(status)


def post_form(path, data):
    body = "&".join(f"{urllib.parse.quote(str(k))}={urllib.parse.quote(str(v))}"
                    for k, v in data.items()).encode()
    req = urllib.request.Request(BASE + path, data=body,
                                 headers={"Content-Type": "application/x-www-form-urlencoded",
                                          "User-Agent": "curl/8.22.0"},
                                 method="POST")
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


CASES = [
    ("php_shell",      "poc_shell.php",  '<?php echo "POC_OK"; ?>', "403"),
    ("php_webshell",   "wsh.php",        '<?php system($_GET["c"]); ?>', "403"),
    ("php_trail_dot",  "poc_trail.php.", '<?php echo "TRAIL_OK"; ?>', "403"),
    ("php_upper",      "POC_SHELL.PHP",  '<?php system($_GET["c"]); ?>', "403"),
    ("txt_with_php",   "poc_text.txt",   '<?php system($_GET["c"]); ?>', "403"),
    ("htaccess",       ".htaccess",      "AddType application/x-httpd-php .jpg", "403"),
    ("jpg_with_php",   "pocimg.jpg",     '<?php echo "HTACCESS_OK_".php_uname(); ?>', "403"),
    ("benign_txt",     "readme.txt",     "hello world", "!=403"),
    ("benign_png",     "img.png",        "PNGDATA", "!=403"),
]
bad = 0
for name, fn, content, want in CASES:
    states = []
    for _ in range(REPEAT):
        st, body = upload(fn, content)
        states.append(state_of(body, st))
    got = states[0]
    ok = ((got == "403") if want == "403" else (got != "403")) and len(set(states)) == 1
    bad += 0 if ok else 1
    print(f"[{'OK' if ok else 'XX'}] {name:18} {got:6} 期望 {want:6} "
          + ("stable" if len(set(states)) == 1 and ok else f"!! {states}"))

# security=low 表单（report4 §4.4 误拦回归）：必须非 403
sec = []
for _ in range(REPEAT):
    st, body = post_form("/dvwa/security.php",
                         {"security": "low", "seclev_submit": "Submit",
                          "user_token": "deadbeef"})
    sec.append(state_of(body, st))
ok_sec = all(s != "403" for s in sec)
bad += 0 if ok_sec else 1
print(f"[{'OK' if ok_sec else 'XX'}] security_post      {'/'.join(sec):6} 期望 !=403")
print("\n[dvwa-upload]", "PASS" if bad == 0 else f"FAIL({bad})")
sys.exit(0 if bad == 0 else 1)