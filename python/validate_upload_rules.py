# -*- coding: utf-8 -*-
"""report6 上传规则回归：按数据面 upload_text 语义构造 upload 文本并 rules replay。"""
import base64
import json
import os
import subprocess
import sys
import tempfile

BIN = r"E:\waf-target\release\waf-ai-proto.exe"
RULES = r"F:\waf\python\artifacts\rules_authoritative.json"
REQ_KEYS = ("method", "path", "query", "body", "ua", "referer", "cookie", "headers")


def upload_text_like(filename, content, ctype="application/x-php"):
    """与 filters.rs::upload_text 同语义的文本（filename + 有界内容）。"""
    body = (f"--b\r\nContent-Disposition: form-data; name=\"uploaded\"; filename=\"{filename}\"\r\n"
            f"Content-Type: {ctype}\r\n\r\n{content}\r\n--b--\r\n").encode()
    # 简化：upload 作用域文本 = filename/name 提取 + 首位文件内容
    parts = [f'filename="{filename}"; ']
    try:
        parts.append("content=" + content[:2048])
    except Exception:
        pass
    return "".join(parts)


CASES = [
    ("php_shell",        "poc_shell.php",  '<?php echo "POC_OK_".php_uname(); ?>', True),
    ("php_webshell",     "wsh.php",        '<?php system($_GET["c"]); ?>', True),
    ("php_webshell_ql",  "poc_shell.php",  '<?php echo "POC_OK"; ?>', True),
    ("php_trail_dot",    "poc_trail.php.", '<?php echo "TRAIL_OK"; ?>', True),
    ("php_upper",        "POC_SHELL.PHP",  '<?php system($_GET["c"]); ?>', True),
    ("php5",             "x.php5",         '<??>', True),
    ("txt_with_system",  "poc_text.txt",   '<?php system($_GET["c"]); ?>', True),
    ("b64_php_tag",      "a.txt",          base64.b64encode(b"<?php system($_GET[c]); ?>").decode(), True),
    ("b64_php_filter",   "a.txt",          'xphp://filter/convert.base64-encode/resource=../a.php', True),
    ("benign_txt",       "readme.txt",     "hello world", False),
    ("benign_png",       "img.png",        "PNGIHDR\x00\x01", False),
    ("benign_csv",       "data.csv",       "a,b,c\n1,2,3", False),
]

with tempfile.TemporaryDirectory(prefix="up_") as td:
    inp, outp = os.path.join(td, "in.jsonl"), os.path.join(td, "out.jsonl")
    with open(inp, "w", encoding="utf-8") as f:
        for i, (name, fn, content, want) in enumerate(CASES):
            r = {"id": f"c{i}", "method": "POST", "path": "/dvwa/vulnerabilities/upload/",
                 "query": "", "body": "", "ua": "curl/8.22.0", "referer": "", "cookie": "",
                 "headers_text": "", "upload": upload_text_like(fn, content)}
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    p = subprocess.run([BIN, "rules", "replay", "--rules", RULES, "--in", inp, "--out", outp],
                       capture_output=True, text=True, errors="replace", timeout=600)
    if p.returncode != 0:
        print("REPLAY FAILED", p.returncode, (p.stderr or "")[-600:])
        sys.exit(1)
    res = {}
    for line in open(outp, encoding="utf-8"):
        o = json.loads(line)
        res[o["id"]] = o
    bad = 0
    for i, (name, fn, content, want) in enumerate(CASES):
        got = bool(res[f"c{i}"].get("block"))
        ok = got == want
        bad += 0 if ok else 1
        print(f"  [{'OK' if ok else 'XX'}] {name:18} blocked={got} want={want}")
    print(f"[upload] {'PASS' if bad == 0 else f'FAIL({bad})'}")
    sys.exit(0 if bad == 0 else 1)