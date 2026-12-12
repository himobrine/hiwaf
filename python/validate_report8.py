# -*- coding: utf-8 -*-
"""report8 规则回归：双 uploaded 字段、FI 反斜杠路径、命令值(编码/^转义)。"""
import json, os, subprocess, sys, tempfile
BIN = r"E:\waf-target\release\waf-ai-proto.exe"
RULES = r"F:\waf\python\artifacts\rules_authoritative.json"


def upload_txt(parts):
    out = []
    for fn, content in parts:
        out.append(f'filename="{fn}"; content=' + content[:2000])
    return " ".join(out)


CASES = [
    # 上传
    ("dup_field_php",  upload_txt([("a.jpg", "\xff\xd8JFIF"), ("a.jpg", '<?php system($_GET["c"]); ?>')]), "POST", "/dvwa/vulnerabilities/upload/", "", True),
    ("dup_field_echo", upload_txt([("a.jpg", "xxx"), ("a.jpg", '<?php echo "X"; ?>')]), "POST", "/dvwa/vulnerabilities/upload/", "", True),
    ("single_php",     upload_txt([("a.jpg", '<?php echo "X"; ?>')]), "POST", "/dvwa/vulnerabilities/upload/", "", True),
    ("benign_up",      upload_txt([("img.png", "PNGDATA")]), "POST", "/dvwa/vulnerabilities/upload/", "", False),
    # FI
    ("fi_backslash",   "", "GET", "/dvwa/vulnerabilities/fi/", "page=\\phpStudy/PHPTutorial/WWW/dvwa/hackable/uploads/chainE.jpg", True),
    ("fi_dotdot",      "", "GET", "/dvwa/vulnerabilities/fi/", "page=../../hackable/uploads/chainE.jpg", True),
    ("fi_abs_win",     "", "GET", "/dvwa/vulnerabilities/fi/", "file=C:\\app\\config.php", True),
    ("fi_benign",      "", "GET", "/dvwa/vulnerabilities/fi/", "page=page1.php", False),
    # 命令
    ("cmd_whoami",     "", "GET", "/dvwa/vulnerabilities/exec/", "ip=1&c=whoami", True),
    ("cmd_enc_a",      "", "GET", "/dvwa/vulnerabilities/exec/", "c=who%61mi", True),
    ("cmd_caret",      "", "GET", "/dvwa/vulnerabilities/exec/", "c=who^ami", True),
    ("cmd_echo",       "", "GET", "/dvwa/vulnerabilities/exec/", "c=echo%20HELLO", True),
    ("cmd_benign",     "", "GET", "/dvwa/vulnerabilities/exec/", "c=abc123", False),
    ("cmd_none",       "", "GET", "/dvwa/vulnerabilities/exec/", "ip=127.0.0.1", False),
]

with tempfile.TemporaryDirectory(prefix="r8_") as td:
    inp, outp = os.path.join(td, "in.jsonl"), os.path.join(td, "out.jsonl")
    with open(inp, "w", encoding="utf-8") as f:
        for i, (name, up, method, path, query, want) in enumerate(CASES):
            f.write(json.dumps({"id": f"c{i}", "method": method, "path": path,
                                "query": query, "body": "", "ua": "curl/8.22.0",
                                "referer": "", "cookie": "", "headers_text": "",
                                "upload": up}, ensure_ascii=False) + "\n")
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
    for i, (name, up, method, path, query, want) in enumerate(CASES):
        got = bool(res[f"c{i}"].get("block"))
        ok = got == want
        bad += 0 if ok else 1
        print(f"  [{'OK' if ok else 'XX'}] {name:16} blocked={got} want={want}")
    print(f"[report8] {'PASS' if bad == 0 else f'FAIL({bad})'}")
    sys.exit(0 if bad == 0 else 1)