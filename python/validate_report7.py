# -*- coding: utf-8 -*-
"""report7：上传规则回归（.htaccess/AddType/脚本标签内容）+ security.php 误拦诊断。"""
import json, os, subprocess, sys, tempfile
BIN = r"E:\waf-target\release\waf-ai-proto.exe"
RULES = r"F:\waf\python\artifacts\rules_authoritative.json"


def upload_text_like(filename, content):
    return f'filename="{filename}"; content=' + content[:2048]


CASES = [
    # (name, filename, content, want_block)
    ("htaccess",        ".htaccess",     "AddType application/x-httpd-php .jpg\n", True),
    ("htaccess_userini",".user.ini",     "auto_prepend_file=a.jpg", True),
    ("htaccess_webcfg", "web.config",    "<configuration>", True),
    ("jpg_with_php",    "pocimg.jpg",    '<?php echo "HTACCESS_OK_".php_uname(); ?>', True),
    ("jpg_with_sys",    "img.jpg",       '<?php system($_GET["c"]); ?>', True),
    ("txt_with_php",    "a.txt",         '<?php echo "X"; ?>', True),
    ("legacy_wsh",      "wsh.php",       '<?php system($_GET["c"]); ?>', True),
    ("legacy_trail",    "poc_trail.php.",'<?php echo "TRAIL_OK"; ?>', True),
    ("benign_png",      "img.png",       "PNG\x89IHDR", False),
    ("benign_jpg",      "photo.jpg",     "\xff\xd8\xff\xe0JFIF", False),
    ("benign_txt",      "readme.txt",    "hello world\nline2", False),
    ("benign_json",     "data.json",     '{"ok": true}', False),
]

with tempfile.TemporaryDirectory(prefix="r7_") as td:
    inp, outp = os.path.join(td, "in.jsonl"), os.path.join(td, "out.jsonl")
    with open(inp, "w", encoding="utf-8") as f:
        for i, (name, fn, content, want) in enumerate(CASES):
            f.write(json.dumps({"id": f"c{i}", "method": "POST",
                                "path": "/dvwa/vulnerabilities/upload/", "query": "",
                                "body": "", "ua": "curl/8.22.0", "referer": "", "cookie": "",
                                "headers_text": "", "upload": upload_text_like(fn, content)},
                               ensure_ascii=False) + "\n")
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
        print(f"  [{'OK' if ok else 'XX'}] {name:16} blocked={got} want={want}")
    print(f"[report7/rules] {'PASS' if bad == 0 else f'FAIL({bad})'}")

# ---- security.php 误拦诊断：规则命中 + 模型打分 ----
print("\n== security.php 误拦诊断 ==")
body = "security=low&seclev_submit=Submit&user_token=abcd1234"
sys.path.insert(0, r"F:\waf\python")
from features import FeatureExtractor  # noqa: E402
import numpy as np, onnxruntime as ort  # noqa: E402
r = {"method": "POST", "path": "/dvwa/security.php", "query": "", "body": body,
     "ua": "Mozilla/5.0", "cookie": "PHPSESSID=deadbeef", "referer": "http://x/login.php",
     "headers_text": ""}
with tempfile.TemporaryDirectory(prefix="sec_") as td:
    inp, outp = os.path.join(td, "in.jsonl"), os.path.join(td, "out.jsonl")
    with open(inp, "w", encoding="utf-8") as f:
        f.write(json.dumps({"id": "s0", **r}, ensure_ascii=False) + "\n")
    p = subprocess.run([BIN, "rules", "replay", "--rules", RULES, "--in", inp, "--out", outp],
                       capture_output=True, text=True, errors="replace", timeout=300)
    o = json.loads(open(outp, encoding="utf-8").readline())
    print("规则命中:", [h.get("rule") for h in (o.get("hits") or [])], "blocked:", o.get("block"))
fx = FeatureExtractor(version="v3")
sess = ort.InferenceSession(r"F:\waf\python\artifacts\xgboost_v20261015_001.onnx",
                            providers=["CPUExecutionProvider"])
X = np.asarray(fx.transform(r), dtype=np.float32)[None, :]
outs = sess.run(None, {sess.get_inputs()[0].name: X})
for oo in outs:
    if len(oo.shape) == 2 and oo.shape[1] == 5:
        p0 = oo / oo.sum(axis=1, keepdims=True)
        print("模型 score(1-Pnormal):", round(float(1 - p0[0][0]), 4),
              "阈值0.4207 ->", "BLOCK" if 1 - p0[0][0] >= 0.4207 else "allow")