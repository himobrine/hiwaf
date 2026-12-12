# -*- coding: utf-8 -*-
"""report12 规则回归：CSP 同源上传脚本链 全拦；合法 CDN/模板/静态资源/图片上传不误伤。

走 Rust 权威实现 `waf-ai-proto rules replay`（python 不重写匹配逻辑）。
"""
import json
import os
import subprocess
import sys
import tempfile

BIN = r"E:\waf-target\release\waf-ai-proto.exe"
RULES = sys.argv[1] if len(sys.argv) > 1 else r"F:\waf\python\artifacts\rules_authoritative.json"

REQ_KEYS = ("method", "path", "query", "body", "ua", "referer", "cookie",
            "headers_text", "upload")

# (name, request, want, note)
CASES = [
    # ---- report12 原始链 ----
    ("r12_upload_js",
     {"method": "POST", "path": "/dvwa/vulnerabilities/upload/",
      "upload": 'filename="csp_payload.js"; content=document.title=\'CSP_XSS_OK\';'},
     "block", "上传 csp_payload.js"),
    ("r12_include_self_js",
     {"method": "POST", "path": "/dvwa/vulnerabilities/csp/",
      "body": "include=http%3A%2F%2F192.168.123.172%2Fdvwa%2Fhackable%2Fuploads%2Fcsp_payload.js"},
     "block", "CSP include 同源上传脚本"),
    ("r12_get_upload_js",
     {"method": "GET", "path": "/dvwa/hackable/uploads/csp_payload.js"},
     "block", "浏览器直接加载上传的 js"),
    ("r12_cookie_js_upload",
     {"method": "POST", "path": "/dvwa/vulnerabilities/upload/",
      "upload": 'filename="csp_cookie.js"; content=document.title=window[\'docu\'+\'ment\'][\'coo\'+\'kie\'];'},
     "block", "上传读取 cookie 的 js"),

    # ---- 变体与编码 ----
    ("r12_include_encoded",
     {"method": "POST", "path": "/dvwa/vulnerabilities/csp/",
      "body": "include=http%253A%252F%252F192.168.1.10%252Fdvwa%252Fhackable%252Fuploads%252Fx.js"},
     "block", "双重编码同源 include"),
    ("r12_include_relative",
     {"method": "GET", "path": "/dvwa/vulnerabilities/csp/",
      "query": "include=%2Fdvwa%2Fhackable%2Fuploads%2Fx.js"},
     "block", "相对路径 include"),
    ("r12_include_protocol_relative",
     {"method": "POST", "path": "/csp",
      "body": "include=//10.0.0.5/uploads/x.JS?v=1"},
     "block", "协议相对 + 大写扩展名"),
    ("r12_upload_js_trailing_dot",
     {"method": "POST", "path": "/upload",
      "upload": 'filename="x.js. " '},
     "block", "尾点/空格归一"),
    ("r12_upload_js_content_renamed",
     {"method": "POST", "path": "/upload",
      "upload": 'filename="x.jpg"; content=document.cookie'},
     "block", "扩展名伪装但内容含 sink"),
    ("r12_include_js_scheme",
     {"method": "POST", "path": "/csp",
      "body": "include=javascript:alert(1)"},
     "block", "javascript: include"),
    ("r12_include_data_js",
     {"method": "POST", "path": "/csp",
      "body": "include=data%3Atext%2Fjavascript%2Calert(1)"},
     "block", "data:text/javascript include"),
    ("r12_path_upload_mjs",
     {"method": "GET", "path": "/uploads/app.mjs"},
     "block", "可写目录 mjs"),
    ("r12_path_hackable_direct",
     {"method": "GET", "path": "/dvwa/hackable/uploads/shell.hta"},
     "block", "可写目录 hta"),

    # ---- 合法业务：不能误伤 ----
    ("ok_cdn_jsdelivr_include",
     {"method": "POST", "path": "/dvwa/vulnerabilities/csp/",
      "body": "include=https%3A%2F%2Fcdn.jsdelivr.net%2Fgh%2Fdigininja%2Fcsp_bypass%2Falert.js"},
     "allow", "CSP 白名单 CDN include"),
    ("ok_unpkg_include",
     {"method": "POST", "path": "/dvwa/vulnerabilities/csp/",
      "body": "include=https://unpkg.com/@digininja/csp_bypass@1.0.0/index.js"},
     "allow", "unpkg include"),
    ("ok_template_include",
     {"method": "POST", "path": "/cms/page", "body": "include=header.html"},
     "allow", "模板 include"),
    ("ok_static_js_path",
     {"method": "GET", "path": "/dvwa/dvwa/js/dvwaPage.js"},
     "allow", "正常静态 js 路径"),
    ("ok_static_js_include",
     {"method": "POST", "path": "/page",
      "body": "include=%2Fstatic%2Fjs%2Fmain.js"},
     "allow", "静态资源目录 include"),
    ("ok_image_upload",
     {"method": "POST", "path": "/upload",
      "upload": 'filename="photo.jpg"; content=JPEGDATA'},
     "allow", "普通图片上传"),
    ("ok_pdf_upload",
     {"method": "POST", "path": "/upload",
      "upload": 'filename="report.pdf"; content=%PDF-1.4'},
     "allow", "PDF 上传"),
    ("ok_normal_url_param",
     {"method": "POST", "path": "/share",
      "body": "q=https%3A%2F%2Fexample.com%2Fpage.html"},
     "allow", "普通 URL 参数（非跳转参数名）"),
    # 附件目录命中只 alert，不阻断
    ("alert_files_include",
     {"method": "POST", "path": "/page",
      "body": "include=/files/report.js"},
     "alert", "附件目录脚本 include（alert）"),
]

with tempfile.TemporaryDirectory(prefix="r12_") as td:
    inp, outp = os.path.join(td, "in.jsonl"), os.path.join(td, "out.jsonl")
    with open(inp, "w", encoding="utf-8") as f:
        for i, (name, req, want, note) in enumerate(CASES):
            f.write(json.dumps({"id": f"c{i}", "pool": "report12",
                                **{k: req.get(k) or "" for k in REQ_KEYS}},
                               ensure_ascii=False) + "\n")
    p = subprocess.run([BIN, "rules", "replay", "--rules", RULES, "--in", inp, "--out", outp],
                       capture_output=True, text=True, errors="replace", timeout=600)
    if p.returncode != 0:
        print("REPLAY FAILED", p.returncode, (p.stderr or "")[-1200:])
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
        print(f"  [{flag}] {name:28} got={got:5} want={want:5}  {note}  {got_names}")
    print(f"[report12] {'PASS' if bad == 0 else f'FAIL({bad} cases)'}")
    sys.exit(0 if bad == 0 else 1)