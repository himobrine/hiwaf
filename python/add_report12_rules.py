# -*- coding: utf-8 -*-
"""report12 修复：CSP 同源上传脚本绕过 —— 确定性规则。

链条（report/report12.md）：
  1) 上传 csp_payload.js（WAF 放行 .js，且不检查内容）；
  2) CSP 页 POST include=http://<本站>/dvwa/hackable/uploads/csp_payload.js；
  3) 上游 CSP 的 script-src 'self' 允许该同源脚本执行。

规则分三层：
  A. upload 作用域（multipart 唯一可见文本：filename + 文件内容）：
     - 脚本扩展名归一（.js/.mjs/.hta，含尾点/空格/大小写）；
     - 上传内容里的 DOM/脚本 sink（document.title/cookie、window[...]、fetch/eval...）。
  B. path 作用域：禁止从可写目录（uploads/hackable/userfiles...）加载脚本 —— 即使
     上传成功，浏览器取脚本时也会被 403，断掉 include 链。
  C. query/body 作用域：禁止 include/src/url/file... 指向可写目录的脚本；对
     userfiles/attachments/tmp/files 这类“可能是正常附件目录”的只 alert，不阻断。
     （Rust 规则引擎会先 URL 解码，report12 的 --data-urlencode 形态可命中。）

误报纪律：block 规则消耗阻断预算，因此“上传目录”用 block，“附件目录”用 alert；
校准池（12k）必须 0 新增阻断误报，超出就降 alert。
"""
import json

PATH = r"F:\waf\python\artifacts\rules_authoritative.json"
PROV = {"kind": "detector", "verdict": "user_override", "qualification": "user_override",
        "overridden": True, "action_requested": "block", "action_forced": "block",
        "note": "report12: CSP 同源上传脚本链——JS 上传/上传内容 sink/可写目录脚本加载/include 指向可写目录"}

# (id, regex, scopes, severity, action)
NEW = [
    # ---- A. upload 作用域 ----
    ("upload_ext_js",
     r'(?i)filename\s*=\s*"[^"]*\.(?:js|mjs|hta)(?:[ .]*)"',
     ["upload"], "high", "block"),
    ("upload_js_sink",
     r"(?i)(?:document\s*\.\s*(?:title|cookie|domain|write|writeln|location)"
     r"|window\s*\["
     r"|(?:location|top|self|parent)\s*="
     r"|(?:fetch|eval|atob|btoa|sendBeacon|XMLHttpRequest)\s*\()",
     ["upload"], "critical", "block"),

    # ---- B. path 作用域：可写目录里的脚本被浏览器加载 ----
    ("path_upload_script",
     r"(?i)/(?:uploads?|uploaded|hackable(?:/uploads?)?)/"
     r"[^/?#]+\.(?:js|mjs|jsx|hta)(?:[?#]|$)",
     ["path"], "critical", "block"),

    # ---- C. include/src 指向可写目录脚本（解码后匹配）----
    ("csp_include_writable_script",
     r"(?i)(?:^|[?&;\n])"
     r"(?:include|inc|src|url|file|template|view|load|path|page)\s*=\s*"
     r"(?:[a-z][a-z0-9+.-]*:)?(?://)?[^&\s\"'<>]*"
     r"/(?:uploads?|uploaded|hackable(?:/uploads?)?)/"
     r"[^&\s\"'<>]*\.(?:js|mjs|jsx)(?:[?#&\s\"']|$)",
     ["query", "body"], "critical", "block"),
    ("csp_include_js_scheme",
     r"(?i)(?:^|[?&;\n])"
     r"(?:include|inc|src|url|file|template|view|load|path|page)\s*=\s*"
     r"(?:javascript|data|vbscript)\s*:",
     ["query", "body"], "critical", "block"),
    # 附件/临时目录：真实站点可能把合法 JS 放这里，先 alert 观察，不耗阻断预算
    ("csp_include_files_script",
     r"(?i)(?:^|[?&;\n])"
     r"(?:include|inc|src|url|file|template|view|load|path|page)\s*=\s*"
     r"(?:[a-z][a-z0-9+.-]*:)?(?://)?[^&\s\"'<>]*"
     r"/(?:userfiles?|attachments?|tmp|temp|files?)/"
     r"[^&\s\"'<>]*\.(?:js|mjs|jsx)(?:[?#&\s\"']|$)",
     ["query", "body"], "high", "alert"),
]

with open(PATH, "r", encoding="utf-8") as f:
    doc = json.load(f)

exists = {r["id"] for r in doc["rules"]}
added = updated = 0
for rid, rx, scopes, sev, action in NEW:
    if rid in exists:
        for rr in doc["rules"]:
            if rr["id"] != rid:
                continue
            old_action = rr.get("action")
            changed = False
            if rr["regex"] != rx:
                rr["regex"] = rx
                changed = True
            if rr.get("scopes") != scopes:
                rr["scopes"] = list(scopes)
                changed = True
            if rr.get("severity") != sev:
                rr["severity"] = sev
                changed = True
            if old_action != action:
                if old_action == "block" and action != "block":
                    doc["counts"]["block"] = max(0, doc["counts"].get("block", 0) - 1)
                elif old_action != "block" and action == "block":
                    doc["counts"]["block"] = doc["counts"].get("block", 0) + 1
                if old_action == "alert" and action != "alert":
                    doc["counts"]["alert"] = max(0, doc["counts"].get("alert", 0) - 1)
                elif old_action != "alert" and action == "alert":
                    doc["counts"]["alert"] = doc["counts"].get("alert", 0) + 1
                rr["action"] = action
                changed = True
            if changed:
                updated += 1
            break
        continue

    doc["rules"].append({
        "id": rid, "name": rid, "regex": rx, "scopes": list(scopes),
        "severity": sev, "weight": 1.0, "action": action,
        "source": "custom", "provenance": dict(PROV),
    })
    exists.add(rid)
    added += 1
    doc["counts"]["total"] = doc["counts"].get("total", 0) + 1
    doc["counts"]["custom"] = doc["counts"].get("custom", 0) + 1
    doc["counts"]["proven"] = doc["counts"].get("proven", 0) + 1
    doc["counts"]["user_override"] = doc["counts"].get("user_override", 0) + 1
    doc["counts"].setdefault("by_kind", {})
    doc["counts"]["by_kind"]["detector"] = doc["counts"]["by_kind"].get("detector", 0) + 1
    doc["counts"][action] = doc["counts"].get(action, 0) + 1

with open(PATH, "w", encoding="utf-8") as f:
    json.dump(doc, f, ensure_ascii=False, indent=1)

print(f"[rules] report12 新增 {added}、更新 {updated} -> "
      f"total={doc['counts']['total']} block={doc['counts']['block']} "
      f"alert={doc['counts']['alert']}")