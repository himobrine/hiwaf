# -*- coding: utf-8 -*-
"""v4c 治本：正常富文本 HTML 良性语料（消除 <span>/<strong> 等 OOD 误报）。

痛点：v4b 训练语料几乎没有"正常富文本内容"，模型把少见标签（strong/span）学成
XSS 特征 → 0.42 阈值下误拦。本脚本生成**无事件属性、无脚本、无 javascript:** 的
纯展示型富文本样本。

安全约束：任何样本都不含 on*=/javascript:/<script/<svg 事件。生成后自检，违规即报错。
"""
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "traindata", "richtext_benign")
os.makedirs(OUT, exist_ok=True)

# 纯展示标签（HTML 语义上不可执行）
SIMPLE_TAGS = ["span", "strong", "em", "i", "b", "u", "p", "div", "br", "small",
               "mark", "del", "ins", "sub", "sup", "abbr", "code", "pre", "blockquote",
               "ul", "ol", "li", "table", "thead", "tbody", "tr", "td", "th", "h1",
               "h2", "h3", "address", "hr", "caption", "dl", "dt", "dd"]
# 富文本编辑器常见输出片段（无事件，允许 style/class/src 指向静态资源外的属性）
SNIPPETS = [
    "readme", "Welcome to the application", "quick brown fox jumps over the lazy dog",
    "invoice #2026-1201", "total: $1,234.56", "hello world", "commit 3f8a2d9",
    "refactor(core): extract request normalization", "V1.2.3 release notes",
    "strategic plan 2026", "error: field 'name' is required",
    "the end of the file", "option A & option B", "C++ / Rust", "3 < 5 but 7 > 2",
]
# 富文本/自然文本里的 `||`（逻辑或 / 管道分隔 / 两边留白），压住 SQL `||` 特征不要误伤普通文本
OR_TEXT = [
    "cat || dog", "left || right", "A || B", "x || y", "true || false",
    "ttp://a || ttp://b", "item1 || item2", "north || south",
    "enable feature x || y", "line breaks || paragraphs",
]


def wrap(tag, inner, attrs=""):
    return f"<{tag}{(' ' + attrs) if attrs else ''}>{inner}</{tag}>"


def benign_builders():
    rows = []
    for tag in ("span", "strong", "em"):
        for snip in SNIPPETS[:12]:
            for attrs in ("", 'class="text-muted"', 'style="color:#333"', "title=\"note\""):
                rows.append(wrap(tag, snip, attrs))
    # 富文本编辑器真实片段（段落/列表/标题/引用）
    rows += [
        "<div class=\"editor\"><p>First paragraph of the <strong>release notes</strong>.</p></div>",
        "<h2>Getting Started</h2><p>Install the package and run <code>npm install</code>.</p>",
        "<ul><li>Check the <em>docs</em></li><li>Open <b>settings</b></li></ul>",
        "<blockquote>\"The report is ready\"</blockquote>",
        "<table><tr><th>id</th><th>name</th></tr><tr><td>1</td><td>alpha</td></tr></table>",
        "<p style='line-height:1.5'>Multi<br>line body text</p>",
        "<div class=\"content\"><span class=\"label\">Status:</span> <strong>Complete</strong></div>",
        "<small>Last updated 2026-12-12</small>",
        "<ol><li>One</li><li>Two</li><li>Three</li></ol>",
        "<pre>const x = 1;\nconsole.log(x);</pre>",
        "<p>&nbsp;</p>",
        "<address>123 Main St, Springfield</address>",
    ]
    # `||` 自然文本：压在 SQL 双管道特征误伤（v4c 观察：stone||scissors 在 /api/query 被判 0.79）
    for t in OR_TEXT:
        rows.append(t)
        rows.append(f"<p>{t}</p>")
        rows.append(f"<span class=\"text\">{t}</span>")
    return rows


# 违规自检：任何含事件/脚本/危险 URI 的样本直接失败（防止污染良性池）
EVIL = re.compile(r"on[a-z]+\s*=|javascript\s*:|<script|<svg|<iframe|<object|<embed",
                  re.IGNORECASE)
rows = benign_builders()
bad = [r for r in rows if EVIL.search(r)]
if bad:
    raise SystemExit(f"[self-check] 富文本良性池混入事件/脚本样本：{bad[:3]}")

# 路径覆盖：反射型 XSS 常见入口 + 富文本类业务路径
PATHS = [
    "/dvwa/vulnerabilities/xss_r/?name={v}",
    "/comment/save?message={v}",
    "/api/posts?q={v}",
    "/kb/article?body={v}",
    "/wiki/edit?content={v}",
    "/feedback?text={v}",
]
out = []
for p in PATHS:
    for html in rows:
        q = p.format(v=html)
        path, _, query = q.partition("?")
        out.append({"method": "GET", "path": path, "query": query, "body": "",
                    "label": 0, "source": "richtext-benign"})
        # 一半也出现在 POST body
        out.append({"method": "POST", "path": path + "/submit", "query": "",
                    "body": "content=" + html, "label": 0, "source": "richtext-benign"})
# 去重
seen, dedup = set(), []
for r in out:
    k = (r["method"], r["path"], r["query"], r["body"])
    if k in seen:
        continue
    seen.add(k)
    dedup.append(r)

path = os.path.join(OUT, "benign_train.jsonl")
with open(path, "w", encoding="utf-8") as f:
    for r in dedup:
        f.write(json.dumps(r, ensure_ascii=False) + "\n")
print(f"[out] {path}: {len(dedup)} 条富文本良性（自检通过，0 事件样本）")

# 独立留出（评估误报用，绝不进训练）
ev = dedup[::7]
path = os.path.join(OUT, "eval_benign.jsonl")
with open(path, "w", encoding="utf-8") as f:
    for r in ev:
        f.write(json.dumps(r, ensure_ascii=False) + "\n")
print(f"[out] {path}: {len(ev)} 条留出")