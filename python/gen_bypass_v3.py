# -*- coding: utf-8 -*-
"""生成 report1 绕过原语语料（v3 修复用），输出到 python/traindata/sqli_bypass_v3/。

四个文件：
  attack_train.jsonl   label=1  （进训练；--extra-jsonl）
  benign_train.jsonl   label=0  （进训练）
  eval_attack.jsonl    label=1  （独立留出，绝不进训练）
  eval_benign.jsonl    label=0  （独立留出）

设计约束：
  * 攻击载荷**不包含** or/and/union/select/sleep/ascii/substr（规则通道已拦那类），
    只覆盖 report 验证过的绕过原语：`||`、字符串比较、LIKE/RLIKE/REGEXP、
    布尔乘法、in/between、`<>` 等 —— 目标完全落在监督通道。
  * benign 覆盖合法含 `||`/`like`/`in`/`not`/奇数引号（O'Brien 类）的请求，
    用于约束 G 组特征的误报。
"""
from __future__ import annotations

import json
import os
import random

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "traindata", "sqli_bypass_v3")
os.makedirs(OUT, exist_ok=True)

PARAMS = ["id", "user", "uname", "name", "uid", "search"]
COLS = ["username", "password", "id", "uname"]
VALS = ["a", "b", "x", "q", "D", "admi"]


# ---------------- 训练集攻击模板 ----------------
def attack_templates():
    t = []
    for p in PARAMS:
        for a in VALS:
            b = "z" if a == "admi" else VALS[VALS.index(a) + 1]
            t.append(f"{p}=0'||'{a}'='{a}")                  # || 字符串等值（真）
            t.append(f"{p}=0'||'{a}'='{b}")                  # || 字符串不等（假）
        for p2 in ("id", "user"):
            t.append(f"{p2}=999'||({p2}=2)||'")              # report 原载荷形态
        for c in COLS:
            t.append(f"{p}=0'||{c} like 'D%'||'")
            t.append(f"{p}=0'||{c} LIKE 'D%'||'")            # 大小写变体
            t.append(f"{p}=0'||{c} like '%x%'||'")
            t.append(f"{p}=0'||{c} regexp '^D'||'")
            t.append(f"{p}=0'||{c} rlike '^D'||'")
            t.append(f"{p}=0'||{c}<'m'||'")                  # 字符串比较
            t.append(f"{p}=0'||{c} in (1,2)||'")
            t.append(f"{p}=0'||{c} between 1 and 2||'")
            t.append(f"{p}=0'||{c}<>2||'")
            t.append(f"{p}=0'||({c}=1)*({c} like 'D%')||'")  # 布尔乘法
    for p in PARAMS[:4]:
        t.append(f"{p}=1'||'1'='1")
        t.append(f"{p}=1'='1")
        t.append(f"{p}=1'||1")
        t.append(f"{p}=0'||1=1")
        t.append(f"{p}=1'||1#")
    return sorted(set(t))


# ---------------- 训练集良性模板 ----------------
def benign_templates():
    return [
        "a||b", "x&&y", "a && b", "a | b",
        "it's fine", "O'Brien", "don't stop", "can't",
        "I like cats", "dogs like walks", "in the park",
        "between jobs", "notebooks", "not now",
        "regular expression syntax", "sql server",
        "10&page=2", "1", "2", "0", "14",
        "a,b", "a|b|c", "100%25 complete", "zh-CN",
        "you + me", "rock||paper", "left&right",
        "x OR y", "hello world", "json&pretty=true",
        "mine", "a+b", "O'Reilly", "in", "not",
    ]


# ---------------- 独立留出（评估；模板形状与训练区分） ----------------
EVAL_ATTACK = [
    ("GET", "/sql/sql/Less-1", "id=0'||id in(2)||'"),
    ("GET", "/sql/sql/Less-1", "id=0'||user like'D%'||'"),
    ("GET", "/sql/sql/Less-1", "id=2'||(password<'z')||'"),
    ("GET", "/sql/sql/Less-1", "id=0'||email regexp 'admi'||'"),
    ("GET", "/sql/sql/Less-1", "uid=1'||uname between 1 and 3||'"),
    ("GET", "/sql/sql/Less-1", "name=0'&&1=1"),
    ("GET", "/sql/sql/Less-1", "id=999'||(id=3)||'"),
    ("GET", "/sql/sql/Less-1", "uname=0'||password rlike'^i'||'"),
    ("GET", "/sql/sql/Less-1", "id=1'||'1'='1'||'1'='1'"),
    ("GET", "/sql/sql/Less-1", "user=1'<>'2"),
    ("GET", "/sql/sql/Less-1", "id=0'||(uname='admin')"),
    ("GET", "/sql/sql/Less-1", "id=0'||id=ascii(65)||'"),
    ("POST", "/sql/sql/Less-1", ""),   # body 形态见下
    ("POST", "/sql/sql/Less-1", ""),   # body 形态见下
]

EVAL_BENIGN = [
    "stone||scissors", "it's mine", "like & follow", "not now", "in between",
    "a+b", "O'Reilly", "don't", "regexp as name", "7", "3", "here",
]

# ---------------- Phase B：头部注入面（Cookie / UA / Referer / 注入面头） ----------------
# 规模化生成：模板 × 参数 × 四种来源 -> 数百条攻击 + 组合型良性。
# 关键（report2 复测教训）：真实客户端**总是**带 UA（可能还有 Cookie/Referer），
# 攻击样本若只有单个头部，模型会把「多头部同现」学成正常、组合攻击 OOD 漏放。
# 因此攻击样本也必须带上合规 UA/Cookie/Referer 组合。
HDR_PARAMS = ["uname", "username", "id", "user", "token", "uid", "account", "search"]
HDR_COLS = ["username", "password", "id", "uname", "email"]
HDR_UA_PREFIX = [
    "Mozilla/5.0 ", "Mozilla/4.0 ", "curl/7.68.0 ", "python-requests/2.31 ", "",
]
HDR_PAYLOADS = [
    "{p}=' or 1=1-- -",              # Less-20 经典
    "{p}' or '1'='1",
    "{p}=0'||'a'='a",
    "{p}=1'||(id=2)||'",
    "{p}=0'||{c} like 'D%'||'",
    "{p}=0'||{c} regexp '^A'||'",
    "{p}=1'='1",
    "{p}=1'<>'2",
    "{p}=0' and 1=1--",
    "{p}=1' OR 1=1#",
    "{p}=' OR ''='",
    "{p}=0'&&1=1",
]

HDR_UA_BENIGN = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/123.0 Safari/537.36 Edg/123.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (iPad; CPU OS 16_6 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1.2 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/119.0",
    "curl/7.68.0", "Wget/1.20.3 (linux-gnu)", "Go-http-client/1.1",
    "Python-urllib/3.10", "python-requests/2.31.0", "okhttp/4.12.0",
    "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 Chrome/119.0 Mobile",
]
HDR_COOKIE_BENIGN = [
    "sessionid=abc12345; csrftoken=xxxxx; theme=dark",
    "PHPSESSID=deadbeef0123; lang=zh-CN; notice=1",
    "sid=xyz789; pref=zh; utm_source=news",
    "SESSION=88bba2f1c9; __cf_bm=abcd1234; _ga=GA1.1.1234567890",
    "token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0",
    "JSESSIONID=0D1A2B3C4D5E6F; visited=1; returnTo=%2Fhome",
    "auth=7f3a9c2b; locale=en_US", "uid=42; admin=false; last=2026-12-01",
]
HDR_REF_BENIGN = [
    "https://www.google.com/", "https://www.baidu.com/s?wd=waf&ie=utf-8",
    "https://example.com/list?page=2&sort=name&order=asc",
    "https://bbs.example.org/topic/1234?page=5", "https://t.co/AbCdEf",
    "http://www.example.com/archives/2026/12", "https://m.example.com/api/v2/items?limit=10",
    "https://s.weibo.com/weibo?q=hello", "http://localhost:8080/admin/",
]
HDR_XFF_BENIGN = ["1.2.3.4", "10.0.0.1, 198.51.100.2", "203.0.113.7", "172.16.0.1",
                  "192.168.1.10", "198.51.100.14, 10.1.2.3"]


HDR_ATTACK_PATHS = [
    "/h/{i}", "/index.php", "/sql/sql/Less-20", "/api/v1/user",
    "/cgi-bin/login.cgi", "/a/b/c/d.php", "/member/profile/edit",
    "/backup/2026/admin/panel", "/v2/shop/cart/checkout",
    "/remote/login_ajax.php",
]


def _hdr_attack_rows():
    rows = []
    i = 0
    # 合规客户端 UA 池：攻击样本随机携带（模拟真实客户端必有 UA）
    UA_POOL = [
        "Mozilla/5.0 replay/1.0",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36",
        "curl/8.22.0", "Python-urllib/3.10", "python-requests/2.31.0", "Wget/1.20.3",
    ]
    for p in HDR_PARAMS:
        for tpl in HDR_PAYLOADS:
            for c in HDR_COLS[:3]:
                pl = tpl.format(p=p, c=c)
                path = HDR_ATTACK_PATHS[i % len(HDR_ATTACK_PATHS)].format(i=i)
                rows.append({"method": "GET", "path": path, "query": "", "body": "",
                             "cookie": pl,
                             "ua": UA_POOL[i % len(UA_POOL)],
                             "referer": f"https://example.com/page/{i % 7}",
                             "label": 1, "source": "report1-hdr-atk", "i": i})
                i += 1
    # Referer / XFF 攻击（也带组合头；UA 不进特征，仅作真实请求形态）
    for j, tpl in enumerate(HDR_PAYLOADS):
        pl = tpl.format(p=HDR_PARAMS[j % len(HDR_PARAMS)], c=HDR_COLS[0])
        rows.append({"method": "GET", "path": "/sql/sql/Less-20", "query": "", "body": "",
                     "referer": f"http://x/{j}?{pl.split('=', 1)[0]}={pl.split('=', 1)[1]}",
                     "ua": UA_POOL[j % len(UA_POOL)],
                     "cookie": HDR_COOKIE_BENIGN[j % len(HDR_COOKIE_BENIGN)],
                     "label": 1, "source": "report1-hdr-atk", "i": i})
        i += 1
        rows.append({"method": "GET", "path": f"/edge/{i}", "query": "", "body": "",
                     "headers": f"x-forwarded-for: {pl}",
                     "ua": UA_POOL[j % len(UA_POOL)],
                     "cookie": HDR_COOKIE_BENIGN[j % len(HDR_COOKIE_BENIGN)],
                     "label": 1, "source": "report1-hdr-atk", "i": i})
        i += 1
    return rows


# ---------------- UA 攻击：交给确定性规则（scope=ua），不进 AI 训练 ----------------
def ua_rules_eval():
    """UA 携带的 SQLi：模型刻意不看 UA，因此必须由 UA 作用域规则拦截。
    这里产出评估集（rules replay 用），不参与训练。"""
    atk = [
        ("1' or 1=1-- -", "or1eq1"), ("' OR '1'='1", "or_quote"),
        ("1' and 1=1-- -", "and1eq1"), ("-1' union select 1,2,3-- -", "union"),
        ("0'||'a'='a", "dbl_pipe"), ("1'||1", "dbl_pipe_num"),
        ("1' like '1%", "like"), ("1' or '1'='1'", "or_double"),
        ("0x27+or+1=1", "encoded_or"), ("1' and sleep(3)-- -", "sleep_and"),
        ("1%27+or+1%3D1", "enc_or"), ("1'<>'2", "ne_quote"),
    ]
    ben = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
        "curl/8.22.0", "Wget/1.21.4", "python-requests/2.31.0", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)",
    ]
    out = []
    for i, (v, name) in enumerate(atk):
        out.append({"method": "GET", "path": f"/ua/{i}", "query": "", "body": "",
                    "ua": v, "label": 1, "source": "report3-ua-eval", "case": name})
    for i, v in enumerate(ben):
        out.append({"method": "GET", "path": f"/ua-b/{i}", "query": "", "body": "",
                    "ua": v, "label": 0, "source": "report3-ua-eval-ben"})
    return out


def _hdr_benign_rows():
    """良性头部：**路径与攻击同池**（HDR_ATTACK_PATHS）——消除「路径=攻击」混淆
    （report4 §4.3：良性 Cookie 在 /sql/sql/Less-20 被误拦的根因）。"""
    rows = []
    i = 0
    # 组合型：UA + Cookie + Referer 同现（真实请求形态），铺在攻击同路径
    for u in HDR_UA_BENIGN:
        for _ in range(2):
            c = HDR_COOKIE_BENIGN[i % len(HDR_COOKIE_BENIGN)]
            r = HDR_REF_BENIGN[i % len(HDR_REF_BENIGN)]
            path = HDR_ATTACK_PATHS[i % len(HDR_ATTACK_PATHS)].format(i=i)
            rows.append({"method": "GET", "path": path, "query": "nav=1", "body": "",
                         "ua": u, "cookie": c, "referer": r, "label": 0,
                         "source": "report1-hdr-ok", "i": i})
            i += 1
    # 报告4 Cookie 矩阵良性值（显式回归种子），铺到攻击路径
    report_cookies = ["uname=1", "uname=Dumb", "x=1", "foo=bar", "foo=abcd",
                      "PHPSESSID=abc123", "sid=abc; lang=en", "pref=zh; theme=dark"]
    for c in report_cookies:
        path = HDR_ATTACK_PATHS[i % len(HDR_ATTACK_PATHS)].format(i=i)
        rows.append({"method": "GET", "path": path, "query": "", "body": "",
                     "cookie": c, "label": 0, "source": "report1-hdr-ok", "i": i})
        i += 1
    for c in HDR_COOKIE_BENIGN:
        path = HDR_ATTACK_PATHS[i % len(HDR_ATTACK_PATHS)].format(i=i)
        rows.append({"method": "GET", "path": path, "query": "", "body": "",
                     "cookie": c, "label": 0, "source": "report1-hdr-ok", "i": i})
        i += 1
    for x in HDR_XFF_BENIGN:
        path = HDR_ATTACK_PATHS[i % len(HDR_ATTACK_PATHS)].format(i=i)
        rows.append({"method": "GET", "path": path, "query": "", "body": "",
                     "headers": f"x-forwarded-for: {x}", "label": 0,
                     "source": "report1-hdr-ok", "i": i})
        i += 1
    return rows


# 海量良性头部（report4 §4.3 根修）：让「正常请求 + 良性 Cookie/UA/Referer」成为强先验。
# 221k 正常池头部全空，少量良性样本压不过「头部出现=可疑」的先验；
# 这里批量注入短值/常规值的良性 Cookie（含 uname=1/x=1/foo=bar 等报告值），铺满攻击路径。
def _hdr_benign_large(n: int = 1200):
    names = ["uname", "x", "foo", "a", "b", "id", "uid", "user", "token", "sid",
             "session", "PHPSESSID", "JSESSIONID", "lang", "theme", "pref", "notice",
             "visited", "_ga", "__cf_bm", "auth"]
    vals = ["1", "0", "2", "123", "42", "bar", "abc", "abcd", "Dumb", "ok", "yes",
            "dark", "zh-CN", "abc123", "deadbeef", "3f9c2b", "g7H2", "2026-12-01",
            "true", "false", "xyz789"]
    pools = (HDR_ATTACK_PATHS
             + ["/index.php", "/", "/list", "/profile", "/search", "/api/v1/items"])
    rows = []
    for i in range(n):
        name = names[i % len(names)]
        val = vals[(i * 7) % len(vals)]
        path = pools[i % len(pools)].format(i=i)
        r = {"method": "GET" if i % 4 else "POST",
             "path": path, "query": "nav=1" if i % 3 == 0 else "",
             "body": "q=1" if (i % 4 == 0 and i % 3 == 0) else "",
             "cookie": f"{name}={val}",
             "ua": HDR_UA_BENIGN[i % len(HDR_UA_BENIGN)],
             "referer": HDR_REF_BENIGN[(i * 3) % len(HDR_REF_BENIGN)] if i % 2 == 0 else "",
             "label": 0, "source": "report1-hdr-ok-large", "i": i}
        rows.append(r)
    return rows


def header_split(seed_train: int = 7, seed_eval: int = 97):
    """生成头部攻击/良性池，按确定性索引分成 train（85%）/ eval（15%），
    训练与留出取的是**同一生成器不同分片**，精确字符串必然互斥。"""
    import random as _r
    atk = _hdr_attack_rows()
    ben = _hdr_benign_rows()
    rng = _r.Random(seed_train)
    rng.shuffle(atk); rng.shuffle(ben)
    k_a = max(1, int(len(atk) * 0.85))
    k_b = max(1, int(len(ben) * 0.85))
    tr_atk, ev_atk = atk[:k_a], atk[k_a:]
    tr_ben, ev_ben = ben[:k_b], ben[k_b:]
    for r in tr_atk + tr_ben:
        r.pop("i", None)
    for r in ev_atk + ev_ben:
        r.pop("i", None)
        r["source"] = r["source"].replace("report1-hdr-atk", "report1-hdr-eval-atk") \
            .replace("report1-hdr-ok", "report1-hdr-eval-ben")
    return tr_atk, tr_ben, ev_atk, ev_ben


def main():
    rng = random.Random(20261210)

    atk = [{"method": "GET", "path": "/sql/sql/Less-1", "query": q, "body": "",
            "label": 1, "source": "report1-v3"} for q in attack_templates()]
    # 把 1/5 攻击放成 body 表单形态（query 留空，覆盖 body 走线）
    n_body = max(1, len(atk) // 5)
    rng.shuffle(atk)
    for i in range(n_body):
        atk[i]["method"] = "POST"
        atk[i]["body"] = atk[i]["query"]
        atk[i]["query"] = ""

    # benign：多个路径模板 × 抽样，防单一路径过拟合
    ben = [{"method": "GET", "path": p, "query": q, "body": "", "label": 0,
            "source": "report1-v3-benign"}
           for p in ["/search", "/find", "/api/query", "/list", "/f", "/index"]
           for q in rng.sample(benign_templates(), 10)]

    ev_atk = [{"method": m, "path": "/sql/sql/Less-1", "query": q, "body": "",
               "label": 1, "source": "report1-v3-eval"} for m, _, q in EVAL_ATTACK]
    ev_atk[-2]["method"] = "POST"
    ev_atk[-2]["body"] = "id=0'||id in (1,3)||'"
    ev_atk[-2]["query"] = ""
    ev_atk[-1]["method"] = "POST"
    ev_atk[-1]["body"] = "uname=1'||'a'='b"
    ev_atk[-1]["query"] = ""

    ev_ben = [{"method": "GET", "path": "/api/query", "query": q, "body": "",
               "label": 0, "source": "report1-v3-eval-benign"} for q in EVAL_BENIGN]

    for name, rows in (("attack_train", atk), ("benign_train", ben),
                       ("eval_attack", ev_atk), ("eval_benign", ev_ben)):
        path = os.path.join(OUT, f"{name}.jsonl")
        with open(path, "w", encoding="utf-8") as f:
            for r in rows:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        print(f"[out] {os.path.relpath(path, ROOT)}  {len(rows)} 行  "
              f"攻击={sum(1 for r in rows if r['label']==1)}  "
              f"良性={sum(1 for r in rows if r['label']==0)}")

    # ---- Phase B：头部注入面语料（规模化，train/eval 同源分片）----
    h_tr_atk, h_tr_ben, h_ev_atk, h_ev_ben = header_split()
    # report4 §4.3：海量良性头部（含短值 Cookie）只进 train，压平「头部出现=可疑」先验
    h_tr_ben = h_tr_ben + _hdr_benign_large(1200)
    for name, rows in (("header_attack_train", h_tr_atk), ("header_benign_train", h_tr_ben),
                       ("eval_header_attack", h_ev_atk), ("eval_header_benign", h_ev_ben)):
        path = os.path.join(OUT, f"{name}.jsonl")
        with open(path, "w", encoding="utf-8") as f:
            for r in rows:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        print(f"[out] {os.path.relpath(path, ROOT)}  {len(rows)} 行  "
              f"攻击={sum(1 for r in rows if r['label']==1)}  "
              f"良性={sum(1 for r in rows if r['label']==0)}")

    # ---- UA 攻击：规则评估集（不进 AI 训练）----
    ua_rows = ua_rules_eval()
    for name, rows in (("rules_ua_eval", ua_rows),):
        path = os.path.join(OUT, f"{name}.jsonl")
        with open(path, "w", encoding="utf-8") as f:
            for r in rows:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        print(f"[out] {os.path.relpath(path, ROOT)}  {len(rows)} 行  "
              f"攻击={sum(1 for r in rows if r['label']==1)}  "
              f"良性={sum(1 for r in rows if r['label']==0)}")


if __name__ == "__main__":
    main()