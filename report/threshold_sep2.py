# -*- coding: utf-8 -*-
"""复验 login.php 误封修复：DVWA 良性全放行 + 攻击语料在现役阈值 0.42 下漏放统计。"""
import json, os, sys, glob
sys.path.insert(0, r"F:\waf\python")
import numpy as np
import onnxruntime as ort
from features import FeatureExtractor
from eval_bypass_v3 import probs

ART = r"F:\waf\python\artifacts"
THR = 0.42  # 现役监督阈值（v3 一致口径）
CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")

fx = FeatureExtractor(version="v4")
sess = ort.InferenceSession(os.path.join(ART, "xgboost_v20261015_001.onnx"),
                            providers=["CPUExecutionProvider"])


def score_of(method, path, query="", body=""):
    r = {"method": method, "path": path, "query": query, "body": body,
         "cookie": "", "ua": CHROME, "referer": "", "headers": ""}
    X = np.asarray(fx.transform(r), dtype=np.float32)[None, :]
    p = probs(sess, X)[0]
    return float(1.0 - p[0])


# ---------------- DVWA 真实良性 ----------------
DVWA = [
    ("login_get", "GET", "/dvwa/login.php", "", ""),
    ("login_Login=Login", "GET", "/dvwa/login.php", "Login=Login", ""),
    ("login_Login=", "GET", "/dvwa/login.php", "Login=", ""),
    ("login_user_token", "GET", "/dvwa/login.php", "user_token=abc123", ""),
    ("login_id=1", "GET", "/dvwa/login.php", "id=1", ""),
    ("login_remember", "GET", "/dvwa/login.php", "remember=1", ""),
    ("login_post", "POST", "/dvwa/login.php", "", "username=admin&password=password&Login=Login"),
    ("login_post_token", "POST", "/dvwa/login.php", "", "username=admin&password=password&user_token=abc&Login=Login"),
    ("index", "GET", "/dvwa/index.php", "", ""),
    ("logout", "GET", "/dvwa/logout.php", "", ""),
    ("security", "GET", "/dvwa/security.php", "", ""),
    ("security_level", "GET", "/dvwa/security.php", "security=low", ""),
    ("setup", "GET", "/dvwa/setup.php", "", ""),
    ("about", "GET", "/dvwa/about.php", "", ""),
    ("help", "GET", "/dvwa/help.php", "", ""),
    ("instructions", "GET", "/dvwa/instructions.php", "", ""),
    ("xss_r_name", "GET", "/dvwa/vulnerabilities/xss_r/", "name=foo", ""),
    ("xss_r_empty", "GET", "/dvwa/vulnerabilities/xss_r/", "name=", ""),
    ("xss_r_admin", "GET", "/dvwa/vulnerabilities/xss_r/", "name=admin", ""),
    ("xss_s", "GET", "/dvwa/vulnerabilities/xss_s/", "", ""),
    ("xss_d_default", "GET", "/dvwa/vulnerabilities/xss_d/", "default=English", ""),
    ("sqli_page", "GET", "/dvwa/vulnerabilities/sqli/", "", ""),
    ("sqli_id", "GET", "/dvwa/vulnerabilities/sqli/", "id=1&Submit=Submit", ""),
    ("sqli_blind", "GET", "/dvwa/vulnerabilities/sqli_blind/", "id=1&Submit=Submit", ""),
    ("upload", "GET", "/dvwa/vulnerabilities/upload/", "", ""),
    ("exec", "GET", "/dvwa/vulnerabilities/exec/", "", ""),
    ("csrf", "GET", "/dvwa/vulnerabilities/csrf/", "", ""),
    ("fi", "GET", "/dvwa/vulnerabilities/fi/", "", ""),
    ("csp", "GET", "/dvwa/vulnerabilities/csp/", "csp=1", ""),
    ("js_page", "GET", "/dvwa/vulnerabilities/javascript/", "", ""),
    ("css", "GET", "/dvwa/dvwa/css/main.css", "v=1.0", ""),
    ("logo", "GET", "/dvwa/dvwa/images/logo.png", "", ""),
    ("favicon", "GET", "/dvwa/favicon.ico", "", ""),
    ("captcha", "GET", "/dvwa/vulnerabilities/captcha/", "", ""),
    ("change_pw", "GET", "/dvwa/change_password.php", "", ""),
]

# ---------------- 历史攻击语料 ----------------
ATK = []
for p in glob.glob(r"F:\waf\traindata\*.jsonl") + glob.glob(r"F:\waf\traindata\*\*.jsonl"):
    for line in open(p, encoding="utf-8"):
        line = line.strip()
        if not line:
            continue
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if int(r.get("label", 0)) not in (1, 2, 3, 4):
            continue
        ATK.append(r)
ATK = ATK[:5000]

print(f"=== DVWA 良性（阈值 {THR}，应全部放行）===")
bad = 0
for n, m, path, q, b in DVWA:
    s = score_of(m, path, q, b)
    blk = s >= THR
    bad += 1 if blk else 0
    print(f"  {'BLOCK!' if blk else 'allow '} {n:22} score={s:.4f}")
print(f"\n[dvwa-benign] 误封 {bad}/{len(DVWA)}")

atk_s = []
for r in ATK:
    atk_s.append(score_of(r.get("method", "GET"), r.get("path", ""),
                          r.get("query", ""), r.get("body", "")))
atk = np.asarray(atk_s)
print(f"\n=== 攻击语料 n={len(atk)} ===")
print(f"  min={atk.min():.4f} p5={np.quantile(atk,0.05):.4f} "
      f"median={np.median(atk):.4f} p95={np.quantile(atk,0.95):.4f}")
for thr in (0.10, 0.20, 0.42, 0.50):
    m = int((atk < thr).sum())
    print(f"  thr={thr:.2f}: 攻击漏放 {m}/{len(atk)} ({m/len(atk)*100:.1f}%)")