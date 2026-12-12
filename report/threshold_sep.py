# -*- coding: utf-8 -*-
"""确认良/攻分数分离，测保守阈值对 DVWA 良性 + 全部历史攻击语料的效果。"""
import json, os, sys, glob
sys.path.insert(0, r"F:\waf\python")
import numpy as np
import onnxruntime as ort
from features import FeatureExtractor
from eval_bypass_v3 import probs

ART = r"F:\waf\python\artifacts"
CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")

fx = FeatureExtractor(version="v4")
sess = ort.InferenceSession(os.path.join(ART, "xgboost_v20261015_001.onnx"),
                            providers=["CPUExecutionProvider"])
THR = 0.42  # 现役监督阈值（v3 一致口径，登录误封修复）


def judge_ok(name, req):
    X = np.asarray(fx.transform({**req, "cookie": "", "ua": CHROME,
                                 "referer": "", "headers": ""}), dtype=np.float32)[None, :]
    p = probs(sess, X)[0]
    s = float(1.0 - p[0])
    return s, (s >= THR)


print("=== DVWA 良性（应全部放行）===")
bad = 0
for n, r in DVWA_BENIGN:
    s, blk = judge_ok(n, r)
    if blk:
        bad += 1
    print(f"  {'BLOCK!' if blk else 'allow '} {n:20} score={s:.4f}")
print(f"[dvwa-benign] 误封 {bad}/{len(DVWA_BENIGN)}  (阈值 {THR})")

print(f"\n=== 攻击语料 n={len(ATK)}（按 0.42 漏放）===")
miss = [s for s in atk if s < THR]
print(f"  漏放 {len(miss)}/{len(atk)}  min_atk={min(atk):.4f}")
for thr in (0.20, 0.42, 0.50):
    m = sum(1 for s in atk if s < thr)
    print(f"  thr={thr:.2f}: 漏放 {m}/{len(atk)}")

def score_of(req):
    X = np.asarray(fx.transform(req), dtype=np.float32)[None, :]
    p = probs(sess, X)[0]
    return float(1.0 - p[0])

# ---- DVWA 真实良性形态（登录/页面/功能页，无攻击）----
DVWA_BENIGN = [
    ("login_get", dict(method="GET", path="/dvwa/login.php", query="", body="")),
    ("login_Login=Login", dict(method="GET", path="/dvwa/login.php", query="Login=Login", body="")),
    ("login_Login=", dict(method="GET", path="/dvwa/login.php", query="Login=", body="")),
    ("login_user_token", dict(method="GET", path="/dvwa/login.php", query="user_token=abc123", body="")),
    ("login_id=1", dict(method="GET", path="/dvwa/login.php", query="id=1", body="")),
    ("login_post", dict(method="POST", path="/dvwa/login.php", query="", body="username=admin&password=password&Login=Login")),
    ("login_post_token", dict(method="POST", path="/dvwa/login.php", query="", body="username=admin&password=password&user_token=abc&Login=Login")),
    ("index", dict(method="GET", path="/dvwa/index.php", query="", body="")),
    ("logout", dict(method="GET", path="/dvwa/logout.php", query="", body="")),
    ("security", dict(method="GET", path="/dvwa/security.php", query="", body="")),
    ("xss_r_name", dict(method="GET", path="/dvwa/vulnerabilities/xss_r/", query="name=foo", body="")),
    ("xss_r_empty", dict(method="GET", path="/dvwa/vulnerabilities/xss_r/", query="name=", body="")),
    ("sqli_page", dict(method="GET", path="/dvwa/vulnerabilities/sqli/", query="", body="")),
    ("upload_page", dict(method="GET", path="/dvwa/vulnerabilities/upload/", query="", body="")),
]
# ---- 历史攻击语料（label != 0）----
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
ATK = ATK[:4000]

ben = [(n, score_of({**r, "cookie": "", "ua": CHROME, "referer": "", "headers": ""})) for n, r in DVWA_BENIGN]
atk = [score_of({k: (r.get(k) or "") for k in ("method", "path", "query", "body")}
                | {"cookie": "", "ua": CHROME, "referer": "", "headers": ""}) for r in ATK]

print("=== DVWA 良性 ===")
for n, s in ben:
    print(f"  {n:20} score={s:.4f}")
print(f"  max_benign = {max(s for _, s in ben):.4f}")
print(f"\n=== 攻击语料 n={len(atk)} ===")
print(f"  min_attack = {min(atk):.4f}   p10={np.quantile(atk,0.1):.4f}  median={np.median(atk):.4f}")
for thr in (0.20, 0.40, 0.50, 0.80):
    miss = sum(1 for s in atk if s < thr)
    print(f"  thr={thr:.2f}: 攻击漏放 {miss}/{len(atk)} ({miss/len(atk)*100:.1f}%)  "
          f"DVWA良性与阈值冲突数={sum(1 for _,s in ben if s>=thr)}")