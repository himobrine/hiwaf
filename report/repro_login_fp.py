# -*- coding: utf-8 -*-
"""复现 /dvwa/login.php 误封：规则通道(权威 Rust) + 模型通道(112 维) 逐层定位。"""
import json, os, subprocess, sys, tempfile
sys.path.insert(0, r"F:\waf\python")
import numpy as np
import onnxruntime as ort
from features import FeatureExtractor
from eval_bypass_v3 import probs  # 复用批次打分

BIN = r"E:\waf-target\release\waf-ai-proto.exe"
ART = r"F:\waf\python\artifacts"
RULES = os.path.join(ART, "rules_authoritative.json")
POL = json.load(open(os.path.join(ART, "decision_policy.json"), encoding="utf-8"))
XGB = os.path.join(ART, "xgboost_v20261015_001.onnx")
IFO = os.path.join(ART, "iforest_lean_v20261015_001.onnx")

CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")

REQS = [
    ("login_get", dict(method="GET", path="/dvwa/login.php", query="", body="")),
    ("login_get_param", dict(method="GET", path="/dvwa/login.php", query="Login=Login", body="")),
    ("login_post", dict(method="POST", path="/dvwa/login.php", query="", body="username=admin&password=password&Login=Login")),
    ("login_post_sec", dict(method="POST", path="/dvwa/login.php", query="", body="username=admin&password=password&user_token=abc&Login=Login")),
    ("index_get", dict(method="GET", path="/dvwa/index.php", query="", body="")),
    ("xss_page", dict(method="GET", path="/dvwa/vulnerabilities/xss_r/", query="name=foo", body="")),
]

fx = FeatureExtractor(version="v4")
sess = ort.InferenceSession(XGB, providers=["CPUExecutionProvider"])
sess_ifo = ort.InferenceSession(IFO, providers=["CPUExecutionProvider"])
sup_thr = float(POL["supervised"]["threshold"])
zd_thr = float(POL["zero_day"]["threshold"])
mw = float((POL.get("rules") or {}).get("min_weight_to_block") or 1.0)

rows = []
for i, (name, kw) in enumerate(REQS):
    rows.append({"id": f"c{i}", "pool": "repro",
                 "method": kw["method"], "path": kw["path"], "query": kw["query"],
                 "body": kw["body"], "ua": CHROME, "referer": "", "cookie": ""})

with tempfile.TemporaryDirectory() as td:
    inp, out = os.path.join(td, "i.jsonl"), os.path.join(td, "o.jsonl")
    with open(inp, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    p = subprocess.run([BIN, "rules", "replay", "--rules", RULES, "--in", inp, "--out", out],
                       capture_output=True, text=True, errors="replace", timeout=600)
    rule_res = {}
    for line in open(out, encoding="utf-8"):
        o = json.loads(line)
        rule_res[o["id"]] = o

for (name, kw), rid in zip(REQS, [f"c{i}" for i in range(len(REQS))]):
    ro = rule_res[rid]
    # 规则通道汇总（block 权重）
    hits = ro.get("hits") or []
    blk_w = float(ro.get("block_weight") or 0.0)
    rl_act = "block" if blk_w + 1e-9 >= mw else ("alert" if any(h.get("action") == "alert" for h in hits) else "allow")
    # 模型通道
    r = {"method": kw["method"], "path": kw["path"], "query": kw["query"], "body": kw["body"],
         "cookie": "", "ua": CHROME, "referer": "", "headers": ""}
    X = np.asarray(fx.transform(r), dtype=np.float32)[None, :]
    pa = probs(sess, X)[0]
    sup_s = float(1.0 - pa[0])
    e = sess_ifo.run(None, {sess_ifo.get_inputs()[0].name: X})[0].ravel()
    zd_s = float(-e[0])
    sup_flag = sup_s >= sup_thr
    # 融合（决策策略）：规则 block 优先；否则监督 block
    fused = "block" if rl_act == "block" else ("block" if sup_flag else "allow")
    print(f"\n=== {name}  {kw['method']} {kw['path']}?{kw['query']}")
    print(f"  规则: act={rl_act:5} block_weight={blk_w:.2f} hits={[h['rule'] for h in hits]}")
    print(f"  监督: score={sup_s:.4f} thr={sup_thr:.4f} {'FLAG' if sup_flag else 'ok'}")
    print(f"  零日: score={zd_s:.4f} thr={zd_thr:.4f} {'cross' if zd_s>=zd_thr else 'ok'}")
    print(f"  融合: {fused}")