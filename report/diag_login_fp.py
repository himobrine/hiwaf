# -*- coding: utf-8 -*-
"""对比 login.php 上 `?Login=Login` 与常见参数形态的判定差异，看是哪个特征顶上去。"""
import json, os, sys
sys.path.insert(0, r"F:\waf\python")
import numpy as np
import onnxruntime as ort
from features import FeatureExtractor

ART = r"F:\waf\python\artifacts"
CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")

CASES = [
    ("baseline 无参数", "GET", "/dvwa/login.php", "", ""),
    ("Login=Login", "GET", "/dvwa/login.php", "Login=Login", ""),
    ("login=test", "GET", "/dvwa/login.php", "login=test", ""),
    ("Log in=in", "GET", "/dvwa/login.php", "Log%20in=in", ""),
    ("user=admin", "GET", "/dvwa/login.php", "user=admin", ""),
    ("empty value", "GET", "/dvwa/login.php", "Login=", ""),
    ("foo=foo", "GET", "/dvwa/login.php", "foo=foo", ""),
    ("id=1", "GET", "/dvwa/login.php", "id=1", ""),
    ("POST form", "POST", "/dvwa/login.php", "", "username=admin&password=password&Login=Login"),
    ("xss_r?name=foo", "GET", "/dvwa/vulnerabilities/xss_r/", "name=foo", ""),
    ("index ok", "GET", "/dvwa/index.php", "", ""),
]

fx = FeatureExtractor(version="v4")
sess = ort.InferenceSession(os.path.join(ART, "xgboost_v20261015_001.onnx"),
                            providers=["CPUExecutionProvider"])
for name, m, path, q, b in CASES:
    r = {"method": m, "path": path, "query": q, "body": b,
         "cookie": "", "ua": CHROME, "referer": "", "headers": ""}
    X = np.asarray(fx.transform(r), dtype=np.float32)[None, :]
    out = sess.run(None, {sess.get_inputs()[0].name: X})
    p = None
    for o in out:
        if len(o.shape) == 2 and o.shape[1] == 5:
            p = o / o.sum(axis=1, keepdims=True)
    sup_s = float(1.0 - p[0][0])
    vec = fx.transform(r)
    # 打印非零可疑特征（值 > 0 的结构/关键词特征）
    sus = {fx.names[i]: round(v, 4) for i, v in enumerate(vec)
           if v != 0 and (fx.names[i].endswith("_flag") or "_r" in fx.names[i] or "present" in fx.names[i])}

    print(f"{name:16} score={sup_s:.4f}  {'FLAG>>' if sup_s >= 0.0045 else '     '} sus={json.dumps(sus, ensure_ascii=False)}")