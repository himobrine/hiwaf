# -*- coding: utf-8 -*-
"""UA 不变性回归（report3 修复的门禁项之一）。

断言：同一请求仅改 User-Agent（curl/Wget/python-requests/无UA/Chrome/Firefox），
模型**逐位判分必须完全一致**（UA 不进特征 ⇒ 构造级不变）。任意不一致返回非零退出码。

用法：
    py -3.10 -X utf8 ua_invariance.py [model.onnx路径]
    :: 默认用现役槽 artifacts/xgboost_v20261015_001.onnx
"""
import os
import sys

import numpy as np
import onnxruntime as ort

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from features import FeatureExtractor  # noqa: E402

DEFAULT_MODEL = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             "artifacts", "xgboost_v20261015_001.onnx")

UAS = ["curl/8.22.0", "Wget/1.21.4", "python-requests/2.31.0", "",
       "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
       "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0"]

CASES = [
    ("url_quote",    dict(method="GET",  path="/sql/sql/Less-1/",  query="id=1'")),
    ("url_union",    dict(method="GET",  path="/sql/sql/Less-1/",  query="id=-1 union select 1,2,3")),
    ("url_dblpipe",  dict(method="GET",  path="/sql/sql/Less-1/",  query="id=999'||'a'='a")),
    ("cookie_quote", dict(method="GET",  path="/sql/sql/Less-20/", cookie="uname=1'")),
    ("cookie_or",    dict(method="GET",  path="/sql/sql/Less-20/", cookie="uname=1' or 1=1-- -")),
    ("referer_or",   dict(method="POST", path="/sql/sql/Less-19/", body="uname=Dumb&passwd=Dumb",
                          referer="http://x/1' or 1=1-- -")),
    ("xff_classic",  dict(method="GET",  path="/sql/sql/Less-1/",  query="id=1",
                          headers="x-forwarded-for: 1' or 1=1-- -")),
]


def main() -> int:
    model = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_MODEL
    sess = ort.InferenceSession(model, providers=["CPUExecutionProvider"])
    # 按 ONNX 输入维度选特征版本：96=v3（现役旧代际）/ 112=v4（report10 升维）
    in_dim = int(sess.get_inputs()[0].shape[1])
    fx = FeatureExtractor(version="v6" if in_dim >= 128 else ("v5" if in_dim >= 120 else ("v4" if in_dim >= 112 else "v3")))
    ok_all = True
    for name, kw in CASES:
        scores = []
        for ua in UAS:
            r = {"method": kw["method"], "path": kw["path"], "query": kw.get("query", ""),
                 "body": kw.get("body", ""), "cookie": kw.get("cookie", ""),
                 "ua": ua, "referer": kw.get("referer", ""), "headers": kw.get("headers", "")}
            X = np.asarray(fx.transform(r), dtype=np.float32)[None, :]
            out = sess.run(None, {sess.get_inputs()[0].name: X})
            for o in out:
                if len(o.shape) == 2 and o.shape[1] == 5:
                    p = o / o.sum(axis=1, keepdims=True)
                    scores.append(float(1 - p[0][0]))
        ok = (max(scores) - min(scores)) < 1e-12
        ok_all = ok_all and ok
        print(f"  {name:14} UA×{len(UAS)} {'OK（逐位一致）' if ok else 'DIFF! ' + str(scores)}")
    print("[ua_invariance]", "PASS" if ok_all else "FAIL")
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())