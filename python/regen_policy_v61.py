# -*- coding: utf-8 -*-
"""report5 收尾：policy v61（113 规则）+ testvec/shap + 门禁。"""
import json, os, subprocess, sys
sys.path.insert(0, r"F:\waf\python")
from service import db

PROJ = r"F:\waf\python"
ART = os.path.join(PROJ, "artifacts")
PY = sys.executable

def _sh(args, cwd=None, timeout=900):
    r = subprocess.run(args, capture_output=True, text=True, errors="replace", cwd=cwd, timeout=timeout)
    return r.returncode, r.stdout, r.stderr

db.init()
with db.session():
    conn = db.connect()
    cur = conn.execute("SELECT snapshot_dir FROM model_registry "
                       "WHERE channel='supervised' AND status='active'")
    snap = os.path.join(ART, cur.fetchone()[0])
print("snap:", snap)
rc, so, se = _sh([PY, "-X", "utf8", os.path.join(PROJ, "thresholds.py"),
                  "--pool", "file:" + os.path.join(snap, "calibration_pool.jsonl"),
                  "--train-keys", os.path.join(snap, "training_keys.txt"),
                  "--xgb-onnx", os.path.join(ART, "xgboost_v20261015_001.onnx"),
                  "--xgb-meta", os.path.join(ART, "xgboost_meta.json"),
                  "--xgb-artifact-name", "xgboost_v20261015_001.onnx",
                  "--iforest-onnx", os.path.join(ART, "iforest_lean_v20261015_001.onnx"),
                  "--iforest-artifact-name", "iforest_lean_v20261015_001.onnx",
                  "--fpr", "0.01", "--zero-day", "on",
                  "--rules", os.path.join(ART, "rules_authoritative.json"),
                  "--version", "61", "--no-testvec",
                  "--out", os.path.join(ART, "decision_policy.json")])
print(so[-700:] or se[-500:])
pol = json.load(open(os.path.join(ART, "decision_policy.json"), encoding="utf-8"))
pol["supervised"]["threshold"] = 0.4207
pol["supervised"]["target_fpr"] = "0.001"
json.dump(pol, open(os.path.join(ART, "decision_policy.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=2)
print("policy v", pol.get("version"), "rules.sha:", (pol.get("rules") or {}).get("ruleset_sha1_16"))
_sh([PY, "-X", "utf8", os.path.join(PROJ, "export_testvec.py")], cwd=PROJ)
_sh([PY, "-X", "utf8", os.path.join(PROJ, "export_shap_ref.py")], cwd=PROJ)
rc, so, se = _sh([r"E:\waf-target\release\waf-ai-proto.exe"], cwd=r"F:\waf\rust", timeout=300)
print("\n".join([l for l in so.splitlines() if "BIT-EXACT" in l or "一致率" in l][-3:]) or so[-600:])