# -*- coding: utf-8 -*-
"""用最终规则集（110 条）重生成 policy v60（阈值 0.4207），testvec/shap 同步，重启后复测。"""
import os
import sys
import json
import pathlib
import subprocess

PROJ = pathlib.Path(r"F:\waf\python")
sys.path.insert(0, str(PROJ))
from service import db                       # noqa: E402
from service import proxy_manager as pm      # noqa: E402

ART = PROJ / "artifacts"
PY = sys.executable
NEW_THR = 0.4207

def _sh(args, cwd=None, timeout=900):
    r = subprocess.run(args, capture_output=True, text=True, errors="replace",
                       cwd=cwd, timeout=timeout)
    return r.returncode, r.stdout, r.stderr

db.init()
sup_dirs = [p for p in os.listdir(ART / "models" / "supervised") if "gen-000" in p]
# 用当前 active 快照（含校准池）== gen-0010（记录名 gen-00010 或 gen-0010）
act = None
with db.session():
    conn = db.connect()
    cur = conn.execute("SELECT snapshot_dir FROM model_registry "
                       "WHERE channel='supervised' AND status='active'")
    r = cur.fetchone()
    act = r["snapshot_dir"] if r else None
if not act:
    raise SystemExit("no active supervised snapshot")
snap = ART / act
print("用快照:", snap)

rc, so, se = _sh([PY, "-X", "utf8", str(PROJ / "thresholds.py"),
                  "--pool", "file:" + str(snap / "calibration_pool.jsonl"),
                  "--train-keys", str(snap / "training_keys.txt"),
                  "--xgb-onnx", str(ART / "xgboost_v20261015_001.onnx"),
                  "--xgb-meta", str(ART / "xgboost_meta.json"),
                  "--xgb-artifact-name", "xgboost_v20261015_001.onnx",
                  "--iforest-onnx", str(ART / "iforest_lean_v20261015_001.onnx"),
                  "--iforest-artifact-name", "iforest_lean_v20261015_001.onnx",
                  "--fpr", "0.01", "--zero-day", "on",
                  "--rules", str(ART / "rules_authoritative.json"),
                  "--version", "60", "--no-testvec",
                  "--out", str(ART / "decision_policy.json")])
print(so[-700:] or se[-500:])
pol = json.load(open(ART / "decision_policy.json", encoding="utf-8"))
pol["supervised"]["threshold"] = NEW_THR
pol["supervised"]["target_fpr"] = "0.001"
json.dump(pol, open(ART / "decision_policy.json", "w", encoding="utf-8"),
          ensure_ascii=False, indent=2)
print("policy v", pol.get("version"), "阈值->", NEW_THR,
      "rules.sha=", (pol.get("rules") or {}).get("ruleset_sha1_16"))

_sh([PY, "-X", "utf8", str(PROJ / "export_testvec.py")], cwd=PROJ)
_sh([PY, "-X", "utf8", str(PROJ / "export_shap_ref.py")], cwd=PROJ)
rc, so, se = _sh([r"E:\waf-target\release\waf-ai-proto.exe"], cwd=r"F:\waf\rust", timeout=300)
print("\n".join([l for l in so.splitlines() if "一致率" in l or "融合" in l][-3:]) or so[-600:])

if pm.status().get("running"):
    pm.stop("opencode", force=True)
r = pm.start("opencode", force=True)
print("restarted pid:", r.get("pid"), "block_mode:", r.get("block_mode"))
# 等 8s（规则/策略热载就绪）
import time
time.sleep(8)
for script in ("report4_cases.py", "replay_live_final.py"):
    rc, so, se = _sh([PY, "-X", "utf8", str(PROJ / script)], cwd=PROJ, timeout=300)
    print(f"\n--- {script} rc={rc} ---")
    print(so)