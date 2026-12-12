# -*- coding: utf-8 -*-
"""部署 gen-0011（report4：良性头部先验 + 误杀消除）。promote / policy v59 / 门禁 / 重启。"""
import os
import sys
import json
import shutil
import pathlib
import subprocess

PROJ = pathlib.Path(r"F:\waf\python")
sys.path.insert(0, str(PROJ))
from service import db                       # noqa: E402
from service import proxy_manager as pm      # noqa: E402
from service import model_registry as mr     # noqa: E402

ART = PROJ / "artifacts"
STAGE = ART / "staging" / "waf2026_v3f"
PY = sys.executable
NEW_THR = 0.4207

def _sh(args, cwd=None, timeout=900):
    r = subprocess.run(args, capture_output=True, text=True, errors="replace",
                       cwd=cwd, timeout=timeout)
    return r.returncode, r.stdout, r.stderr

db.init()
print("== 1) 登记 gen-0011 ==")
bak = ART / "staging" / "waf2026_v3f_bak"
shutil.rmtree(bak, ignore_errors=True)
shutil.copytree(STAGE, bak)
row = None
with db.session():
    row = mr.register_from_staging(task_id=None, kind="train_realdata", actor="opencode",
                                   staging_dir=str(STAGE), inherit_mode="off",
                                   variant="official")
print("   gen:", (row or {}).get("generation"), "id:", (row or {}).get("id"),
      "sha:", (row or {}).get("sha1_16"))
if row is None:
    raise SystemExit("登记失败")
gen = int(row["id"])

print("== 2) 激活 + promote 现役槽 ==")
snap = ART / row["snapshot_dir"]
bdir = ART / "switch_backup" / "v3_gen11_promote"
bdir.mkdir(parents=True, exist_ok=True)
for f in ("xgboost_v20261015_001.onnx", "xgboost_meta.json", "xgb_model.json", "xgb_trees.json"):
    if (ART / f).exists():
        shutil.copy2(ART / f, bdir / f)
for src, dst in ((snap / "model.onnx", "xgboost_v20261015_001.onnx"),
                 (snap / "xgboost_meta.json", "xgboost_meta.json"),
                 (snap / "xgb_model.json", "xgb_model.json"),
                 (snap / "xgb_trees.json", "xgb_trees.json")):
    shutil.copy2(src, ART / dst)
    print("   promote:", dst)
with db.session():
    now = db.now_ms()
    db.execute("UPDATE model_registry SET status='archived', retired_at=?, updated_at=? "
               "WHERE channel='supervised' AND status='active' AND id<>?",
               (now, now, gen))
    db.execute("UPDATE model_registry SET status='active', activated_at=?, updated_at=? "
               "WHERE id=?", (now, now, gen))

print("== 3) 策略 v59（101 规则；阈值 -> 0.4207）==")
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
                  "--version", "59", "--no-testvec",
                  "--out", str(ART / "decision_policy.json")])
print(so[-700:] or se[-500:])
pol = json.load(open(ART / "decision_policy.json", encoding="utf-8"))
pol["supervised"]["threshold"] = NEW_THR
pol["supervised"]["target_fpr"] = "0.001"
json.dump(pol, open(ART / "decision_policy.json", "w", encoding="utf-8"),
          ensure_ascii=False, indent=2)
print("   policy v", pol.get("version"), "阈值->", NEW_THR)

print("== 4) testvec + shap + 门禁 ==")
_sh([PY, "-X", "utf8", str(PROJ / "export_testvec.py")], cwd=PROJ)
_sh([PY, "-X", "utf8", str(PROJ / "export_shap_ref.py")], cwd=PROJ)
rc, so, se = _sh([r"E:\waf-target\release\waf-ai-proto.exe"], cwd=r"F:\waf\rust", timeout=300)
key = [l for l in so.splitlines() if "BIT-EXACT" in l or "一致率" in l or "融合" in l]
print("\n".join(key[-4:]) if key else (so[-800:]))

print("== 5) 重启 ==")
if pm.status().get("running"):
    pm.stop("opencode", force=True)
r = pm.start("opencode", force=True)
print("   running:", r.get("running"), "pid:", r.get("pid"),
      "block_mode:", r.get("block_mode"))
for script in ("report4_cases.py", "replay_live_final.py", "ua_invariance.py"):
    rc, so, se = _sh([PY, "-X", "utf8", str(PROJ / script)], cwd=PROJ, timeout=300)
    print(f"\n--- {script} rc={rc} ---")
    print(so)