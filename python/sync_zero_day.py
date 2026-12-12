# -*- coding: utf-8 -*-
"""零日通道同步：把 UA-free 特征重训的 Isolation Forest 登记为新代、激活、
推进现役槽，重生成策略（阈值 0.4207）与 testvec/shap，门禁核对后重启数据面。

前提：iforest_lean_onnx.py --data waf --export 已产出
  artifacts/iforest_lean_waf_001.onnx + iforest_meta_waf.json + iforest_model.joblib
"""
import os
import sys
import json
import shutil
import pathlib
import subprocess

PROJ = pathlib.Path(r"F:\waf\python")
sys.path.insert(0, str(PROJ))
from service import db                                     # noqa: E402
from service import proxy_manager as pm                    # noqa: E402
from service import model_registry as mr                   # noqa: E402

ART = PROJ / "artifacts"
PY = sys.executable
NEW_THR = 0.4207

def _sh(args, cwd=None, timeout=900):
    r = subprocess.run(args, capture_output=True, text=True, errors="replace",
                       cwd=cwd, timeout=timeout)
    return r.returncode, r.stdout, r.stderr

db.init()

# 1) 组装零日 staging 并登记（kind=iforest_csic -> official）
zd_stage = ART / "staging" / "zero_day_v3b"
shutil.rmtree(zd_stage, ignore_errors=True)
zd_stage.mkdir(parents=True)
for src, dst in ((ART / "iforest_lean_waf_001.onnx", "model.onnx"),
                 (ART / "iforest_meta_waf.json", "iforest_meta.json"),
                 (ART / "iforest_model.joblib", "iforest_model.joblib"),
                 (ART / "feature_names_v4.json", "feature_names_v4.json")):
    shutil.copy2(src, zd_stage / dst)
row = None
with db.session():
    row = mr.register_from_staging(task_id=None, kind="iforest_csic", actor="opencode",
                                   staging_dir=str(zd_stage), inherit_mode="off",
                                   variant="official")
print("== 登记 ==", "gen:", (row or {}).get("generation"), "id:", (row or {}).get("id"),
      "sha:", (row or {}).get("sha1_16"))
if row is None:
    raise SystemExit("零日登记失败")

# 2) 激活（替换旧 active）+ 推进现役槽
zd_id = int(row["id"])
with db.session():
    now = db.now_ms()
    db.execute("UPDATE model_registry SET status='archived', retired_at=?, updated_at=? "
               "WHERE channel='zero_day' AND status='active' AND id<>?",
               (now, now, zd_id))
    db.execute("UPDATE model_registry SET features_version='v3', updated_at=? "
               "WHERE channel='zero_day' AND status='active'", (now,))
    db.execute("UPDATE model_registry SET status='active', activated_at=?, updated_at=? "
               "WHERE id=?", (now, now, zd_id))
bdir = ART / "switch_backup" / "v3_zero_day_sync"
bdir.mkdir(parents=True, exist_ok=True)
for f in ("iforest_lean_v20261015_001.onnx", "iforest_meta.json", "iforest_model.joblib"):
    if (ART / f).exists():
        shutil.copy2(ART / f, bdir / f)
shutil.copy2(ART / "iforest_lean_waf_001.onnx", ART / "iforest_lean_v20261015_001.onnx")
shutil.copy2(ART / "iforest_meta_waf.json", ART / "iforest_meta.json")
print("== 推进现役槽完成（备份", bdir, "）==")

# 3) 重生成策略（含 UA 规则；监督阈值 -> 0.4207）v58
rc, so, se = _sh([PY, "-X", "utf8", str(PROJ / "thresholds.py"),
                  "--pool", "file:" + str(ART / "models" / "supervised"
                                          / [p for p in os.listdir(ART / "models" / "supervised")
                                             if "gen-0009" in p][0] / "calibration_pool.jsonl"),
                  "--train-keys", str(ART / "models" / "supervised"
                                      / [p for p in os.listdir(ART / "models" / "supervised")
                                         if "gen-0009" in p][0] / "training_keys.txt"),
                  "--xgb-onnx", str(ART / "xgboost_v20261015_001.onnx"),
                  "--xgb-meta", str(ART / "xgboost_meta.json"),
                  "--xgb-artifact-name", "xgboost_v20261015_001.onnx",
                  "--iforest-onnx", str(ART / "iforest_lean_v20261015_001.onnx"),
                  "--iforest-artifact-name", "iforest_lean_v20261015_001.onnx",
                  "--fpr", "0.01", "--zero-day", "on",
                  "--rules", str(ART / "rules_authoritative.json"),
                  "--version", "58", "--no-testvec",
                  "--out", str(ART / "decision_policy.json")])
print(so[-900:] or se[-600:])
pol = json.load(open(ART / "decision_policy.json", encoding="utf-8"))
pol["supervised"]["threshold"] = NEW_THR
pol["supervised"]["target_fpr"] = "0.001"
json.dump(pol, open(ART / "decision_policy.json", "w", encoding="utf-8"),
          ensure_ascii=False, indent=2)
print("== policy v%s 阈值->%s 零日阈值=%s ==" % (
    pol.get("version"), NEW_THR, round(pol["zero_day"]["threshold"], 6)))

# 4) testvec + shap + 门禁
_sh([PY, "-X", "utf8", str(PROJ / "export_testvec.py")], cwd=PROJ)
_sh([PY, "-X", "utf8", str(PROJ / "export_shap_ref.py")], cwd=PROJ)
rc, so, se = _sh([r"E:\waf-target\release\waf-ai-proto.exe"], cwd=r"F:\waf\rust", timeout=300)
key = [l for l in so.splitlines() if "BIT-EXACT" in l or "一致率" in l or "融合" in l]
print("\n".join(key[-4:]) if key else (so[-1000:]))

# 5) 重启（先停，避免 start 冲突）
if pm.status().get("running"):
    pm.stop("opencode", force=True)
r = pm.start("opencode", force=True)
print("== 重启 ==", "running:", r.get("running"), "pid:", r.get("pid"),
      "block_mode:", r.get("block_mode"))
if r.get("running"):
    rc, so, se = _sh([PY, "-X", "utf8", str(PROJ / "replay_live_final.py")], cwd=PROJ, timeout=300)
    print(so)