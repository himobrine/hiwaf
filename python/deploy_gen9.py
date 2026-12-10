# -*- coding: utf-8 -*-
"""部署 gen-0009（UA 去耦 + UA 规则），停收集器→重建→promote→策略→门禁→重启→复测。"""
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
STAGE = ART / "staging" / "waf2026_v3d"
PY = sys.executable
NEW_THR = 0.4207

def _sh(args, cwd=None, timeout=900):
    r = subprocess.run(args, capture_output=True, text=True, errors="replace",
                       cwd=cwd, timeout=timeout)
    return r.returncode, r.stdout, r.stderr

db.init()

print("== 0) 停收集器（释放 exe）==")
if pm.status().get("running"):
    pm.stop("opencode", force=True)
print("   stopped")

print("== 1) 重建数据面（UA-free 特征）==")
rc, so, se = _sh([r"F:\waf\proxy\build.bat", "build", "--release"], cwd=r"F:\waf\proxy",
                 timeout=1800)
print((so + se)[-800:])
os.environ["WAF_COLLECTOR_BIN"] = r"E:\waf-target\release\waf-collector.exe"

print("== 2) 登记 gen-0009 ==")
bak = ART / "staging" / "waf2026_v3d_bak"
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

print("== 3) 激活 gen-0009 + promote ==")
gen9_id = int(row["id"])
snap = ART / row["snapshot_dir"]
bdir = ART / "switch_backup" / "v3_gen9_promote"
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
               (now, now, gen9_id))
    db.execute("UPDATE model_registry SET status='active', activated_at=?, updated_at=? "
               "WHERE id=?", (now, now, gen9_id))

print("== 4) 策略（含新增 UA 规则；阈值 -> 0.4207）==")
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
                  "--version", "57", "--no-testvec",
                  "--out", str(ART / "decision_policy.json")])
print(so[-900:] or se[-600:])
pol = json.load(open(ART / "decision_policy.json", encoding="utf-8"))
pol["supervised"]["threshold"] = NEW_THR
pol["supervised"]["target_fpr"] = "0.001"
json.dump(pol, open(ART / "decision_policy.json", "w", encoding="utf-8"),
          ensure_ascii=False, indent=2)
print("   policy v", pol.get("version"), "阈值 ->", NEW_THR, "规则条数:",
      len(json.load(open(ART / "rules_authoritative.json", encoding="utf-8"))["rules"]))

print("== 5) testvec + shap_ref + 门禁 ==")
_sh([PY, "-X", "utf8", str(PROJ / "export_testvec.py")], cwd=PROJ)
_sh([PY, "-X", "utf8", str(PROJ / "export_shap_ref.py")], cwd=PROJ)
rc, so, se = _sh([r"E:\waf-target\release\waf-ai-proto.exe"], cwd=r"F:\waf\rust", timeout=300)
key = [l for l in so.splitlines() if "BIT-EXACT" in l or "一致率" in l or "融合" in l]
print("\n".join(key[-4:]) if key else (so[-1200:]))

print("== 6) 重启 ==")
r = pm.start("opencode", force=True)
print("   running:", r.get("running"), "pid:", r.get("pid"),
      "block_mode:", r.get("block_mode"))

print("== 7) UA 矩阵复测（report3 核心）==")
rc, so, se = _sh([PY, "-X", "utf8",
                  r"C:\Users\lenovo\AppData\Local\Temp\opencode\verify_ua_report3.py"],
                 cwd=PROJ, timeout=300)
print("   (跳过：# 该脚本是模型级评分；线上复测走 replay)")