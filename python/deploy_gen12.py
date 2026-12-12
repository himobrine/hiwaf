# -*- coding: utf-8 -*-
"""部署 gen-0011（cookie 门控特征版）：停收集器->重建双二进制->登记/激活/推进->policy v63->门禁->重启->全量复测。"""
import json, os, shutil, subprocess, sys
PROJ = r"F:\waf\python"
sys.path.insert(0, PROJ)
from service import db, proxy_manager as pm                   # noqa: E402
from service import model_registry as mr                      # noqa: E402

ART = os.path.join(PROJ, "artifacts")
STAGE = os.path.join(ART, "staging", "waf2026_v3g")
PY = sys.executable
NEW_THR = 0.4207

def _sh(a, cwd=None, timeout=1800):
    r = subprocess.run(a, capture_output=True, text=True, errors="replace", cwd=cwd, timeout=timeout)
    return r.returncode, r.stdout, r.stderr

db.init()
print("== 0) 停收集器 ==")
if pm.status().get("running"):
    pm.stop("opencode", force=True)
print("   stopped")

print("== 1) 重建 rust release + proxy（cookie 门控特征）==")
_sh([r"F:\waf\rust\build.bat", "build", "--release"], cwd=r"F:\waf\rust")
rc, so, se = _sh([r"F:\waf\proxy\build.bat", "build", "--release"], cwd=r"F:\waf\proxy")
print((so + se)[-600:])
os.environ["WAF_COLLECTOR_BIN"] = r"E:\waf-target\release\waf-collector.exe"

print("== 2) 登记 ==")
shutil.rmtree(os.path.join(ART, "staging", "waf2026_v3g_bak"), ignore_errors=True)
shutil.copytree(STAGE, os.path.join(ART, "staging", "waf2026_v3g_bak"))
row = None
with db.session():
    row = mr.register_from_staging(task_id=None, kind="train_realdata", actor="opencode",
                                   staging_dir=STAGE, inherit_mode="off", variant="official")
print("   gen:", (row or {}).get("generation"), "sha:", (row or {}).get("sha1_16"))
if not row:
    raise SystemExit("登记失败")
gen = int(row["id"])
snap = os.path.join(ART, row["snapshot_dir"])

print("== 3) 激活 + promote ==")
bdir = os.path.join(ART, "switch_backup", "v3_gen12_promote")
os.makedirs(bdir, exist_ok=True)
for f in ("xgboost_v20261015_001.onnx", "xgboost_meta.json", "xgb_model.json", "xgb_trees.json"):
    p = os.path.join(ART, f)
    if os.path.exists(p):
        shutil.copy2(p, bdir)
for src, dst in (("model.onnx", "xgboost_v20261015_001.onnx"),
                 ("xgboost_meta.json", "xgboost_meta.json"),
                 ("xgb_model.json", "xgb_model.json"),
                 ("xgb_trees.json", "xgb_trees.json")):
    shutil.copy2(os.path.join(snap, src), os.path.join(ART, dst))
with db.session():
    now = db.now_ms()
    db.execute("UPDATE model_registry SET status='archived', retired_at=?, updated_at=? "
               "WHERE channel='supervised' AND status='active' AND id<>?", (now, now, gen))
    db.execute("UPDATE model_registry SET status='active', activated_at=?, updated_at=? "
               "WHERE id=?", (now, now, gen))

print("== 4) policy v63 ==")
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
                  "--version", "63", "--no-testvec",
                  "--out", os.path.join(ART, "decision_policy.json")])
print(so[-600:] or se[-400:])
pol = json.load(open(os.path.join(ART, "decision_policy.json"), encoding="utf-8"))
pol["supervised"]["threshold"] = NEW_THR
pol["supervised"]["target_fpr"] = "0.001"
json.dump(pol, open(os.path.join(ART, "decision_policy.json"), "w", encoding="utf-8"),
          ensure_ascii=False, indent=2)
print("   policy v", pol.get("version"), "阈值->", NEW_THR)

print("== 5) testvec/shap/门禁 ==")
_sh([PY, "-X", "utf8", os.path.join(PROJ, "export_testvec.py")], cwd=PROJ)
_sh([PY, "-X", "utf8", os.path.join(PROJ, "export_shap_ref.py")], cwd=PROJ)
rc, so, se = _sh([r"E:\waf-target\release\waf-ai-proto.exe"], cwd=r"F:\waf\rust", timeout=300)
print("\n".join([l for l in so.splitlines() if "BIT-EXACT" in l or "一致率" in l][-3:]) or so[-500:])

print("== 6) 重启 ==")
r = pm.start("opencode", force=True)
print("   running:", r.get("running"), "pid:", r.get("pid"), "block_mode:", r.get("block_mode"))
for s in ("dvwa_upload_cases.py", "dvwa_exec_cases.py", "report4_cases.py",
          "replay_live_final.py", "ua_invariance.py"):
    rc, so, se = _sh([PY, "-X", "utf8", os.path.join(PROJ, s)], cwd=PROJ, timeout=300)
    print(f"\n--- {s} rc={rc} ---")
    print(so)