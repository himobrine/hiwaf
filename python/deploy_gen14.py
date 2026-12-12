# -*- coding: utf-8 -*-
"""切换现役到 v5（report12：120 维 = v4 + K 组脚本源/可写目录）。

流程与 deploy_gen13 一致：
  1) 备份现役槽（模型/meta/树件/特征名/策略）
  2) promote v5 staging -> 现役槽（ONNX / meta / 树件 / IForest）
  3) 用 v5 训练自带的 12k 良性留出重标定策略（监督阈值保持 0.42 运维口径）
  4) 重导 testvec / shap_ref
  5) waf-ai-proto 跨语言门禁（BIT-EXACT 120、融合/SHAP/类型全一致）
  6) 重启采集器

回滚：`artifacts/switch_backup/gen14_backup/` + 旧策略副本。
"""
import json
import pathlib
import shutil
import subprocess
import sys

PROJ = pathlib.Path(r"F:\waf\python")
sys.path.insert(0, str(PROJ))
from service import proxy_manager as pm  # noqa: E402

ART = PROJ / "artifacts"
STAGE = ART / "staging" / "waf2026_v5"
PY = sys.executable

XGB_SLOT = "xgboost_v20261015_001.onnx"
IF_SLOT = "iforest_lean_v20261015_001.onnx"
SLOT_FILES = (XGB_SLOT, "xgboost_meta.json", "xgb_model.json", "xgb_trees.json",
              IF_SLOT, "iforest_meta.json", "feature_names_v5.json",
              "decision_policy.json")


def _sh(args, cwd=None, timeout=1800):
    r = subprocess.run(args, capture_output=True, text=True, errors="replace",
                       cwd=cwd, timeout=timeout)
    return r.returncode, r.stdout, r.stderr


print("== 1) 备份现役槽 ==")
bdir = ART / "switch_backup" / "gen14_backup"
bdir.mkdir(parents=True, exist_ok=True)
if any(bdir.iterdir()):
    print("   backup 已存在，跳过（避免覆盖首次回滚点）:", bdir)
else:
    for f in SLOT_FILES:
        if (ART / f).exists():
            shutil.copy2(ART / f, bdir / f)
            print("   backup:", f)

print("== 2) promote v5 -> 现役槽 ==")
for src, dst in ((STAGE / "model.onnx", XGB_SLOT),
                 (STAGE / "xgboost_meta.json", "xgboost_meta.json"),
                 (STAGE / "xgb_model.json", "xgb_model.json"),
                 (STAGE / "xgb_trees.json", "xgb_trees.json"),
                 (STAGE / "iforest_lean_waf_001.onnx", IF_SLOT),
                 (STAGE / "iforest_meta_waf.json", "iforest_meta.json")):
    if not src.exists():
        raise SystemExit(f"staging 缺文件：{src}")
    shutil.copy2(src, ART / dst)
    print("   promote:", dst)

# 特征名：engine 优先探测 120 维 feature_names_v5.json
if not (ART / "feature_names_v5.json").exists():
    raise SystemExit("缺 artifacts/feature_names_v5.json（先跑 export_feature_names.py --v5）")
print("   ok: feature_names_v5.json 已就位")

print("== 3) 重标定现役策略（v5 staging 校准池）==")
rc, so, se = _sh([PY, "-X", "utf8", str(PROJ / "thresholds.py"),
                  "--pool", "file:" + str(STAGE / "calibration_pool.jsonl"),
                  "--train-keys", str(STAGE / "training_keys.txt"),
                  "--fpr", "0.01", "--zero-day-fpr", "0.005",
                  "--zero-day", "on",
                  "--xgb-onnx", str(ART / XGB_SLOT),
                  "--xgb-meta", str(ART / "xgboost_meta.json"),
                  "--xgb-artifact-name", XGB_SLOT,
                  "--iforest-onnx", str(ART / IF_SLOT),
                  "--iforest-artifact-name", IF_SLOT,
                  "--rules", str(ART / "rules_authoritative.json"),
                  "--version", "68", "--no-testvec",
                  "--out", str(ART / "decision_policy.json")])
print((so or se)[-1200:])
if rc != 0:
    raise SystemExit("阈值重标定失败")

# 运维口径：沿用 0.42（report10 login 误封修复；v5 复核 DVWA 203 条 0 误报）
_pol = json.load(open(ART / "decision_policy.json", encoding="utf-8"))
_pol["supervised"]["threshold"] = 0.42
_pol["supervised"]["target_fpr"] = "manual-0.42"
_pol["supervised"]["note"] = (
    "阈值手工覆写 0.42（v3/v4/v5 一致口径）：自动 1%FPR 在 DVWA 真实良性上误拦。"
    "v5 复核：DVWA 203 条 0 误报、report12 CSP 留出 886/886 检出。")
json.dump(_pol, open(ART / "decision_policy.json", "w", encoding="utf-8"),
          ensure_ascii=False, indent=2)
print("[policy] 监督阈值覆写 -> 0.42（manual-0.42）")

print("== 4) testvec + shap_ref ==")
_rc, so, se = _sh([PY, "-X", "utf8", str(PROJ / "export_testvec.py")],
                  cwd=str(PROJ), timeout=1800)
print((so or se)[-1200:])
_rc, so, se = _sh([PY, "-X", "utf8", str(PROJ / "export_shap_ref.py")],
                  cwd=str(PROJ), timeout=1800)
print((so or se)[-600:])

print("== 5) waf-ai-proto 跨语言门禁 ==")
rc, so, se = _sh([r"E:\waf-target\release\waf-ai-proto.exe"], cwd=r"F:\waf\rust", timeout=600)
key = [l for l in so.splitlines()
       if "BIT-EXACT" in l or "一致率" in l or "融合" in l or "FAIL" in l or "不一致" in l]
print("\n".join(key[-14:]) if key else (so or se)[-1500:])
if any(("不一致" in l) or ("FAIL" in l) for l in (so or "").splitlines()):
    raise SystemExit("门禁未全绿，切换失败（产物已备份）")

print("== 6) 采集器重启 ==")
if pm.status().get("running"):
    pm.stop("opencode", force=True)
r = pm.start("opencode", force=True)
print("   running:", r.get("running"), "pid:", r.get("pid"),
      "block_mode:", r.get("block_mode"))

print("\n[v5] 切换完成。")
print("[回归] eval_v5_regression / eval_csp_bypass / p8 建议另行确认。")