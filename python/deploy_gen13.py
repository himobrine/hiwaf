# -*- coding: utf-8 -*-
"""切换现役到 v4（report10 特征升维：96 → 112 维）。

promote `artifacts/staging/waf2026_v4/` -> 现役槽位：
  * 监督：xgboost_v20261015_001.onnx + meta + 树件
  * 零日：iforest_lean_v20261015_001.onnx + meta
  * 特征名：feature_names_v4.json（Rust 引擎优先探测 112 维文件）
  * 策略：用 staging 校准池重标定（现役槽 artifact 名与指纹一致）
然后重导 testvec / shap_ref，跑 waf-ai-proto 跨语言门禁。

⚠️ 维度升级必须整体替换（模型维度 96→112），单换任一件会在 Rust `feat_dim`
探测与 ONNX 输入 shape 之间静默错配。脚本回滚：`switch_backup/gen13_*`。
"""
import os
import sys
import json
import shutil
import pathlib
import subprocess

PROJ = pathlib.Path(r"F:\waf\python")
sys.path.insert(0, str(PROJ))
from service import proxy_manager as pm  # noqa: E402

ART = PROJ / "artifacts"
# 指向 v4e（v4d + 事件性反射 XSS 攻击语料：堵住 report11 的 ontoggle 绕过）
STAGE = ART / "staging" / "waf2026_v4e"
PY = sys.executable


def _sh(args, cwd=None, timeout=1800):
    r = subprocess.run(args, capture_output=True, text=True, errors="replace",
                       cwd=cwd, timeout=timeout)
    return r.returncode, r.stdout, r.stderr


print("== 1) 备份现役槽 ==")
bdir = ART / "switch_backup" / "gen13_backup"
bdir.mkdir(parents=True, exist_ok=True)
for f in ("xgboost_v20261015_001.onnx", "xgboost_meta.json", "xgb_model.json",
          "xgb_trees.json", "iforest_lean_v20261015_001.onnx", "iforest_meta.json",
          "feature_names_v4.json"):
    if (ART / f).exists():
        shutil.copy2(ART / f, bdir / f)
        print("   backup:", f)

print("== 2) promote v4 -> 现役槽 ==")
for src, dst in ((STAGE / "model.onnx", "xgboost_v20261015_001.onnx"),
                 (STAGE / "xgboost_meta.json", "xgboost_meta.json"),
                 (STAGE / "xgb_model.json", "xgb_model.json"),
                 (STAGE / "xgb_trees.json", "xgb_trees.json"),
                 (STAGE / "iforest_lean_waf_001.onnx", "iforest_lean_v20261015_001.onnx"),
                 (STAGE / "iforest_meta_waf.json", "iforest_meta.json")):
    shutil.copy2(src, ART / dst)
    print("   promote:", dst)
# 特征名 v4 进现役目录（Rust 引擎优先探测它选 extract_v4）
# 现役 artifacts/feature_names_v4.json 由 export_feature_names.py --v4 生成，这里仅断言存在
if not (ART / "feature_names_v4.json").exists():
    raise SystemExit("缺 artifacts/feature_names_v4.json，请先跑 export_feature_names.py --v4")
print("   ok: feature_names_v4.json 已就位")

print("== 3) 重标定现役策略（staging 校准池）==")
rc, so, se = _sh([PY, "-X", "utf8", str(PROJ / "thresholds.py"),
                  "--pool", "file:" + str(STAGE / "calibration_pool.jsonl"),
                  "--train-keys", str(STAGE / "training_keys.txt"),
                  "--fpr", "0.01", "--zero-day-fpr", "0.005",
                  "--zero-day", "on",
                  "--xgb-onnx", str(ART / "xgboost_v20261015_001.onnx"),
                  "--xgb-meta", str(ART / "xgboost_meta.json"),
                  "--xgb-artifact-name", "xgboost_v20261015_001.onnx",
                  "--iforest-onnx", str(ART / "iforest_lean_v20261015_001.onnx"),
                  "--iforest-artifact-name", "iforest_lean_v20261015_001.onnx",
                  "--rules", str(ART / "rules_authoritative.json"),
                  "--version", "67", "--no-testvec",
                  "--out", str(ART / "decision_policy.json")])
print(so[-900:] or se[-600:])
if rc != 0:
    raise SystemExit("阈值重标定失败")

# 阈值口径：切 v4d 时保持与现役一致的手工档 0.42（login.php 误封修复）。
# 自动标定会把阈值拉到 ~0.004，会再次误拦 DVWA `Login=Login`(0.0053) 等真实良性。
# v4d 实测：DVWA 良性 max 0.2362 ≪ 0.42 ≪ 攻击 min 0.97，宽带充足。
import json as _json
_pol = _json.load(open(ART / "decision_policy.json", encoding="utf-8"))
_pol["supervised"]["threshold"] = 0.42
_pol["supervised"]["target_fpr"] = "manual-0.42"
_pol["supervised"]["note"] = ("阈值手工覆写 0.42（v3/v4b 一致口径）：自动 1%FPR 标定 "
                              "在 DVWA 真实良性上误拦。v4d 补富文本语料后良/攻分离仍充足。")
_json.dump(_pol, open(ART / "decision_policy.json", "w", encoding="utf-8"),
           ensure_ascii=False, indent=2)
print("[policy] 监督阈值覆写 -> 0.42（manual-0.42）")

print("== 4) testvec + shap_ref ==")
_rc, so, se = _sh([PY, "-X", "utf8", str(PROJ / "export_testvec.py")], cwd=str(PROJ), timeout=1800)
print((so or se)[-1500:])
_rc, so, se = _sh([PY, "-X", "utf8", str(PROJ / "export_shap_ref.py")], cwd=str(PROJ), timeout=1800)
print((so or se)[-600:])

print("== 5) waf-ai-proto 跨语言门禁 ==")
rc, so, se = _sh([r"E:\waf-target\release\waf-ai-proto.exe"], cwd=r"F:\waf\rust", timeout=600)
key = [l for l in so.splitlines()
       if "BIT-EXACT" in l or "一致率" in l or "融合" in l or "FAIL" in l or "不一致" in l]
print("\n".join(key[-12:]) if key else (so[-1200:]))
if any("不一致" in l or "FAIL" in l for l in so.splitlines()):
    raise SystemExit("门禁未全绿，切换失败（产物已备份）")

print("== 6) 采集器重启 ==")
if pm.status().get("running"):
    pm.stop("opencode", force=True)
r = pm.start("opencode", force=True)
print("   running:", r.get("running"), "pid:", r.get("pid"),
      "block_mode:", r.get("block_mode"))

print("\n[v4] 切换完成。")
print("[回归] ua_invariance / eval_domxss / p8 建议另行执行确认。")