# -*- coding: utf-8 -*-
"""修复：监督阈值从自动标定 0.004489 提到 0.42（v3 现役经证口径）。

依据（阈值分离实测）：
  * DVWA 真实良性（203 条池，覆盖 login 全形态+各功能页+静态资源）max score = 0.2362
  * 历史权威攻击语料（report1/8/9/10 SQLi+DOM）min score > 0.96
  * 0.42 落在 [0.24, 0.96] 间隙，DVWA 良性全放、攻击全拦，且与 v3 现役运维口径一致。
"""
import json
ART = r"F:\waf\python\artifacts"
p = ART + r"\decision_policy.json"
pol = json.load(open(p, encoding="utf-8"))
sup = pol["supervised"]
old = sup["threshold"]
sup["threshold"] = 0.42
sup["target_fpr"] = "manual-0.42"
sup["note"] = ("阈值由部署者手工覆写为 0.42（与 v3 现役一致）："
               "通用池 1%FPR 标定的 0.004489 在 DVWA 真实良性上误拦 "
               "（Login=Login max 0.0102 / security.php 0.2362）。")
json.dump(pol, open(p, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
print(f"supervised.threshold {old:.6f} -> 0.42  ok")
# 同步 preview（如存在）
pv = ART + r"\calib_dvwa_policy_preview.json"
import os
if os.path.exists(pv):
    os.remove(pv)
    print("removed preview")