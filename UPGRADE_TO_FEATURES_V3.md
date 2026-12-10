# 特征契约 v3 升级与切换手册（v2 80 维 → v3 96 维）

> 起因：`report/report1.md` 证明现役 WAF 对 SQLi 绕过原语（`||`/字符串比较/`LIKE`/
> `REGEXP`/布尔乘法等）以及 **Cookie / User-Agent / Referer / XFF 头部注入**存在 AI 通道
> 检测缺口。本批次通过 **特征 v3（96 维）+ 重训 + 双模型配套** 修复，并已登记代次
> **gen-0007**（candidate）。

## 一、特征布局（96 = 80(v2) + 8(G) + 8(H)）

| 段 | 维数 | 来源 | 内容 |
|---|---|---|---|
| v2 | 80 | `features.py::_base_names()` | 与现役完全一致（只追加不改位，跨代可比） |
| G 参数值域 | 8 | v3 | `||/&&`、引号逃逸、`'a'='a` 字符串比较、`like/rlike/regexp`、布尔乘法 `(a)*(b)`、`in/between`、`<>` |
| H 头部注入面 | 8 | v3 | Cookie/Referer/注入面头（XFF 等）的 SQLi 标记、比较符/特殊字符密度、长度（**不含 UA**，保证判定对 UA 恒不变） |

请求行可选字段：`cookie` / `referer` / `headers`（`ua` 不进 AI 特征；缺省为空串）。
**User-Agent 携带的攻击由确定性 UA 作用域规则**（`sqli_ua_*`，共 8 条）拦截，
见 `python/validate_ua_rules.py` 回归。

**Python↔Rust 契约**：`python/features.py` 与 `rust/src/features.rs` 逐位一致
（`FEATURE_DIM = 96`），由 `rust/tests/features_v3.rs` + `python/export_features_fixture.py`
钉死；门禁 `python/artifacts/testvec*` 用 `waf-ai-proto`（已支持 `--xgb-onnx/--iforest-onnx/
--iforest-meta/--xgb-trees/--shap-ref/--policy` 覆盖）做跨语言比对。

## 二、改动清单（开发完成，未提交）

- `python/features.py` / `rust/src/features.rs`：v3 特征（G+H），`FeatureExtractor(version="v3"默认 / "v2" 复现)`
- `proxy/src/filters.rs`：`decide()` 把 cookie/ua/referer/headers_text 传入 `features::Request`
- `python/train_wafdata.py`：`_load_extra` 透传头部字段；`--features v3`
- `python/export_feature_names.py`（96 维 `feature_names_v3.json`）、`export_testvec.py`
  （含头部样例）、`export_features_fixture.py`、`export_shap_ref.py`（路径参数化）
- `rust/src/engine.rs`（names 契约 v3）、`rust/src/main.rs`（门禁 CLI 覆盖）
- `python/service/config.py` / `model_registry.py`（`feature_names_v3.json`）
- `python/eval_bypass_v3.py`（绕过/头部语料评估）、`python/gen_bypass_v3.py`
- 语料：`python/traindata/sqli_bypass_v3/*.jsonl`（训练与留出零重叠）
- 工具链默认 `FeatureExtractor()` 即 v3；`--ab` 等 v1/v2 A/B 路径不变

## 三、训练产物（staging -> gen-0007）

- 监督：`model.onnx`（3000 树 / 96 维），1%FPR 阈值 0.0015（12k 校准池）
- 零日：`iforest_lean_waf_001.onnx`（96 维，waf 良性重训；alert-only）
- 决策策略（预览）：`decision_policy_v3b_preview.json`（v54；监督 0.003751 @合并预算后、
  融合阻断 FPR 0.90% ≤ 1%、规则 91 条、零日启用）
- 测试向量 / SHAP 参考：`testvec_v3b.json` / `shap_ref_v3b.json`（门禁已 100% 通过）

**备份**：登记后 staging 被消费，完整套件在 `python/artifacts/staging/waf2026_v3b_bak/`。

## 四、评估结论（复现命令见 `python/eval_bypass_v3.py`）

| 判据 | 现役 v2 | gen-0007(v3) |
|---|---|---|
| 报告原文载荷（含 Less-20 Cookie 样例） | 8/9 | 9/9 |
| query/body 绕过原语（14 留出） | 13/14 | 14/14 |
| 头部注入攻击（49 留出：Cookie/UA/Referer/XFF） | 7/49 | 49/49，良性 FPR 0/7 |
| parquet 141k 真实正常 FPR @1% | 1.06% | 1.04% |
| test acc / modsec detect@1% | 0.9912 / 99.44% | 0.9909 / 99.66% |
| 跨语言门禁 | — | 特征 BIT-EXACT；概率/判定/融合 100% 一致 |

## 五、上线切换（验证测试通过后执行）

1. 控制台「模型与门禁」：对 **gen-0007（candidate）** 跑门禁（testvec/学习曲线/评估），通过后
   **切换为 active**。official 变体切换即落入现役槽 `xgboost_v20261015_001.onnx`。
2. 用 g7 快照的 `calibration_pool.jsonl`+`training_keys.txt` 重新生成正式
   `decision_policy.json`（`thresholds.py --pool file:... --train-keys ...`，零日也需换 96 维
   IF 并以本地流量重标定两通道阈值）。
3. 停止收集器 → `proxy\build.bat build --release`（发布含 96 维特征的 `bin/waf-collector.exe`）→ 重启。
4. 上线后回归：`python/eval_bypass_v3.py` + 靶场 SQLi-Labs / sqlmap（`--random-agent`
   + Cookie 注入等，见 report1 §6）dry_run→enforce 复验。

## 六、回滚

- 模型：控制台切回 gen-0006（active）并重启数据面。
- 代码：本批次改动未提交；回滚即 `git checkout -- .`（注意 `iforest_model.joblib`
  已被 96 维重训覆盖，回滚时若需旧零日件请先备份）。

## 七、已知边界

- **Cookie/UA/Referer/XFF 现已在 AI 特征内**；但 `headers` 仅覆盖白名单头
  （XFF/X-Real-IP/Forwarded/Authorization/X-API-Key/X-Original-URL/X-Rewrite-URL）。
- `?id=N` 直接遍历、参数化查询、错误回显等属应用层治理，WAF 不兜底。
- 零日通道跨分布迁移差（项目已知限制），上线前必须用真实本地流量重标定。