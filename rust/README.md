# waf-ai-proto —— WAF AI 数据面原型（Rust + ONNX Runtime）

本目录是 **WAF 数据面 AI 推理引擎** 的 Rust 原型，用于消除 `ENGINEERING_PLAN.md` 中的
技术风险项 **S1（ort 跨平台加载）** 与 **S3（可解释性）**。

目标：验证「纯 Rust 数据面能否在 CPU 上低延迟地完成 特征工程 → 双模型推理 → TreeSHAP 归因」，
并保证与 Python 侧**数值一致**。

---

## 1. 结论速览（已验证 ✅）

> v2 更新：特征通道已按 `REALDATA_EVALUATION.md` 的根因重写（v1 → v2，78 → 80 维），
> 正式模型改为**真实数据集（HTTP Params 2015）训练**，并**烘入困难良性负样本**
> （lexical 正常前一半 500 条，见 `REALDATA_EVALUATION.md` §8/§9）。
> **现役监督模型是 g2：4000 棵树 / 23,664 节点 / 深度 8**（g1 是 2000 棵树 / 18,464 节点）。
> 下文延迟表仍是 **g1（2000 棵树）** 口径，g2 尚未复测，不要直接引用为现役延迟。

| 验证项 | 结果 |
|---|---|
| `ort` 加载 ONNX（XGBoost + 精简 IForest） | ✅ MSVC 工具链，`download-binaries` 预编译静态库，无需手工编译 ORT |
| Rust 特征提取 vs Python `features.py` **v6** | ✅ **逐位一致**（205×128 全为 0 差异；100 合成 + 100 真实 + 5 头部注入） |
| XGBoost 推理 vs Python onnxruntime | ✅ max\|diff\| = **1.19e-7**，argmax 一致率 **205/205** |
| IForest 推理 vs Python onnxruntime | ✅ max\|diff\| = **4.77e-6** |
| **TreeSHAP 可解释性** vs XGBoost 原生 `pred_contribs` | ✅ max\|diff\| = **1.0e-5** |
| TreeSHAP 自洽性 `Σφ = raw margin` | ✅ max\|diff\| = 1.24e-5 |
| **决策规则：双通道 + 融合（S7）** | ✅ 原型已实现并校验：`rust/src/decision.rs` 读 `artifacts/decision_policy.json`（由 `python/thresholds.py` 生成），监督 `score = 1-P(normal)`、零日 `score = -avg_path_len` 各自与标定阈值比较，融合为 **block/alert/allow**；**`argmax` 降级为攻击类型归类**。校验：两通道 score 差 **1.19e-7 / 4.77e-6**、标记 **205/205**、**融合动作 205/205**、策略↔testvec 阈值差 0（断言）。**生产数据面接线后须用本地留出流量重标定。** |
| **规则通道融合（FUSION_3）** | ✅ `decision.rs` 同时解析 `rules` 块（`enabled` / `min_weight_to_block` / `ruleset_sha1_16` / `n_rules` / `n_block_rules`）；规则权重和 ≥ 阻断线 → **block**，有命中但不够线 → **alert**。策略自相矛盾（`fusion.policy=FUSION_3` 但 `rules.enabled=false`，或反之）直接拒绝加载；规则集指纹与磁盘不一致时规则证据按 0 处理（只少拦不误拦）。现役 **146 条 / 94 block**，sha `f9930a2d`。 |
| **判定策略的标定池守卫** | ✅ 由 `python/thresholds.py` 代码级拒绝含训练样本的校准池（实测：合法池通过、`payload_train` 池 100% 重叠被拒） |
| **产物错配检测（防"文档≠产物"）** | ✅ `main.rs` 断言策略里的产物名 = 实际加载文件名，且零日阈值与 `iforest_meta.json` 训练记录一致（本轮真出现过 canonical IF 是合成产物训练的 bug） |

> ⚠️ **S7 背景与遗留**：`REALDATA_EVALUATION.md` §8.2/§8.3 证明 `argmax` 的误报落点会在
> **0.8%–3.0%** 之间乱跳，PRD 的 FPR<3% 无法稳定达成。现改为「两条通道各自取分数、与策略文件里的
> 标定阈值比较，再按融合策略给出动作」：监督命中 → **block**，仅零日命中 → **alert**（不阻断，
> 因为它的误报语义是"没见过"而非"确认是攻击"）。三个档位可配（0.1%/1%/3%），换预算不需重训。
> **遗留**：(a) 数据面已在 `../proxy/`（crate `waf-collector`）落地，判定代码通过 path 依赖
> 复用本 lib 的 `features.rs` / `decision.rs`，不再有"复制一份判定逻辑"的风险；
> `rust/src/main.rs` 保留为一致性 harness；
> (b) 上线前两条阈值必须在**本地留出流量**上重标定，且校准池绝不能含训练样本
> （`thresholds.py` 会拒绝这种池）；(c) 零日通道**跨分布迁移很差**（CSIC 训练的 IF 对 lexical
> 良性误报 **28.2%**，§8.4），在采到本地良性流量重训之前只应"记录不告警"。

### 单请求延迟（release，i5-12500H，`intra_op=1`；**g2 4000 树，2026-11-11 复测**）

| 阶段 | p50 | p99 |
|---|---|---|
| 特征提取（96 维，纯 Rust） | 0.006 ms | 0.011 ms |
| XGBoost（ONNX/ort，g2 4000 棵树） | 0.053 ms | 0.110 ms |
| Isolation Forest（精简 ONNX/ort） | 0.004 ms | 0.005 ms |
| TreeSHAP 全类（4000 棵树 / 5 类） | 0.576 ms | 1.210 ms |
| TreeSHAP 单类（cls=0，800 棵树） | 0.231 ms | 0.656 ms |
| TreeSHAP 单类（cls=1 攻击类，800 棵树） | 0.135 ms | 0.372 ms |
| 端到端（特征+双模型+**全类** TreeSHAP） | 0.819 ms | 1.329 ms |
| **数据面 allow（不算 SHAP）** | **0.066 ms** | **0.145 ms** |
| **数据面 flagged（单类 SHAP）** | **0.353 ms** | **0.595 ms** |

> 同一机器多次复跑波动 ±10–20%。g1（2000 树）时代的 0.64/1.18ms 已不再代表现役：
> 全类 TreeSHAP 占了判定耗时的 **93%**，所以数据面默认 `--shap-mode flagged`
> （只对 alert/block 算，且只算 argmax 一类）；`all` 只用于门禁/回归对照。
>
> 数据面还做了两处归因优化（不影响数值）：
> 1. **路径缓冲复用**：`explain_class` 每次调用只分配一次 scratch（以前每棵树一次，
>    800 棵树 = 800 次堆分配），单类归因约快 13%；
> 2. **归因缓存**：归因是「特征向量 + 预测类」的纯函数，重复 payload（扫描器/洪水）
>    直接复用 Top-K。实测攻击流量的 `shap_ms` p50 0.387ms → **0.003ms**，
>    且未命中的请求仍走完整计算，结果逐位一致。

对比 Python（`AI_FEASIBILITY_REPORT.md`）：XGBoost 0.016–0.026ms、精简 IF 0.0088ms、
XGBoost 原生 `pred_contribs` **0.46ms**（1000 棵树口径）。

> 关键结论：Rust 侧 TreeSHAP 与 XGBoost 自带的 `pred_contribs`（C++）**同级延迟**，
> 且无需在数据面嵌入 C++ XGBoost 运行时。但按请求算的**全类**归因仍是判定链上最贵
> 的一步（g2 实测 0.72ms p50 / 92% 占比），所以数据面改成「按动作触发 + 只算预测类」，
> 见 `--shap-mode`。

---

## 2. 目录与文件

```
rust/
├── Cargo.toml
├── build.bat            # Windows 构建包装：自动找 vcvars64 + cargo
├── build.sh             # Linux 构建包装（统一 CARGO_TARGET_DIR）
└── src/
    ├── main.rs          # 加载模型 → 一致性校验（含阈值判定）→ 延迟基准
    ├── features.rs      # 96 维特征提取的 Rust 移植（对齐 python/features.py v3）
    ├── decision.rs      # 三通道融合：监督/零日阈值 + 规则权重和（FUSION_2/FUSION_3）
    └── shap.rs          # TreeSHAP（path-dependent）Rust 实现
```

Python 侧配套产物（`../python/artifacts/`）：

| 文件 | 用途 |
|---|---|
| `xgboost_v20261015_001.onnx` | XGBoost 分类器（监督通道，ort 推理） |
| `iforest_lean_v20261015_001.onnx` | 精简 Isolation Forest（**零日通道**，CSIC 正常流量训练，ort 推理） |
| `testvec.json` | 测试向量：请求 / 特征 / 模型期望输出 / **两通道判定期望值 + 融合动作** |
| `xgboost_meta.json` | 特征名、标签、训练配方、训练时的阈值记录（**判定阈值的事实来源是 `decision_policy.json`**） |
| `decision_policy.json` | **判定策略**：两通道的分数定义/阈值档位/标定池 + 融合动作（由 `python/thresholds.py` 生成，数据面只读） |
| `iforest_meta.json` | 零日通道（IF）的元信息：训练集、`zero_day_threshold` 档位、与 sklearn 的单调一致性 |
| `xgb_trees.json` | **可解释性 sidecar**：每棵树的节点（含 `cover`）+ 每类 base_score |
| `shap_ref.json` | XGBoost 原生 `pred_contribs` 参考值 |

> **模型内容指纹守卫**：`DecisionConfig` 解析 `decision_policy.json` 里的
> `supervised/zero_day.artifact_sha1_16`。`Engine::load` 会把它与**实际加载文件**的
> `sha1_16` 比对，不一致直接拒绝加载；`Engine::reload_policy` 同样比对，产物**文件名没变
> 但内容变了**（切换现役正是这种）会拒绝热重载并提示重启。这样就杜绝了
> 「新阈值 + 旧内存模型」的静默错配。旧策略缺该字段时只告警（向后兼容）。
> 采集器指标会上报 `model_xgb_sha1_16` / `model_if_sha1_16`，控制台据此显示
> `pending_restart`。

配套 Python 脚本：
- 正式产物（监督通道）：`train_realdata.py --features v3 --hard-neg lexical --export`
- 正式产物（零日通道）：`iforest_lean_onnx.py --data csic --export`
- **判定策略**：`thresholds.py --pool csic`（标定两条阈值 -> `decision_policy.json`）
- 融合评估：`p3_fusion.py`
- 合成对照产物：`train_xgboost.py` / `train_iforest.py` / `iforest_lean_onnx.py --data synthetic`
  （写到 `*_synthetic*` 独立文件名）
- 参考向量：`export_testvec.py`（**直接加载已导出产物**，不再重训）、`export_shap_ref.py`

---

## 3. 构建与运行

工具链不需要手工加 PATH：`build.bat` / `build.sh` 会依次尝试 `vswhere`、常见 VS 安装目录
（作者本机在 `D:\visual_studio`，见 `../SETUP.md` 附录 A），并把
`%USERPROFILE%\.cargo\bin` 补进 PATH。

```bat
cd rust
build.bat run --release
build.bat test --release --lib
```

Linux（需要 gcc/make/cmake/ninja）：

```bash
cd rust
./build.sh build --release
./build.sh test --release --lib
```

构建缓存由 `WAF_CARGO_TARGET` 控制，默认：

- Windows：`%LOCALAPPDATA%\waf-cargo-target`（作者本机指向 `E:\waf-target`，见 `../SETUP.md` 附录 A）；
- Linux：`~/.cache/waf-cargo-target`。

`proxy/` 与 `rust/` 必须共用这份缓存（ort/ONNX-Runtime 树很大，否则会编两遍）。
一键安装的 `-WithRust` / `--with-rust` 会调用同一套脚本。

### 重新生成模型与参考数据

```bat
cd python
py -3.10 train_realdata.py --features v3 --hard-neg lexical --export  :: 监督通道（含困难负样本）
py -3.10 iforest_lean_onnx.py --data csic --export  :: 零日通道（CSIC 正常 30,000，80 维）
py -3.10 thresholds.py --pool csic                 :: 标定两条阈值 -> decision_policy.json
py -3.10 export_testvec.py                         :: 特征/推理/判定期望（直接读已导出产物）
py -3.10 export_shap_ref.py                        :: pred_contribs 参考
```

> 注意：合成数据训练会写到独立文件名（`xgboost_synthetic_001.onnx` /
> `iforest_synthetic_001.onnx` / `iforest_lean_synthetic_001.onnx` 及对应 `*_synthetic*` meta），
> **不会**覆盖正式产物。若误覆盖，重跑上面第 1~3 步即可恢复一致性。

---

## 4. 两个关键技术决策

### 4.1 可解释性需要带 `cover` 的 sidecar

XGBoost 的 `pred_contribs` 使用的是 **path-dependent TreeSHAP**，
未知特征时的左右分流权重来自节点的 **`cover`（Hessian 之和）**。
而 ONNX 的 `TreeEnsemble*` 属性**不包含 `cover`**，无法据此复现 `pred_contribs`。

因此训练侧额外导出了 `xgb_trees.json`（与 ONNX **同源同一 booster**）。
这是生产环境同样适用的做法：数据面推理用 ONNX，解释器用紧凑树件。

> 后续可评估：把树件编译为二进制格式以缩短加载时间（当前 JSON 解析在启动期一次性完成）。

### 4.2 TreeSHAP 移植

`src/shap.rs` 严格移植 shap 的 `src/tree_shap.h`
（`extend_path` / `unwind_path` / `unwound_path_sum` / `tree_shap_recursive` /
`compute_expectations`），仅实现 `condition == 0` 的单实例主效应路径：

- 内部节点 value 预处理为子树加权期望（`compute_expectations`）
- 沿路径逐层 `extend_path`，遇到重复分裂特征时 `unwind_path` 后再展开
- 叶子处按 `unwound_path_sum` 累积各特征贡献

**踩坑记录**：分支比较必须是**严格 `<`**（`x[j] < threshold` 走左子树）。
最初误用 `<=`，由于本数据集含大量整型特征（如 `num_special`），
恰好等于阈值时会整棵子树路由错误，导致归因偏差达 8.5（改为 `<` 后降到 1.9e-6）。

---

## 5. 已知限制 / 下一步

- **Oracle 是 `pred_contribs`，不是 `SHAP` 包**：本机无 `shap`，验证基准为 XGBoost 原生实现；
  两者均实现 path-dependent TreeSHAP，理论一致。
- **仅主效应**：未实现交互效应（`condition != 0`）。
- **深树已压测**：g1 2000 棵树 / 18,464 节点 / 深度 8，TreeSHAP 一致性 8.1e-6 ✅
  （现役 g2 为 4000 棵树 / 23,664 节点，一致性门禁同样通过；v1 时代仅 1000 树 / 3218 节点 / 深度 ≤3）。
- **跨平台特征一致性**：当前在 **Windows/MSVC + 200 条混合请求上逐位一致**。
  熵使用 `log2`、长度对数使用 `ln_1p`，在 Linux（不同 libm）上可能出现 **1 ULP 级**差异，
  CI 断言应使用数值容差而非"位精确"。
- **非 ASCII 输入**：`to_lowercase`/`is_ascii_*` 与 Python 的 Unicode 语义存在差异，
  生产应对输入做 ASCII 归一化或补齐 Unicode 逻辑（当前测试向量含 latin-1 百分号编码，仍通过）。
- **`cover` 归一化未处理零权重节点**：`w == 0` 时代码会得到 `NaN`；
  真实模型不会出现（`min_child_weight` 保证），但生产应加防御。
- **未做多线程/批处理基准**：`intra_op=1` 单请求口径；批量吞吐与 `E 核绑定`未测。
- 建议正式版用 `criterion` 做微基准，并补 CI（Linux + Windows matrix）。

---

## 6. 特征通道 v1 → v2（移植踩坑记录）

v2 重写动机见 `../REALDATA_EVALUATION.md` §4：v1 用**子串计数**匹配关键词
（`or`/`and`/`id`/`sh`/`ls`），并用**未归一化的原始计数**，导致正常英文长文本被大量误报。

v2 的改动：词边界匹配、强/弱关键词分层、按 token 数归一化 + 长度无关布尔、
特殊字符占比化、新增参数值维度与语法结构特征（80 维）。

**移植时被一致性校验抓到的两个 bug**（都是"特征顺序/公式一处不一致"，肉眼极难发现）：

1. `log_url_len` 误写成原始长度（`url.chars().count()`），漏了 `ln_1p` → 单特征偏差 62.78；
2. `is_form_body` / `is_json_body` 的**向量顺序写反**（Python 顺序是 form 在前、json 在后）
   → 布尔特征偏差 1.0。

结论：`features.rs` 的 `push!` 顺序必须与 Python `_base_names()` **逐项对齐**；
CI 必须包含 205×128 的逐位比对，它正是这次唯一可靠地发现问题的机制。
