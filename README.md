# hiwaf · CPU-only AI WAF

> 面向中小业务的边缘 WAF：**Rust 数据面**（Pingora 反向代理 + ONNX Runtime）+
> **Python 控制面**（训练 / 标定 / 控制台）。纯 CPU 上完成
> 「规则 + 监督模型 + 零日异常」三通道判定，毫秒级延迟，并带完整的
> 训练 → 登记 → 切换门禁 → 热重载闭环。

`Python 3.10–3.13` · `Rust 1.99` · `Node 18+` · `ONNX Runtime 1.20` · `AGPL-3.0-or-later`

---

## 目录

- [为什么做这个](#为什么做这个)
- [核心能力](#核心能力)
- [架构](#架构)
- [当前状态](#当前状态)
- [快速开始](#快速开始)
- [目录结构](#目录结构)
- [训练与上线](#训练与上线)
- [测试与门禁](#测试与门禁)
- [文档导航](#文档导航)
- [设计红线](#设计红线)
- [已知限制](#已知限制)
- [许可](#许可)
- [第三方与数据](#第三方与数据)

---

## 为什么做这个

中小业务在 WAF 上通常只有两个选择：

- **传统规则 WAF**：已知攻击拦得准，但变种、编码绕过、未知威胁基本靠运气；
- **商用 AI WAF**：多为云端 GPU 方案，成本高、延迟大，且流量必须出域。

本项目把 AI 检测放回**自己的机器**上：纯 CPU、单进程、可解释、可回滚。它不是"用模型替代规则"，
而是让**规则与模型并列**——规则负责可证明的已知攻击，监督模型负责已知攻击的变种与分类，
零日通道负责"没见过"的异常（只告警，不单独阻断）。

## 核心能力

### 三通道判定

| 通道 | 模型 / 依据 | 分数定义 | 单独动作 |
|---|---|---|---|
| 监督 | XGBoost 多分类（96 维特征 v3） | `1 - P(normal)` | **block** |
| 规则 | 自撰规则集（权重 + 阻断线） | 命中规则权重和 | **block**（达到阻断线时） |
| 零日 | Isolation Forest（精简 ONNX） | `-avg_path_len` | **alert only**（永不单独阻断） |

融合顺序：监督命中 → `block`；规则权重和 ≥ 阻断线 → `block`；
仅零日命中、或规则有命中但不够阻断线 → `alert`（人工复核）；否则 `allow`。

> 零日通道的误报语义是"没见过"，而不是"确认是攻击"，所以结构上不允许它单独阻断。
> 顶层 `zero_day_enabled=false` 时它**不参与融合**，但分数与原始穿阈仍然计算留证。

### 数据面

- Pingora 0.9 反向代理（rustls，不依赖 OpenSSL），HTTP + 流级双路采集；
- `request_body_filter` 拿到完整请求体（access log 拿不到的最强特征）；
- 判定时机：`off` 完全不判定；`dry_run` 在 `logging` 阶段做（不给当前请求加延迟，但占
  worker 线程）；`enforce` 在转发前做，直接计入首字节；
- TreeSHAP 归因默认只对 alert/block 算，且只算预测类（`--shap-mode`，g2 实测省 93% 判定耗时）；
- 策略 / 规则集 ≤5s 热重载，换模型才需要重启；
- 三种模式：`off`（纯采集）/ `dry_run`（只记录）/ `enforce`（命中返回 403）。

### 控制台

单端口托管的 React SPA（FastAPI 同时提供 API 与 `web/dist`），**15 个业务页面 + 登录页**：

总览（站点→模型）· 事件（取证包 / TreeSHAP）· 告警（聚合 + 攻击链 + 服务端搜索/筛选）·
抑制策略 · 策略中心 · 反馈台账 · 规则管理（四层生命周期 + 三级熔断）· 模型与门禁（代际树 / 学习曲线）·
训练数据（上传 / 事件选择）· 训练任务 · 降级状态 · 采集代理 · 审计 · 用户管理 · IP 黑白名单。

RBAC：`viewer < analyst < admin`；JWT + PBKDF2；全部写操作落审计。

## 架构

```mermaid
flowchart LR
  C[客户端] --> W["waf-collector<br/>Pingora 0.9 · :6188"]
  W -->|转发| B[业务后端]
  W -->|原始 jsonl · 无 label| R[(traindata/proxy)]
  W -->|进程内判定| E["waf_ai_proto<br/>96 维特征 → XGB / IForest / 规则 / TreeSHAP"]
  E -->|block · alert · allow| W
  R --> I[ingest]
  I --> DB[(SQLite events)]
  DB --> API["FastAPI 控制台 :8090"]
  API --> UI[React SPA]
  API -->|训练任务| T[训练 / 标定 / 导出]
  T -->|staging → 登记代次 → 切换门禁| A[(artifacts)]
  A -->|策略 / 规则 ≤5s 热重载| E
```

```text
客户端 ──► 采集器 :6188 ──► 真实后端
              │
              ├─► traindata/proxy/raw-*.jsonl   （原始记录，无 label）
              └─► 判定：监督 → block / 规则 → block / 零日 → alert
                        │
                        └─► SQLite events ──► 控制台（事件 / 告警 / 规则 / 模型 / 审计）
                                                  │
                                                  └─► 训练任务 ──► staging ──► 代次登记 ──► 切换门禁
```

**为什么判定代码只有一份**：`rust/` 是 lib `waf_ai_proto` + bin 门禁，`proxy/` 通过 path 依赖复用
同一份 `features.rs` / `decision.rs`。复制一份判定逻辑会让 205×128 逐位一致的门禁失去意义。

## 当前状态

> 以下为 2026-12-19 的现役产物（**规则误报修补 + 监督阈值 manual-0.2**）。**唯一事实来源是
> `python/artifacts/decision_policy.json`**，本表只是快照；评估过程与数字出处见
> [`ARBITER_EVALUATION.md`](ARBITER_EVALUATION.md) 与 [`REALDATA_EVALUATION.md`](REALDATA_EVALUATION.md)。

| 项 | 值 |
|---|---|
| 策略版本 | **v73** |
| 监督通道 | XGBoost `xgboost_v20261015_001.onnx`（特征 **v6 / 128 维**，400 轮 × 5 类 = 2000 棵树），sha `ad375a2e806240b5` |
| 监督阈值 | `0.20`（manual；12k 池实测 FPR **0.158%**） |
| 零日通道 | IForest `iforest_lean_v20261015_001.onnx`（225 棵树），sha `891f2c334a117c72` |
| 零日阈值 | `-8.036291` @ 目标 FPR **0.5%**（12k 池实测 0.50%，与监督档位独立） |
| 零日开关 | `zero_day_enabled = true`（**仅告警、不阻断**） |
| 现役规则集 | **146 条 / 94 条 block**，sha `f9930a2dbee37e83`（2026-12-19 误报修补后） |
| 校准池 | 12,000 条去污染良性留出（与训练集交集 0，训练指纹 292,177 条） |
| 融合阻断 FPR | **0.292%**（监督 0.158% + 规则 0.133%） |
| 融合告警率 | **0.658%**（含零日告警；零日不阻断） |
| exploit 召回 | **74.42%**（172 条 HTTP PoC @0.2；旧阈值 0.42 为 66.28%） |
| FUR-API 正常流量误报 | 监督 **0.10%**（982 条）；零日通道 2.14%（跨分布漂移，见下） |
| 采集器 | 换**模型**需重启；只换**阈值/规则**按 `--reload-interval`（默认 5s）热重载，看指标里的 `rules_active_sha1_16` |

门禁（`rust/` 一致性 harness，2026-12-19 实跑，全部通过）：

| 校验项 | 结果 |
|---|---|
| Rust 特征 vs Python v6 | **逐位一致**，205×128 全 0 差异 |
| XGBoost 推理 vs sklearn / onnxruntime | max\|diff\| ≈ 1.19e-7 / 1.79e-7，argmax 205/205 |
| IForest 推理 | max\|diff\| ≈ 4.77e-6 |
| TreeSHAP vs `pred_contribs` | max\|diff\| ≈ 1.00e-5 |
| 阈值交叉核对 | 0.000e0（policy vs testvec，监督与零日两通道） |
| 融合动作一致性 | 205/205（含规则通道标记一致性） |

单请求延迟（release，i5-12500H，**2000 棵树实测，2026-12-19**）：
判定路径 **allow p50 ≈ 0.11 ms / p99 ≈ 0.20 ms**（不算 TreeSHAP），
alert/block **p50 ≈ 2.40 ms / p99 ≈ 2.74 ms**（单类 TreeSHAP）；
端到端（特征 + 双通道 + SHAP）p50 ≈ 9.08 ms / p99 ≈ 10.10 ms。

零日通道（2026-11 语料 + FUR-API）：g3 = CSIC-IF 125 棵 warm start 到 200 棵；g4 再 +25 棵，
并入 FUR-API `train.csv` 的 18,144 条去重良性（`--upload-mode add`）；g5 改为**全量重训 225 棵**
（220,768 条良性，含 FUR 18,119），目标 FPR **0.5%**（alert-only）。
当前官方 12k 留出 FPR **0.50%**、FUR-API test 正常流量 FPR **2.14%**（跨分布漂移，A/B 见
[`REALDATA_EVALUATION.md`](REALDATA_EVALUATION.md)）。零日只产生 alert、不阻断；
档位可用 `thresholds.py --zero-day-fpr` 或控制台「零日目标 FPR」单独调整。

## 快速开始

### Windows

```bat
install.bat -NoRust          :: 只装控制台（首次会建 .venv、构建前端、初始化 DB）
install.bat -WithRust        :: 连 Rust 判定引擎与采集器一起构建
```

### 不想装 Rust 工具链

预编译二进制在 [Releases](https://github.com/himobrine/hiwaf/releases)：下载
`waf-collector-v0.1.0-windows-x86_64.exe` 放进 `bin\waf-collector.exe` 即可，
模型/策略/规则仍用仓库里的 `python/artifacts/`。

**Linux x86_64 不需要另找 Release**：`bin/waf-collector`、`bin/waf-ai-proto`、
`bin/loadgen`、`bin/echo_upstream` 已随仓库发布，`install.sh` 默认直接复用。
要本地重建再按下面的 `build.sh`。

### Linux

```bash
chmod +x install.sh
./install.sh --no-rust
sudo ./install.sh --systemd --port 8090   # 常驻
```

安装完成后打开 <http://127.0.0.1:8090>（接口文档 `/docs`）。首次启动会创建 `admin`，
初始密码在 `python/service/.admin_password`，**登录后立即修改**（强密码策略固定，不能放宽）。

手动启动：

```bash
cd python
python -m service.bootstrap
python -m service.run --host 127.0.0.1 --port 8090
```

> 命令中的路径都相对仓库根目录；下文同样如此。需要训练模型或改 Rust 时见
> [`SETUP.md`](SETUP.md)。

### 让业务流量走代理

```bash
# 单路由：客户端 → 采集器 6188 → 真实后端 127.0.0.1:8080
cd proxy
./build.sh run --release -- --listen 0.0.0.0:6188 --upstream 127.0.0.1:8080 \
    --out ../traindata/proxy --stats-out ../traindata/proxy/collector-metrics.json
```

控制台「采集代理」页也可以启停/改配置（admin）。默认 `block_mode=off` 纯采集，
确认阈值在本地良性流量上标定后再切 `enforce`。

### 后端端口必须只监听回环，否则可绕过 WAF

典型错误：WAF 监听 `0.0.0.0:80`，真实后端（phpStudy/Apache/Nginx）监听 `0.0.0.0:8080`。
此时同一个恶意请求会出现两种结果：

| 入口 | 结果 |
|---|---|
| `http://主机/`（WAF 80） | 被规则拦截，返回 **403** |
| `http://主机:8080/`（直连后端） | 后端正常响应 **200**，**完全绕过 WAF** |

原因：采集器是**反向代理**，只处理进入它自己监听端口的连接。8080 不是它的监听端口，
请求不会进入判定流程；WAF 也无法阻止客户端直连一个它没有占用的端口。

正确做法是让 WAF 成为唯一对外入口，真实后端只绑回环：

```apache
# Apache httpd.conf：不要写 Listen 8080（等价于 0.0.0.0:8080）
Listen 127.0.0.1:8080
```

```nginx
# Nginx
listen 127.0.0.1:8080;
```

采集器路由保持不变：

```text
--route name=default,listen=0.0.0.0:80,upstream=127.0.0.1:8080
```

验证：

```bat
netstat -ano -p tcp | findstr LISTENING
```

应看到 `127.0.0.1:8080`（而不是 `0.0.0.0:8080`）和 `0.0.0.0:80`。
从另一台机器访问 `http://<主机IP>:8080/` 必须连接失败；本机
`curl http://127.0.0.1:8080/` 仍应正常，供 WAF 回源。

> Windows 防火墙默认关闭时，任何 `0.0.0.0` 监听都会对局域网开放。改回环是必要修复，
> 防火墙只能作为兜底；改完必须重启后端（phpStudy/Apache/Nginx）才会生效。

## 目录结构

```text
.
├─ rust/                 判定引擎：lib waf_ai_proto + bin waf-ai-proto（一致性门禁）
├─ proxy/                采集数据面：crate waf-collector（Pingora 反向代理 + 双路采集）
├─ proxy_spike/          S4 基座验证（Pingora on Windows MSVC），归档保留
├─ python/               控制面：特征 / 训练 / 标定 / 评估 / 上传解析 / 控制台 API
│  ├─ service/           FastAPI + SQLite + RBAC + 审计
│  └─ artifacts/         产物：策略、规则集、模型 meta、testvec、学习曲线
├─ web/                  React 18 + AntD 5 + ECharts（构建产物由 FastAPI 托管）
├─ rules/                外部规则集（导入后仍走同一条人工生命周期）
├─ deploy/               systemd 模板
├─ traindata/            数据集（**不入库**，见 .gitignore）
├─ install.bat / .ps1    一键安装（Windows）
├─ install.sh            一键安装（Linux）
├─ SETUP.md              完整搭建与运维手册
└─ INSTALL.md            一键安装说明
```

`traindata/`（数据集）、`console.db`、日志、上传件等运行态与大文件都在 `.gitignore` 里。

**仓库自带预置模型产物**：两个现役 ONNX、零日 warm start 训练件，以及
`python/artifacts/models/` 下的代次快照（含血缘清单 `registry_seed.json`）。
克隆后直接启动控制台即可看到模型在跑、代次树完整，**不需要先训练**。
预置代次清单的校验规则见 [`python/artifacts/PRESET.md`](python/artifacts/PRESET.md)；
要复现、增量训练或换成自己的数据，再按 [`SETUP.md`](SETUP.md) 走一遍。

> 2026-12-19 只改了两样：**规则集收窄**（146 条 / 94 block，sha `f9930a2d`）与
> **监督阈值降到 0.2**（策略 v73）。**模型 ONNX 未变**，所以不需要重新训练或换代次；
> 采集器会按 `--reload-interval` 热重载策略与规则。

> 2026-11-16 切到 v28/v30 的三代（监督 `gen-0004` `87f851e0…`、`gen-0005` `ddd54ebc…`，
> 零日 `gen-0005` `2ae506b5…`）已随仓库发布：`.gitignore` 已放行、`registry_seed.json`
> 已重导为 10 代，克隆后控制台的代次树与「当前现役」都能对上。

> 只有「随仓库发布的预置代次」被 `.gitignore` 白名单放行；你本地新训练出来的代次
> 默认仍不入库（见 `.gitignore` 里 `python/artifacts/models/*` 那一段）。

## 训练与上线

训练**不直接覆盖现役产物**，这是整套系统最重要的工程约束：

```text
训练 → artifacts/staging/task_<id>/        （只写 staging）
     → 自动登记为一代 gen-XXXX-<sha>/      （model_registry + 血缘 + 曲线）
     → 切换门禁（备份 → 写槽位 → 重标定 → testvec → SHAP ref → rust 门禁）
     → 重启采集器（换模型必须重启；只换阈值/规则 ≤5s 热重载）
```

```bash
cd python

# 监督通道：正式配方（真实数据 + 困难良性负样本）
python train_realdata.py --features v3 --hard-neg lexical --export

# 增量训练（warm start）：从上一代继续加树
python train_realdata.py --features v3 --hard-neg lexical --export \
    --parent-model artifacts/models/supervised/gen-0001-<sha>/xgb_model.json

# 零日通道
python iforest_lean_onnx.py --data csic --export
python iforest_lean_onnx.py --data csic --export --trees 125 \
    --parent-model artifacts/models/zero_day/gen-0001-<sha>/iforest_model.joblib

# 阈值标定（唯一事实来源）
python thresholds.py --pool csic --fpr 0.01
python export_testvec.py && python export_shap_ref.py
```

> 父代缺训练件（XGBoost 的 `xgb_model.json`、IForest 的 `iforest_model.joblib`）时，
> warm start 会**降级为全量重训**并在任务里写明原因——这是刻意可见的，不会静默假装增量。

## 测试与门禁

| 层 | 命令 | 规模 |
|---|---|---|
| Python 单测 | `cd python && python -m unittest discover -p "test_*.py"` | **279 项** |
| 控制面 API 自检 | `cd python && python -m service.smoke`（需服务已启动） | **39 项** |
| 采集面端到端 | `cd python && python -X utf8 p8_proxy_e2e.py` | **43 项** |
| Rust 判定/熔断守卫 | `cd rust && ./build.sh test --release --lib` | **18 项** |
| 数据目录盘点 | `cd python && python traindata_catalog.py --self-test` | **29 项** |
| 判定一致性门禁 | `cd rust && ./build.sh run --release` | 见[当前状态](#当前状态) |

前端：`cd web && npm run typecheck && npm run build`。

## 文档导航

| 文档 | 内容 |
|---|---|
| [`INSTALL.md`](INSTALL.md) | 一键安装（Windows / Linux）、参数、验证、常见问题 |
| [`SETUP.md`](SETUP.md) | 从零搭建：环境、数据、训练、标定、Rust 门禁、采集器、控制台、全部坑 |
| [`python/README.md`](python/README.md) | 特征、训练、标定、评估、上传解析、脚本清单 |
| [`python/service/README.md`](python/service/README.md) | 控制面 API、模块、数据层、模型代际与切换、自检、待办 |
| [`rust/README.md`](rust/README.md) | 判定引擎、TreeSHAP 移植、一致性校验、已知限制 |
| [`proxy/README.md`](proxy/README.md) | 采集器、落盘 schema、`pred` 语义、接入手册、取舍 |
| [`web/README.md`](web/README.md) | 前端页面、刷新策略、红线 |
| [`ENGINEERING_PLAN.md`](ENGINEERING_PLAN.md) | 工程阶段与风险项状态（S1–S15） |
| [`REALDATA_EVALUATION.md`](REALDATA_EVALUATION.md) | 真实数据评估日志：误报根因、阈值口径、所有数字的出处 |
| [`ARBITER_EVALUATION.md`](ARBITER_EVALUATION.md) | 放行仲裁器（PRD 白基线）评估 + 融合口径阈值决策 + Grokking 对照实验结论 |
| [`AI_FEASIBILITY_REPORT.md`](AI_FEASIBILITY_REPORT.md) | AI 方案可行性（历史报告，结论已被真实数据修正） |
| [`prd.md`](prd.md) | 产品需求（需求源，含实现状态横幅） |
| [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) | 第三方组件与数据许可 |
| `traindata/CATALOG.md` | 数据目录盘点（**由脚本生成**，见下） |

> `traindata/CATALOG.md` 是本地生成文件：`cd python && python traindata_catalog.py`
> 会重新扫描 `traindata/` 并写回（只读盘点，不移动/改名/删除任何文件）。

## 设计红线

这些约束写进了代码和测试，改代码时不要绕过：

1. **采集器不打标签**：原始记录里没有 `label`；标签只能来自出处（蜜罐路径 / 红队时间窗 / 人工复核）。
2. **模型输出与训练标签结构性分离**：`parse_jsonl` 只保留已知键，`pred` 不可能变成标签。
3. **默认不阻断**：`block_mode=off`；要拦必须先有真实本地良性流量标定阈值。
4. **阈值不能在界面手改**：只能「选标定池 → 预览 → 提升」，预览写临时文件，不碰现役策略。
5. **零日通道永不单独阻断**：它只产生 alert。
6. **规则启用 ≠ 合格**：启用只进"测试中"（强制 alert）；合格必须人工确认；提升才进数据面。
7. **已验证规则永不自动熔断**：自动熔断只作用于未验证的 alert 规则。
8. **切换模型必须过门禁**：任一步失败全量回滚，没有绕门禁的快速恢复。
9. **策略 / testvec / Rust 三件套必须同源重生成**，否则门禁或采集器启动即报错。

## 已知限制

- **真实良性池仍然很小**（190 条，目标 ≥2,000）：阈值分位会抖，上线前必须用本业务流量重标定。
- **召回是头号短板**：现役产物对 CSIC 真实异常与公网在野流量的召回都远未达到理想值；
  误报瓶颈已定位为**训练数据未覆盖部署分布（OOD）**，不是特征或模型容量。
- **零日通道跨分布会崩**：CSIC 训练的 IF 在别的分布上误报显著上升，因此默认关闭。
- **Linux 未做逐位一致性验证**：libm 的 `log2` 可能有 1 ULP 差异，CI 应使用数值容差。
- **SQLite 单机**：多人并发/多机部署需要迁 Postgres。
- **流级通道只有采集与 spike，没有生产消费者**。
- **HTTPS 需要前置终止**：采集器监听侧不做 TLS 终止/CONNECT。
- **反向代理不是网络防火墙**：真实后端端口必须只绑 `127.0.0.1`（或由防火墙隔离），
  否则客户端可直连后端端口绕过 WAF。详见[后端端口必须只监听回环](#后端端口必须只监听回环否则可绕过-waf)。

完整的数据与结论见 [`REALDATA_EVALUATION.md`](REALDATA_EVALUATION.md)。

## 许可

本项目以 **GNU Affero General Public License v3.0 or later（AGPL-3.0-or-later）** 发布，
全文见 [`LICENSE`](LICENSE)。

这意味着：如果你修改本项目并**通过网络向用户提供服务**，你必须向这些用户提供
对应源码（AGPL §13）。内部自用、不对外提供网络服务时，AGPL 的义务与 GPL 类似。

## 第三方与数据

- **OWASP CRS 派生规则**：原始许可 Apache-2.0，与 AGPLv3 单向兼容；版权与修改声明保留在
  [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)。
- **`rules/waf_rules.json`**：用户提供的外部规则集，**许可未知**，不随本仓库的 AGPL 重新授权。
- **数据集不随仓库分发**（`traindata/` 已忽略）：2026-11 起为 xlsx 审计表、
  `WAF Data v2`（parquet）、OWASP ModSecurity 日志、WAF-Payload-Collection（GPL-3.0）、
  `WAF_DETECTION_DATASET.jsonl`；逐项许可与用途见 `THIRD_PARTY_NOTICES.md` §2。
- Rust crates、npm 依赖、ONNX Runtime 各自保留原许可。
- **注意**：控制台的 pcap 解析依赖 `scapy`（GPL-2.0-only），与 AGPLv3 不兼容；
  内部使用无碍，对外分发前需替换或拆分该可选功能（见 `THIRD_PARTY_NOTICES.md` §3）。

逐项说明见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)。
