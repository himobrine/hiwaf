# report10 修复：特征契约 v4（96 → 112 维）+ DOM-sink 家族 + 路径形态 + 响应侧硬化

> 起因：`report/report10.md` 证明 **DOM XSS 的 fragment（`#` 之后）投递不经过网络层**，查询参数里的
> XSS 能被 403，但 fragment 里的 payload WAF 完全看不到。同时暴露遗留缺口：
> ① 数据面特征体系只围绕**参数关键词**，对**路径形态**（敏感后缀/编码穿越/探测路径）几乎没有判别力
> （待办清单 ⑤）；② UA 作用域规则只有 SQLi 8 条，XSS/命令/路径类 UA 载荷无确定性别别。

## 一、成体系的结论（先读这个）

| 层 | 能不能"训" | 方法 | 本批次交付 |
|---|---|---|---|
| 真·fragment 投递（`#<script>`） | **训练不了** —— 服务器收不到 fragment，AI/规则输入里根本没有这段数据 | **响应侧硬化**：CSP `connect-src 'self'` 封外联 beacon + Cookie `HttpOnly;SameSite=Lax` 防窃会话 | `proxy/src/filters.rs` 响应注入（默认 exfil），p8 阶段 R10 验证 |
| 服务器可见的 DOM XSS 家族（query/body/cookie/headers 里的 sink） | **能训** | 特征 v4 I 组 8 维 DOM-sink + 确定性规则 | `features.py/issues` I 组 + `add_report10_rules.py` |
| 路径形态（敏感后缀/webshell/编码穿越） | **能训** | 特征 v4 J 组 8 维路径形态 | J 组 + 路径规则 |
| UA 缺口 | **不走 AI**（report3：判定对 UA 恒不变） | UA 作用域确定性规则 | UA 规则 4 条 |

## 二、特征布局（v4 = v3 的 96 + I 组 8 + J 组 8 = 112）

| 段 | 维数 | 内容 |
|---|---|---|
| v3 | 96 | A 形态 11 / B 组成熵 11 / C 关键词 16 / D 攻击模式 4 / E 结构语法 8 / F 特殊字符 30 / G 值域结构 8 / H 头部注入面 8 |
| I 组 DOM-sink | 8 | `dom_write_flag` / `dom_location_fn_flag` / `dom_cookie_r` / `dom_eval_fn_flag` / `dom_attr_event_r` / `dom_uri_js_r` / `dom_sink_mix_flag` / `dom_frag_marker_flag` |
| J 组路径形态 | 8 | `path_sens_suffix_flag` / `path_entropy` / `path_seg_avg` / `path_deep_flag` / `path_backslash_flag` / `path_encoded_dot_r` / `path_ext_susp_flag` / `path_digit_run_flag` |

> **追加不改位**：v4 前 96 维 = v3 逐位一致（Rust 测试 `v4_prefix_equals_v3` 钉死）。

## 三、双版本契约（关键工程决策）

现役数据面跑 **96 维 v3 模型**，v4 是**新代际**（staging）。因此 Rust 侧必须双版本共存：

- `features::extract` = v3/96（数据面现役路径，行为与升级前完全一致）
- `features::extract_v4` = v4/112（staging 门禁 / 训练评估 / 未来切换）
- `engine.rs` 加载时按特征名文件长度探测 `feat_dim`（96/112），`score` 选对应版本
- `rust/tests/features_v3.rs`：3 条断言（v3 BIT-EXACT / v4 BIT-EXACT / v4 前缀=v3）

⚠️ **升级路径**：切到 v4 现役时，`artifacts/` 的 `xgboost_v*.onnx`/`iforest_*.onnx`/
`feature_names_v4.json`/`decision_policy.json` 必须整体替换（模型维度变了，单换任一件都会
在 Rust 侧 `feat_dim` 探测与 ONNX 输入 shape 之间出现静默错配）。

## 四、语料与规则

- 语料：`python/gen_domxss.py` → `traindata/domxss_v4/{attack,benign}_{train,eval}.jsonl`
  （训练 63 攻击 / 54 良性；留出 12/6）。
- 规则：`add_report10_rules.py`（12 条，全部走 Rust 权威回放验证）：
  - DOM-sink 5 条（write/location/doc.cookie/eval/属性注入）→ block
  - 路径 2 条（敏感文件/webshell）→ block/alert（**webshell 文件名探测在真实站点有同名
    误报，降 alert；真实载荷由既有 `custom_waf_ws_001` 兜底**）
  - UA 4 条（XSS/命令/穿越/clara）→ block
  - ⚠️ 曾加入又删除：`path_admin_probe`（wp-login/administrator 是合法登录页，校准池 9 例误报）
- 验证：`python/validate_report10.py`（25 用例，三态 want=block/alert/allow，全 PASS）。

## 五、训练产物（staging → 候选）

| 产物 | 指标 |
|---|---|
| 监督 2000 树 / 112 维 | test acc 0.9908，AUC 0.9991；@1% FPR 检出 99.1%；xss F1 0.997 |
| IForest 零日（100 树） | @1% FPR 检出 47.7% / @5% 100% |
| 决策策略 v62 | 监督 0.004208 / 零日 -7.153619；规则误报 0.376% (Wilson95) ≤ 0.4% 预算 |
| 门禁 | Rust↔Python 特征 BIT-EXACT 205×112；概率/判定/融合/SHAP 全部对齐 |
| report10 语料检出 | **live(v3) 6/12 → v4 10/12**（DOM-sink/路径/编码 fragment 全面补抓） |

## 六、响应侧硬化（fragment 的决定性解法）

- `proxy/src/config.rs`：`CspPolicy`（off/exfil/strict），**默认 exfil**；
  `cookie_harden` 默认开。
- `proxy/src/filters.rs`：`apply_response_hardening`（纯函数 + 单测）——Set-Cookie 幂等补
  `HttpOnly; SameSite=Lax`，未给 CSP 时注入（尊重上游已有的）。
- 控制台：`web/src/pages/Proxy.tsx` 暴露 `csp_policy` / `cookie_harden`。
- 端到端：`python/p8_proxy_e2e.py` 新增阶段 R10 → **48/48 PASS**（含 5 条响应侧断言）。

## 七、测试 / 门禁现状

- 代理：`cargo test` 24/24（新增 report10 硬化 3 条 + `report10_hardening_defaults`）。
- Rust 库：19/19；特征契约双版本 3/3。
- Python 控制面：`test_proxy_api` 38/38；`validate_report10` 25 用例 PASS。
- 端到端：p8 48/48 PASS（阶段 A/B/C/R10/标注全覆盖）。

## 八、切换状态（已切换现役 = v4b）

**现役已是 report10 特征升维代际**（v4b：监督 2000 树 / 112 维 + IForest / 112 维），
`deploy_gen13.py` 完成 promote + 重标定 + testvec/shap + 门禁 + 采集器重启：

| 项 | 值 |
|---|---|
| 监督 | `artifacts/xgboost_v20261015_001.onnx`（112 维，SQLi/XSS F1 0.997+） |
| 零日 | `artifacts/iforest_lean_v20261015_001.onnx`（112 维，@1%FPR 47.7%） |
| 策略 | v67：监督 0.004489 / 零日 -7.153619，规则误报 0.376% ≤ 0.4% |
| 回滚 | `artifacts/switch_backup/gen13_backup/`（v3 旧产物） |

**切换后回归**：eval_bypass 攻击 14/14、原文 9/9、头部 47/47（FPR 0）；DOM XSS 9/12；
p8 端到端含 R10 响应侧硬化全 PASS。

⚠️ **切换后的真实误封与修复（login.php）**：自动标定把监督阈值定在 **0.004489**，而
v3 现役是人工口径 **0.42** —— 敏感度暴涨约 100 倍，导致 `GET /dvwa/login.php?Login=Login`
这类"参数名==值"真实良性形态被误拦。修复：
  * `decision_policy.json` 监督阈值改回 **0.42**（与 v3 一致，DVWA 良性 max 分 0.2362
    vs 攻击 min 分 >0.96，分离充分），`target_fpr="manual-0.42"` 并写 note；
  * **教训**：通用池 1%FPR 自动标定的阈值 ≠ 上线站点的真实分布阈值。
    **切换/上线必须用真实本地良性重标定**（S9/S12 处方），或沿用站点已证明的运维口径，
    不能机械用默认档位。复验：DVWA 35 形态 0 误封、query/body 权威攻击 0 漏放。

⚠️ **反射型 XSS 富文本误拦（v4d 治本，2026-12-12 已切换）**：用户反馈正常 `<b>hi</b>`
也被 403。诊断发现两层：
  * `<b>/<i>/<p>` 等简单标签实际分低（0.01–0.19），0.42 阈值下**本就放行**——用户见
    到的 403 是旧阈值 0.004489 时代；
  * **真正误拦**：`<strong>`(0.83)/`<span>`(0.77) 等"标签+属性"富文本被模型判高——
    训练语料缺"正常富文本内容"样本，属于 **OOD 误报**（实测 268 条富文本留出误报
    **64.6%**）。
修复（**v4d**）：新增 `gen_richtext_benign.py` → `traindata/richtext_benign/`（2232 条
无事件富文本 + `||` 自然文本，自检 0 事件样本），并入 v4d 训练。效果：
  * 富文本良性误报 **64.6% → 0%**（319 条 max=0.020）；
  * `stone||scissors` 等 `||` 自然文本误伤一并修复；
  * SQLi 14/14、DOM 攻击、DVWA login 全部不回归（三连评估 + p8 48/48 全绿）。

⚠️ **训练配方的关键教训**：v4 首次全量重训只并入 `domxss_v4`，导致 report1 的
`sqli_bypass_v3` 针对性语料缺失 → SQLi 绕过检测从 14/14 崩到 0/14。修复版 **v4b**
把 `sqli_bypass_v3`（attack/benign/header 训练集）+ `domxss_v4` **同时并入**
`--extra-jsonl` 才恢复两者俱佳。**任何全量重训都必须带上 historical bypass 语料**，
否则会"修了 report10、砸了 report1"。

## 九、未提交清单（用户确认前不动）

- 新增：`add_report10_rules.py` / `validate_report10.py` / `gen_domxss.py` /
  `eval_domxss.py` / `UPGRADE_TO_FEATURES_V4.md` / `traindata/domxss_v4/`
- 修改（工作区）：`proxy/src/{config,filters}.rs`、`proxy` 二进制、
  `python/features.py`（v4 分支）、`python/artifacts/rules_authoritative.json`、
  `python/artifacts/decision_policy.json`（规则段指纹同步，supervised/zero_day 阈值未动）、
  `rust/src/{features,engine,main}.rs`（双版本）、`rust/tests/features_v3.rs`、
  `python/export_*`（v4 输出路径）、`web/src/pages/Proxy.tsx`、`service/` 若干。
- **未切换现役模型**：v4 训练产物在 `python/artifacts/staging/waf2026_v4/`，
  `artifacts/xgboost_v20261015_001.onnx` 仍是 96 维 v3 —— 数据面行为与升级前一致。

## 九、已知边界

- 真·fragment 投递（浏览器剥离 `#...` 后才发请求）仍不在请求侧：**WAF 不兜底**，
  由响应侧 CSP/HttpOnly + 应用侧修复（`document.write` → `textContent`）+ CSP 一起治理。
- `path_webshell` 是 alert：接口同名的正常文件不阻断，真实 webshell 载荷靠 upload/rce 组。
- 零日通道跨分布迁移差（项目已知限制）：v4 的 IForest 同样需上线后用本地流量重标定阈值。