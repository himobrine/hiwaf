# report12 修复：v5 特征（120 维）+ CSP 同源上传脚本规则

> 起因：`report/report12.md` 证明 DVWA CSP 模块可通过
> **上传 `.js` + `include=<同源上传路径>` + CSP `script-src 'self'`** 执行同源脚本。
>
> 结论：**规则层是确定性护栏，AI 层新增 K 组特征后才真正“学得会”**。
> 只重训旧 112 维模型无效：实测同源 include 与良性 CDN include 的特征向量几乎相同
> （见 §2）。

## 一、根因（实测）

现役 v4e（112 维）对 report12 关键请求打分：

| 请求 | 分数（阈值 0.42） |
|---|---|
| `include=http://<本站>/dvwa/hackable/uploads/csp_payload.js` | 0.0030 |
| `include=https://cdn.jsdelivr.net/.../alert.js`（良性） | 0.0011 |
| `include=header.html`（良性） | 0.0030 |

特征差异只有 `digit_ratio`（IP 主机名）等字符比例；现有 112 维没有
“脚本源参数 + 可写目录 + 脚本扩展名”的判别式。**直接重训只会学到 IP-vs-域名**。

另外，multipart 上传的文件内容 **不进 AI 输入**（`features::Request` 没有 upload 字段，
`decision_text` 对 multipart 返回空串），因此上传内容只能由规则通道兜底。

## 二、规则层（立即生效，不依赖模型）

新增 `python/add_report12_rules.py`，向 `python/artifacts/rules_authoritative.json` 注入：

| 规则 | scope | 动作 | 说明 |
|---|---|---|---|
| `upload_ext_js` | upload | block | `filename="*.js/.mjs/.hta"`（含尾点/空格/大小写） |
| `upload_js_sink` | upload | block | 上传内容含 `document.title/cookie/domain/write`、`window[...]`、`fetch(`、`eval(`、`atob(`、`location=` |
| `path_upload_script` | path | block | 浏览器访问 `/uploads/`、`/uploaded/`、`/hackable/uploads/` 下的 `.js/.mjs/.jsx/.hta` |
| `csp_include_writable_script` | query + body | block | `include/src/url/file/...` 指向 `uploads/uploaded/hackable` 的脚本 |
| `csp_include_js_scheme` | query + body | block | `include=javascript:/data:/vbscript:` |
| `csp_include_files_script` | query + body | alert | `userfiles/attachments/tmp/temp/files` 目录脚本（可能合法，先观察） |

验证：

- `python/validate_report12.py`：22 用例全 PASS（Rust 权威 `rules replay`）。
- 12k 校准池：6 条新规则命中 **0**，规则阻断误报保持 **0.2667%（Wilson95 0.3762%）**。
- 规则热重载 ≤5s；切换后 `rules_active_n=141`。

## 三、v5 特征（120 维，仅追加不改位）

v5 = v4 的 112 维 + K 组 8 维：

| 特征 | 含义 |
|---|---|
| `src_param_url_flag` | 参数值是绝对/协议相对 URL |
| `src_param_script_ext_flag` | 参数值以 `.js/.mjs/.jsx` 结尾 |
| `src_param_writable_dir_flag` | 参数值落在 `uploads/uploaded/hackable/userfiles/attachments/tmp/temp/files` |
| `src_param_same_origin_flag` | 相对路径/`../`/`//`/localhost/内网 IP |
| `src_param_js_scheme_flag` | `javascript:/data:/vbscript:` 型参数值 |
| `src_param_url_r` | URL 型参数值占比 |
| `script_sink_flag` | query/body 含 `document.title/cookie/domain/write`、`window[`、`location=`、`fetch(` 等 sink |
| `script_sink_r` | sink 频次占比 |

实现要点：

- K 组在 **`unquote_plus(raw_all)`** 后的文本上计算；Python 用 `urllib.parse.unquote_plus`，
  Rust 用 `decode::unquote_plus`（已有逐字节等价实现）。
- `features::extract_v5` / `feature_names_v5.json` / `FEATURE_DIM_V5=120`；
  v3/v4 行为逐位不变（`rust/tests/features_v3.rs` 的 v4/v5 前缀测试全绿）。
- 修复了一个切换期发现的探测 bug：engine 原来的两个独立 `if` 会在读到 120 维后
  又把 names 覆盖成 96 维（表现为「模型 Expected 120, Got 96」）；已改为嵌套回退。

## 四、语料

| 语料 | 内容 |
|---|---|
| `traindata/csp_bypass_v5/attack_train.jsonl` | 3,586 条：可写目录脚本 include（绝对/相对/编码/大小写/query/fragment）、`javascript:/data:`、脚本 sink、上传 JS 文本 |
| `traindata/csp_bypass_v5/benign_train.jsonl` | 584 条：CDN include、`/static|/assets|/js`、模板 include、普通 URL 参数、图片/PDF 上传 |
| `traindata/dvwa_login_v5/benign_train.jsonl` | 1,446 条：DVWA login/index/security/功能页真实导航（含同源 referer、`id=1`、`session=`、`user_token=`） |
| 独立留出 | `csp_bypass_v5/eval_{attack,benign}`（886 / 164）+ `dvwa_login_v5/eval_benign`（360） |

生成器：`python/gen_csp_bypass.py`、`python/gen_dvwa_login_benign.py`。

## 五、训练与指标

训练配方：`train_wafdata.py --features v5 --no-parent --export --rounds 400 --depth 8`，
并入全部历史绕过语料（sqli_bypass_v3 / domxss_v4 / richtext_benign / xss_event_v4e /
csp_bypass_v5 / dvwa_login_v5），避免“修 report12 砸 report1/10/11”。

| 指标 | 值 |
|---|---|
| 监督模型 | 2000 树 / 120 维，test acc 0.9909，AUC 0.9991 |
| report12 CSP 留出 @0.42 | **攻击 886/886（100%）**，良性 0/164（0%） |
| DVWA 真实良性 203 条 @0.42 | **0 误报**（max=0.173） |
| report11 事件 XSS 留出 | 10/10（v4e 为 8/10） |
| report1 SQLi 留出 / 原文 | 14/14、9/9 |
| 富文本良性 319 条 | 0 误报（max=0.012） |
| 零日 IForest | 100 树 / 120 维；@1%FPR 25.2%，@5% 99.9% |

回归脚本：`python/eval_v5_regression.py`、`python/eval_csp_bypass.py`。
已知基线：`domxss_v4` 攻击 10/12（与 v4e 相同，属 report10 遗留），不影响本次验收。

## 六、产物与切换

切换脚本 `python/deploy_gen14.py`（备份 `artifacts/switch_backup/gen14_backup/`）：

| 项 | 值 |
|---|---|
| 监督 | `artifacts/xgboost_v20261015_001.onnx`（120 维）sha1_16 `de45834328c6c239` |
| 零日 | `artifacts/iforest_lean_v20261015_001.onnx`（120 维）sha1_16 `935210bf6c4baa84` |
| 特征名 | `artifacts/feature_names_v5.json` |
| 策略 | v68：监督 0.42（manual-0.42）/ 零日 -7.748980 / 零日开 / 规则 141 条 |
| 门禁 | Python↔Rust BIT-EXACT 205×120；模型/规则/融合/类型/SHAP 全 100% |
| 采集器 | `bin/waf-collector.exe` 重启，`feat_dim=120`，`policy=68`，`rules=141` |
| 端到端 | `p8_proxy_e2e.py` **48/48 PASS** |

## 七、线上复核

`python/report12_live_check.py`（经 WAF `127.0.0.1:80` → 上游 `127.0.0.1:8080`）：

| 用例 | 结果 |
|---|---|
| 上传 `csp_payload.js` | **403** |
| `include=http://<本站>/dvwa/hackable/uploads/csp_payload.js` | **403** |
| 直接 GET `/dvwa/hackable/uploads/csp_payload.js` | **403** |
| `include=https://cdn.jsdelivr.net/.../alert.js` | 200 |
| `/dvwa/dvwa/js/dvwaPage.js` | 200 |
| 上传普通 `photo.jpg` | 200 |
| report11 `<details open ontoggle=...>` | **403** |
| 基线 CSP 页 / 登录 | 200 |

## 八、残余风险 / 边界

- 上传文件内容 AI 仍看不到（结构上只由 `upload` 规则兜底）；若要 AI 覆盖 multipart，
  需把 `upload` 纳入特征契约，改动更大。
- 应用侧 CSP `script-src 'self'` 仍允许“任意同源脚本”；WAF 只堵可写目录/上传入口，
  `include` 指向非上传目录的同源 `.js` 仍属应用 CSP 配置问题（建议 nonce/hash）。
- CSP 白名单 CDN（jsdelivr/unpkg 等）可托管任意用户 JS，WAF 不擅自阻断合法 CDN。
- 判定失败（模型加载/维度错配）时采集器仍按既有设计 fail-open（只采集不阻断）；
  本次的维度探测 bug 已修复，并建议后续把「feat_dim 与 ONNX 输入 shape 不一致」
  改为启动期硬失败。

## 九、回滚

```text
模型/策略：copy artifacts\switch_backup\gen14_backup\* -> artifacts\
           （注意：若用 gen14_backup 里的 feature_names_v5.json，务必同时确认
             模型也是 120 维；回滚到 v4 时必须删除 artifacts\feature_names_v5.json，
             让 engine 回退到 feature_names_v4.json）
规则：    copy artifacts\rules_authoritative.json.bak_report12 -> rules_authoritative.json
重启：    py -3.10 python\restart_proxy.py
```

> 教训：`feature_names_v5.json` 在**切换前**不应放进现役 `artifacts/`；否则旧模型
> 重启后会按 120 维提取特征并出现 "Expected 120, Got 96/112"。本次已在切换窗口内
> 修复 engine 的嵌套回退逻辑，并把该文件与 v5 模型一起切换。