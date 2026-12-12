# v6 修复：正常 opaque token 不再误拦（hex/UUID/JWT/base64/会话 ID）

> 触发：DVWA `javascript` 模块的正常 token 用 **GET** 提交被 403，用 POST 正常。
> 定位结论：**不是规则**，是监督模型把“GET query 里的高熵 opaque 值”判成攻击；
> 同参数 POST 分数 0.3908，GET 0.5161（阈值 0.42）。

## 一、根因

| 请求 | v5 分数 |
|---|---|
| `GET /dvwa/vulnerabilities/javascript/?phrase=success&token=<32hex>&send=Submit` | **0.5161 → block** |
| 同参数 POST | 0.3908 → allow |
| `GET /app/verify?hash=<32hex>` | 0.9888（误判 traversal） |

SHAP Top：`nonalnum_ratio`、`path_entropy`、`val_len_max`、`avg_token_len`。
现有 120 维没有“这是 token 参数/不透明值”的显式信号；只重训旧特征无法稳定泛化。

## 二、v6 特征（120 → 128，仅追加）

| 特征 | 含义 |
|---|---|
| `opaque_token_param_flag` | 参数名属于 token 词表，且值不透明 |
| `opaque_token_value_flag` | 任意参数值是 hex32+/UUID/JWT；token 词表参数上的 base64/长 ID 也算 |
| `hex_token_value_flag` | 32/40/64 位 hex |
| `jwt_value_flag` | 三段 JWT |
| `opaque_token_only_flag` | 有 opaque token，且 token 之外无强攻击信号 |
| `attack_signal_excl_token_flag` | 去掉 token 值后仍有 SQLi/XSS/命令/穿越强信号 |
| `token_with_sqli_flag` | token + SQLi 强信号 |
| `token_with_xss_cmd_trav_flag` | token + XSS/命令/穿越信号 |

实现：

- 在 `unquote_plus(raw_all)` 上计算；
- token 词表包含 `token/access_token/.../phpsessid/jsessionid/sessionid/sessid/connect_sid`；
- 不遮蔽 token 原文，只把 token 值替换为 `TOKEN` 计算“token 外攻击信号”；
- Python `features.py` 与 Rust `features.rs` 逐位一致；v6 前 120 维 = v5 BIT-EXACT。

## 三、语料

`python/gen_opaque_token_benign.py` → `traindata/opaque_token_v6/`：

- 正常 token：hex32/40/64、UUID、JWT、base64、长数字 ID、ETag、API key、SigV4；
- 参数名：token 词表 + `X-Amz-Signature`、`traceparent`、`saml_request`、`PHPSESSID`、`JSESSIONID` 等；
- 路径：DVWA JS、登录/重置/验证/OAuth/支付/webhook/分享/下载/API，共 42 个路径；
- 方法：GET query / POST body；
- 独立留出：`eval_benign` 914 条；
- 攻击负样本：token + SQLi/XSS/命令/穿越（放在 query/body，保证模型可见）；
- header/cookie 攻击不放模型训练集，由规则通道负责（避免污染 `opaque_token_only` 语义）。

另扩 `gen_dvwa_login_benign.py`：加入 `PHPSESSID` / `JSESSIONID` / `sessionid` 查询形态。

## 四、指标（v6 候选）

| 项目 | 结果 |
|---|---|
| opaque-token 良性留出 | **0/914 误拦**（max=0.229） |
| token+攻击留出 | **180/180 拦截**（模型 180；规则 158） |
| 精确 DVWA GET | **0.0003 → allow** |
| 精确 DVWA POST | **0.0002 → allow** |
| report12 CSP | 886/886 检出、0/164 误报 |
| report11 事件 XSS | 10/10（含规则兜底） |
| report1 SQLi | 14/14、原文 9/9 |
| DOM XSS | 12/12（模型 10 + 规则 2） |
| 富文本良性 | 0/319 误报 |
| DVWA 真实良性 | 0/203 误报 |
| 规则阻断误报（12k） | 0.2667%（Wilson95 0.3762%），新规则 0 命中 |

## 五、规则补漏（v6 评估中暴露）

新增/更新：

| 规则 | scope | 动作 |
|---|---|---|
| `xss_event_attribute_all` | full | block（ontoggle/pointer/animation 等事件属性） |
| `cmd_cookie_shell` | cookie | block |
| `cmd_header_shell` | headers | block |
| `trav_cookie_header` | cookie + headers | block |
| `xss_cookie_header_markup` | cookie + headers | block |

验证：`validate_event_rules.py`、`validate_cookie_header_cmd.py` 全 PASS；12k 池新规则 0 命中。

## 六、离线回放

`python/replay_opaque_tokens.py`（最近 `traindata/proxy/raw-*.jsonl`）：

- 命中 opaque-token 请求 61 条；
- `block→allow` 21 条，全部是正常 token（DVWA JS GET v5 0.516 → v6 0.001；登录/安全页 `user_token` 旧阈值期遗留）；
- **`allow→block` 0 条**。

## 七、部署

`python/deploy_gen16.py`：

| 项 | 值 |
|---|---|
| 监督 | `artifacts/xgboost_v20261015_001.onnx`（128 维）sha1_16 `ad375a2e806240b5` |
| 零日 | `artifacts/iforest_lean_v20261015_001.onnx`（128 维）sha1_16 `891f2c334a117c72` |
| 特征名 | `artifacts/feature_names_v6.json` |
| 策略 | v70：监督 0.42（manual-0.42）/ 零日 -8.036291 / 零日开 / 规则 146 条（block 94） |
| 门禁 | BIT-EXACT 205×128；模型/规则/融合/类型/SHAP 全 100% |
| 采集器 | `feat_dim=128`、`policy=70`、`rules=146`、`score_errors=0` |
| 端到端 | `p8_proxy_e2e.py` **48/48 PASS** |

## 八、线上复核

`python/opaque_token_live_check.py`（经 WAF，127.0.0.1 与 192.168.123.172 均 PASS）：

| 用例 | 结果 |
|---|---|
| DVWA JS GET token | **200** |
| DVWA JS POST token | 200 |
| `GET /app/verify?hash=<32hex>` | 404（WAF allow） |
| `code=<base64>&state=<uuid>` | 404（allow） |
| `Authorization: Bearer <jwt>` | 404（allow） |
| token + SQLi / XSS | **403** |
| token + cookie 命令 / header 穿越 | **403** |
| report11 ontoggle | **403** |
| report12 CSP include | **403** |

`report12_live_check.py` 仍全 PASS。

## 九、回滚

```text
模型/策略：copy artifacts\switch_backup\gen16_backup\* -> artifacts\
           del artifacts\feature_names_v6.json
           （让 engine 回退到 feature_names_v5.json；backup 内若含 v6 名文件必须删除）
规则：    如需回到 report12 前：copy artifacts\rules_authoritative.json.bak_report12 -> rules_authoritative.json
重启：    py -3.10 python\restart_proxy.py
```

## 十、残余风险

- 新的 opaque 词语义仍可能被未见过的极端路径/参数组合误判；上线后按 path + 参数名聚合观察，发现新误拦先补语料/特征，不加 allow 规则。
- header/cookie 攻击由规则兜底（模型 C 组仍只看 query/body）；规则覆盖命令/穿越/事件属性三类。
- `dom_benign` 中的 `document.write(...)` 代码片段仍会被 DOM-sink 规则拦（report10 已知代价，非本次回归）。
- 阈值仍为 0.42 运维口径；没有用自动 1% FPR 替代站点口径。