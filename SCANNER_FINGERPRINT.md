# 扫描器特征检测与防护（scanner-fingerprint-v1）

对应 PRD：`prd_rules_scaner.txt`。本功能作为**独立规则包**接入，不改动现有 146 条
`rules_authoritative.json` 的职责边界，但与其共用统一权重等级、统一阻断线、热重载、
事件留存与控制台权限模型。

## 1. 统一权重等级

所有规则（现有规则 / 扫描器规则 / 行为评分）只允许以下离散权重，禁止任意小数：

| 等级 | 权重 | 语义 |
|---|---:|---|
| L1 阻断级 | 100 | 强指纹 / OOB / 直接阻断（`action=block` 只能使用 100） |
| L2 高危级 | 60 | 高危攻击 |
| L3 中等级 | 40 | 高置信弱指纹 / 强行为信号 |
| L4 中低级 | 30 | 弱指纹 / 一般行为 |
| L5 低级 | 20 | 低置信信号 |
| L6 提示级 | 10 | 提示性信号 |

统一阻断线固定为 **100**（`scanner` 包 `block_line` 必须为 100，不允许单独阈值）。
动作语义：`block` 命中直接阻断；`score` 权重累加、达到 100 阻断；`log` 只记录。
观察模式（`observation_groups`）把命中降级为 `log`，仅记录 `would_block`。

现有规则权重已迁移到同一等级体系：`block` 规则统一为 100；`alert` 规则按
severity 映射到 100/60/30/10。迁移脚本与门禁见 `python/migrate_unified_weights.py`，
`decision_policy.json` 的 `rules.min_weight_to_block` 同步为 100。

## 2. 规则包

产物：`python/artifacts/scanner_fingerprint_v1.json`（由 `python/build_scanner_package.py` 生成）。

首版包含：
- 38 条 UA 强指纹（sqlmap / Nikto / Acunetix / Nessus / OpenVAS / gobuster / ffuf /
  masscan / Metasploit / nmap，权重 100，`action=block`）；
- 6 条 OOB 回连域名规则（burpcollaborator.net / interactsh / oastify / `oast.*`，
  权重 100，`action=block`）；
- 5 条弱指纹（Nuclei / dirsearch / WPScan / httpx / ZGrab，权重 40/30/20，
  `action=score`，单独命中不阻断）；
- 5 条行为评分（404 比例高、路径熵低、缺浏览器头、模板路径命中、速率异常，
  权重 30/20/20/10/10，`action=score`）。

`match_type` 支持：`ua_contains`、`ua_regex`、`header_contains`、`param_contains`、
`path_regex`、`oob_domain`、`behavior_window`、`conditions`（AND/OR 条件组）。
命中证据脱敏后写入原始记录 `scanner` 块，并由 ingest 写入 `event_scanner_hits`。

## 3. 行为窗口

按源 IP 维护有界滑动窗口（默认 60s，最大条目数可配，路径桶有界，防内存膨胀）。
**响应后更新窗口**：404 等状态码只有拿到上游响应后才知道，因此 `enforce` 下行为信号
对后续请求生效（最多一次请求的滞后）；`dry_run` 同样先判定再更新，保持口径一致。

## 4. 授权扫描白名单

独立于现有 IP 全局白名单（`ip_lists.json`），产物 `scanner_allowlist.json`：
按 IP/CIDR、UA、路径正则、有效期（必填）配置，需记录审批人与原因。
命中只豁免**扫描器规则**阻断，保留命中日志（`whitelisted_by`）与审计；
过期自动失效。控制台 API：

- `GET/POST/PATCH/DELETE /api/scanner/allowlist`
- `GET /api/scanner/rules`、`/current`、`/export`、`/versions`
- `PUT /api/scanner/rules`、`POST /api/scanner/rules/import`、`POST /api/scanner/rules/validate`
- `POST /api/scanner/rules/rollback/{name}`
- `GET /api/scanner/reports/summary`
- `GET /api/scanner/candidates`、`POST /api/scanner/candidates/{import,review,apply}`

控制台新增「扫描器规则」页面（规则包导入导出/版本回滚、授权白名单、指标报表、
公开源候选审核）。

## 5. 公开特征源导入（FR-10）

`scanner_candidates` 表保存候选：记录来源 URL、许可证、许可证是否通过；
许可证不在白名单（internal/mit/apache-2.0/bsd/isc/cc0/unlicense）则标记 rejected。
导入**只进候选池**，必须人工审核（approve/reject）后再 `apply`；即使合并进规则包，
也强制 `enabled=false`，需人工灰度观察后启用。

解析器支持 JSON 数组/对象、JSONL、每行一条 UA、Suricata `http.user_agent` 的
`content:"..."` 与 `pcre:"/.../"` 规则；可用控制台「扫描器规则 → 公开源候选 →
导入候选 JSON」或 CLI 脚本：

```bat
py -3.10 python\import_scanner_sources.py --source bad-user-agents ^
  --license MIT --url https://example/bad-user-agents.json --actor admin
py -3.10 python\import_scanner_sources.py --source suricata-hacktool ^
  --license GPL-2.0 --file hacktool.rules --actor admin
```

## 5.1 行为信号（FR-11）与报表导出（FR-12）

- 采集记录新增稳定字段 `scanner_signals`：`window_sec / requests / not_found /
  not_found_ratio / requests_per_min / path_entropy / distinct_paths /
  missing_browser_headers / template_path_hit`；只含统计量与布尔值，不含原始请求内容，
  可通过 `--no-scanner-signals` 关闭。首期**不改变模型 128 维特征契约与阻断逻辑**。
- 入库后写入 `events.scanner_signals_json`，事件详情接口返回 `scanner_signals`。
- 报表 API：`GET /api/scanner/reports/summary`（含 `by_day`）、
  `GET /api/scanner/reports/export?period=daily|weekly&format=csv|json`
  （带 UTF-8 BOM 的 CSV / JSON 日报与周报）、
  `GET /api/scanner/hits?rule=&category=&action=&src_ip=&days=`（按规则/工具/动作检索命中）。
  控制台「扫描器规则 → 指标报表」提供日报/周报导出按钮。

## 6. 运行与验证

```bat
rust\build.bat build --release
proxy\build.bat build --release
py -3.10 python\scanner_e2e.py
py -3.10 -m unittest service.test_scanner_rules   :: 在 python/ 目录执行
```

采集器新增参数：
- `--scanner-rules <file>` / `--no-scanner-rules`（默认 `python/artifacts/scanner_fingerprint_v1.json`）
- `--scanner-allowlist <file>` / `--no-scanner-allowlist`（默认 `python/artifacts/scanner_allowlist.json`）

扫描器规则包与白名单均走 `--reload-interval`（默认 5s）sha1 轮询、校验通过后原子替换；
失败保留旧版本并将错误写入指标 `reload.last_err` / `scanner_allowlist_last_err`。
回滚通过控制台快照恢复，配合热重载在秒级生效（< 5 分钟）。
