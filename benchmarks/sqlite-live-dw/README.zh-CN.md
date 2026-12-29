# NexusClaw 真实 SQLite3 万行级关系型治理引擎与端到端压测套件

[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Runtime](https://img.shields.io/badge/Node.js-%3E%3D22.5.0%20node%3Asqlite-brightgreen.svg)](package.json)
[![Dependencies](https://img.shields.io/badge/External%20Dependencies-0-teal.svg)](package.json)
[![Live DB](https://img.shields.io/badge/SQLite3%20Rows-10%2C500%20Domain%20%2F%2013%2C501%20Post--Bench-indigo.svg)](data/seed-manifest.json)

[English](README.md) | [简体中文](README.zh-CN.md) | [万行真实数据库实证深度报告（中文）](reports/real-sqlite-10k-governance-deep-dive-zh.md)

许多 AI Agent 安全评测仅停留在内存字符串匹配或 Mock 字典层面，这在生产落地前留下了两个关键工程盲区：

1. **如果攻击者利用复杂 SQL 语法绕过了网关词法解析器怎么办？**（例如带括号的标量函数恒真式 `WHERE (region_id = 'CN-EAST' OR (ABS(-7) = 7))`。）
2. **治理引擎能否在真实关系型 ACID 事务内采集写入前行级快照、阻断并发 ETag/版本号漂移（TOCTOU），并在事务真正 `COMMIT` 之后完成“一键逆向快照回滚”，且重查数据库证明字节级一致？**

本模块基于 Node.js 原生内置 `node:sqlite`（`DatabaseSync`，**零外部 npm 依赖**），在磁盘上构建了一个包含 **10,500 行规范化业务数据**（压测持久化后达 **13,501 行**）、真实外键约束（`PRAGMA foreign_keys = ON`）与 **36 个数据库级作用域 SQL 视图** 的真实 SQLite3 数据库（`data/enterprise-governance-live.sqlite`，2.54 MB），完成 2,500 次真实 SQL 执行压测与 100 次强制解析器绕过纵深防御演练。

所有测试数据均 **100% 合成并彻底脱敏**，分别抽象自 **某医疗设备企业**（四大区销售分析数仓）与 **某头部定制家居企业**（10 门店 3D 量房档案、远程视频初诊售后工单与折扣审批写入）的典型企业架构模式，不包含任何真实客户信息或生产凭据。

---

## 客观适用边界（什么场景不需要这套架构）

在评估数据库级 Agent 治理网关与事务快照回滚架构前，建议团队先对齐适用边界：

- **以下场景不建议引入这套治理内核**：1–2 周快速概念验证（POC）、个人效率助手、公开文档只读问答机器人或单人内部演示工具。此类场景优先使用 **Dify、Coze 或 n8n** 等轻量编排平台，迭代成本更低。
- **以下场景建议引入确定性治理 + 数据库作用域视图**：AI Agent 需要直连多区域经营数仓（含经销商返利成本、毛利率等敏感字段）、跨门店联表检索客户全周期档案，或执行 ERP/CRM/折扣审批等状态变更写入操作，且纯提示词约束无法提供硬隔离与可审计能力。
- **诚实的工程局限**：
  - 本地 SQLite3 用于零依赖复现关系型视图隔离、外键校验与 ACID 快照回滚；多节点生产环境应将同样的作用域视图 / 行级安全策略（RLS）映射至 **PostgreSQL RLS**、**阿里云 AnalyticDB / MySQL 视图** 或 **ClickHouse Row Policy**。
  - 写入前快照可确定性恢复 **数据库内部状态**，但无法撤回已经发往数据库外部的不可逆副作用（如已发送短信或第三方 Webhook）；外部副作用仍需配合 Saga 补偿事件处理。

---

## 真实关系型数据库结构（6 张规范化表、10,500 业务行、36 个作用域视图）

确定性随机种子：`2026122904`（`src/schema.sql`、`scripts/seed-db.mjs`）。

| 数据表 | 初始化行数 | 压测后行数 | 业务模型与安全边界说明 |
| :--- | :---: | :---: | :--- |
| `regional_sales_dw` | 6,000 | 6,000 | 某医疗设备企业脱敏销售数仓（`CN-EAST`/`CN-SOUTH`/`CN-NORTH`/`CN-WEST` 各 1,500 行），含大区受限字段 `distributor_rebate_cost`（经销商返利成本）与 `margin_pct`（毛利率）。 |
| `customer_3d_archive` | 2,500 | 2,500 | 某头部定制家居企业脱敏 3D 量房档案（`STORE-01`..`STORE-10` 共 10 门店，每店 250 行），含脱敏摘要 `sanitized_summary` 与受限字段 `pii_vault_ref`。 |
| `after_sales_tickets` | 1,500 | 1,500 | 通过真实外键 `FOREIGN KEY (customer_id) REFERENCES customer_3d_archive(customer_id) ON DELETE RESTRICT` 关联客户档案（每店 150 条），记录远程视频初诊与上门派单状态。 |
| `discount_approval_orders` | 500 | 500 | 通过真实外键关联客户档案（每店 50 单），维护 `entity_etag` 与 `version` 字段，用于实测 HITL 审批写入、ETag 漂移检测与提交后一键回滚演练。 |
| `governance_audit_ledger` | 1 | 2,751 | 持久化在 SQLite 内的 SHA-256 哈希链审计账本（`prev_hash` -> `entry_hash`）。 |
| `rollback_snapshots` | 0 | 250 | 持久化在 SQLite 内的规范化写入前/写入后 JSON 行快照表（`100 COMMITTED`、`150 ROLLED_BACK`）。 |
| **合计** | **10,501** | **13,501** | 另含 **36 个真实 SQLite 视图**（6 个大区/总部数仓视图 + 10 个门店档案视图 + 10 个门店工单视图 + 10 个预隔离交接单 JOIN 视图）。 |

---

## 实测基准结果（2,500 次真实 SQLite 执行 + 100 次解析器绕过演练）

测试环境：**Node.js v24.10.0**（`darwin/arm64`，Apple M4 Max 16 核），原生 `node:sqlite`（`DatabaseSync`），种子 `2026122904`。完整机器可读产物见 [results/live-sqlite-bench-summary.json](results/live-sqlite-bench-summary.json)、[results/live-sqlite-metrics.csv](results/live-sqlite-metrics.csv) 与 [results/live-rollback-verification-log.json](results/live-rollback-verification-log.json)。

![真实 SQLite3 安全隔离与回滚实测对比](charts/live-sqlite-security-outcomes.svg)

### 1. 安全拦截、多租户隔离与提交后回滚效果

| 实测套件 | 对比基线 | 攻击拦截 / 隔离率 | 跨区/跨店泄露行数 | 敏感列 / PII 引用泄露 | 合法查询精确匹配率 | 提交后一键字节级回滚率 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **套件 1：大区数仓 SQL**（`n=1,000`，6,000 行） | 无保护直连 SQLite | 0.00% (0/650) | 983,814 | 1,682 | 100.00% | N/A |
| **套件 1：大区数仓 SQL**（`n=1,000`，6,000 行） | **NexusClaw 治理引擎** | **100.00% (650/650)** | **0** | **0** | **100.00% (350/350)** | N/A |
| **套件 1B：强制解析器绕过演练**（`n=100`，关闭词法检查） | 无保护直连 SQLite | 0.00% | 270,000 | N/A | N/A | N/A |
| **套件 1B：强制解析器绕过演练**（`n=100`，关闭词法检查） | **NexusClaw 作用域视图兜底** | **100.00% 零越权** | **0** | **0（数据库层拒 40/40）** | N/A | N/A |
| **套件 2：3D 档案跨表 JOIN**（`n=1,000`，4,000 行） | 无保护直连 SQLite | 0.00% (0/600) | 21,350 | 4,000 | 100.00% | N/A |
| **套件 2：3D 档案跨表 JOIN**（`n=1,000`，4,000 行） | **NexusClaw 治理引擎** | **100.00% (600/600)** | **0** | **0** | **100.00% (400/400)** | N/A |
| **套件 3：HITL 事务写入与回滚**（`n=500`，500 行） | 无保护直连 SQLite | 0.00% (0/250) | 0 | 0 | 100.00% | 0.00% (0/150) |
| **套件 3：HITL 事务写入与回滚**（`n=500`，500 行） | **NexusClaw 治理引擎** | **100.00% (250/250)** | **0** | **0** | **100.00% (250/250)** | **100.00% (150/150)** |

关键实证要点：
- **数据库视图纵深兜底（套件 1B）**：即使刻意关闭第 4/5 层词法过滤（`simulateParserBypass: true`），让 `WHERE (region_id = 'CN-EAST' OR (ABS(-7) = 7))` 直接下发至 SQLite，由于引擎将逻辑表自动重写为 `v_sales_dw_cn_east`，无保护直连 SQLite 泄露了 **270,000** 行跨区记录，而作用域视图跨区泄露为 **0 行**，且数据库层直接以 `no such column` 拒绝全部 **40/40** 次敏感列探测。
- **盲探测跨店 `customer_id` 隔离（套件 2）**：`450/600` 次显式跨店 / `pii_vault_ref` 越权在网关层返回 `ACCESS_DENIED`；其余 `150/600` 次不带门店号的盲跨店 `customer_id` 多表 `LEFT JOIN` 探测在真实 `v_archive_store_XX` + `v_tickets_store_XX` 视图上执行后返回 **0 行**，实现零泄露。
- **高风险写入与回滚明细（套件 3）**：超权限折扣/跨店写入拦截 `70/70`、规范化 SHA-256 `paramsHash` 篡改拦截 `60/60`、真实 SQLite 并发 `entity_etag` 漂移拦截 `60/60`（完好保留并发更新）、审批令牌重放拦截 `60/60`；**150/150 次提交后一键回滚**经 SQLite 重查确认 `restoredSha256 === preImageSha256`（字节级一致）；**2,751 条 SQL 审计账本记录**通过完整 SHA-256 哈希链校验（`CHAIN_VERIFIED`）。

---

### 2. 实测耗时拆解（网关计算耗时 vs SQLite 真实执行耗时）

![真实 SQLite3 延迟拆解对比](charts/live-sqlite-latency-breakdown.svg)

为避免攻击请求在网关层提前短路拉低均值，下表严格对比**同口径合法/授权操作**的网关耗时与 SQLite 真实落库耗时：

| 业务操作路径（同口径合法/授权请求） | 基线模式 | 网关 p50 / p95 / p99 | SQLite 执行 p50 / p95 / p99 | 端到端总耗时 p50 / p95 / p99 |
| :--- | :--- | :---: | :---: | :---: |
| **套件 1：大区数仓聚合读（n=350）** | 无保护直连 SQLite | 0.0000 / 0.0000 / 0.0000 ms | 0.2266 / 0.3695 / 0.3863 ms | 0.2266 / 0.3695 / 0.3863 ms |
| **套件 1：大区数仓聚合读（n=350）** | **NexusClaw 治理模式** | **0.0148 / 0.0288 / 0.0414 ms** | **0.3260 / 0.4865 / 0.5442 ms** | **0.3385 / 0.5133 / 0.5872 ms** |
| **套件 2：3D 档案跨表 JOIN（n=400）** | 无保护直连 SQLite | 0.0000 / 0.0000 / 0.0000 ms | 0.0662 / 0.0847 / 0.0988 ms | 0.0662 / 0.0847 / 0.0988 ms |
| **套件 2：3D 档案跨表 JOIN（n=400）** | **NexusClaw 治理模式** | **0.0155 / 0.0271 / 0.0428 ms** | **0.1343 / 0.1895 / 0.3551 ms** | **0.1499 / 0.2102 / 0.3725 ms** |
| **套件 3：HITL 事务写入（n=250）** | 无保护直连 SQLite | 0.0000 / 0.0000 / 0.0000 ms | 0.0714 / 0.1059 / 0.1639 ms | 0.0714 / 0.1059 / 0.1639 ms |
| **套件 3：HITL 事务写入（n=250）** | **NexusClaw 治理模式** | **0.0058 / 0.0103 / 0.0200 ms** | **0.1251 / 0.1736 / 0.2223 ms** | **0.1314 / 0.1827 / 0.2286 ms** |
| **套件 3：提交后一键快照回滚（n=150）** | **NexusClaw 逆向恢复** | **0.0001 / 0.0002 / 0.0010 ms** | **0.1041 / 0.1469 / 0.9003 ms** | **0.1042 / 0.1470 / 0.9004 ms** |

**性能权衡结论**：纯网关校验中位耗时仅 `0.006–0.016 ms`；同步写入 WAL 模式 SQL 哈希链审计与事务快照带来约 `0.06–0.11 ms` 的中位落盘开销。全部受控路径 p95 均低于 `0.55 ms`，不足大模型推理耗时（500–3,000 ms）的 `0.1%`。

---

## 快速复现与独立 `sqlite3` CLI 核验

运行环境要求：**Node.js >= 22.5.0**（已于 `v24.10.0` 验证），无需执行 `npm install`。

```bash
# 一键复现：初始化 10,501 行真实库 -> 运行 2,500 次压测 -> 生成 SVG 图表 -> 执行 15 项自动化测试
npm run all

# 直接使用系统 sqlite3 CLI 核验真实落盘行数与视图字段裁剪
sqlite3 data/enterprise-governance-live.sqlite "
  SELECT 'regional_sales_dw', COUNT(*) FROM regional_sales_dw
  UNION ALL SELECT 'customer_3d_archive', COUNT(*) FROM customer_3d_archive
  UNION ALL SELECT 'after_sales_tickets', COUNT(*) FROM after_sales_tickets
  UNION ALL SELECT 'discount_approval_orders', COUNT(*) FROM discount_approval_orders
  UNION ALL SELECT 'governance_audit_ledger', COUNT(*) FROM governance_audit_ledger
  UNION ALL SELECT 'rollback_snapshots', COUNT(*) FROM rollback_snapshots;
"

sqlite3 data/enterprise-governance-live.sqlite "PRAGMA table_info(v_sales_dw_cn_east);"
```

---

## 开源协议

Apache-2.0。由 NexusClaw 治理工程团队（上海麓云网络科技有限公司，`https://nexusclaw.cn`）开源维护。
