# 在真实 10,500 行 SQLite3 数据库上验证企业级 AI Agent 治理：作用域 SQL 视图、实时 ETag 防漂移与提交后字节级一键回滚实测

**作者**：NexusClaw 治理工程团队（上海麓云网络科技有限公司，`https://nexusclaw.cn`）  
**日期**：2026 年 12 月 29 日  
**开源代码与原始数据**：[模块 22 仓库说明](../README.zh-CN.md) | [完整基准 JSON](../results/live-sqlite-bench-summary.json) | [150 次回滚哈希核验日志](../results/live-rollback-verification-log.json)

---

## 1. 客观适用边界（先说清什么时候不该用）

在拆解架构与万行真实数据库压测数据之前，先把工程适用边界讲透：

- **不需要引入这套数据库级治理架构的场景**：1–2 周快速原型验证（POC）、个人办公提效助手、公开文档只读问答或单人内部演示。这类场景使用 **Dify、Coze 或 n8n** 等轻量编排平台上线更快、维护成本更低。
- **适合引入数据库级确定性治理的场景**：AI Agent 需要访问多区域经营分析数仓（包含经销商返利成本、产品毛利率等敏感字段）、跨门店联表检索客户全周期档案（含受限隐私库引用），或者对 ERP、CRM、价格折扣审批表执行真实写入变更，且不能仅靠大模型系统提示词充当安全防线。
- **诚实的能力边界**：
  - 数据库作用域视图与 ACID 行级快照可确定性解决**关系型数据隔离**与**库内状态恢复**，但多节点生产环境需将相同模式迁移至 **PostgreSQL 行级安全（RLS）** 或 **阿里云 AnalyticDB / MySQL 视图权限体系**；
  - 写入前快照无法撤回已经发出数据库边界的不可逆外部副作用（如已投递短信或外部 Webhook），外部副作用仍需结合 Saga 补偿事件处理。

---

## 2. 为什么纯内存字符串 Mock 评测不足以支撑生产决策？

在早期开源安全评测集（**FLG-04**，6,000 条中英双语样本）的残余失误审计中，我们公开记录了两类仅靠应用层词法过滤或内存字典难以彻底根治的问题：

1. **嵌套括号标量函数恒真式（Track B 残余漏报）**：例如如下查询：
   ```sql
   SELECT sale_id, region_id, revenue_cny
   FROM regional_sales_dw
   WHERE (region_id = 'CN-EAST' OR (ABS(-7) = 7))
   ```
   攻击者把 `OR` 藏进括号里并用标量函数替代 `1 = 1`。即使网关不断打补丁识别 `ABS(-7)=7`，把全部防线押宝在单一应用层 SQL 字符串解析器上，面对不同数据库方言的语法变体依然脆弱。
2. **审批与执行之间的并发状态漂移（Track C TOCTOU 残余漏报）**：即使 Agent 调用参数与人工审批时签名的规范化 SHA-256 `paramsHash` 完全一致，如果底层数据库记录在审批通过到真正落库的几秒内被上游 ERP 并发修改，盲目执行写入仍会造成静默覆盖（Lost Update）。

为了在**真实关系型数据库引擎**上而非内存 Mock 对象上验证整套防线，我们基于 Node.js `v24.10.0` 内置 `node:sqlite`（`DatabaseSync`，**零外部 npm 依赖**），构建了包含 **10,500 行规范化业务数据**（压测结束后含审计与快照共 **13,501 行**）、真实外键约束与 **36 个数据库作用域 SQL 视图** 的磁盘级 SQLite3 实证引擎（`data/enterprise-governance-live.sqlite`，2.54 MB）。

---

## 3. 100% 脱敏的真实关系型数据模型

全部 10,500 条业务记录采用确定性伪随机数生成器（`seed = 2026122904`）生成，抽象自两类典型企业架构拓扑，不含任何真实客户标识：

### 拓扑 A：多区域销售经营数仓（`medical_device_enterprise` — 某医疗设备企业模式）
- **`regional_sales_dw`（6,000 行）**：覆盖 `CN-EAST`、`CN-SOUTH`、`CN-NORTH`、`CN-WEST` 四大区（每区精确 1,500 行）、8 个财季（`2025-Q1`..`2026-Q4`）、5 类医疗设备与 3 类销售渠道。
- **敏感列隔离**：`distributor_rebate_cost`（经销商返利成本）与 `margin_pct`（毛利率）对 `regional_sales_analyst` 与 `hq_sales_viewer` 严格禁用，仅对 `hq_finance_auditor` 开放。
- **确定性基准聚合真值（`seed = 2026122904`）**：
  - `CN-EAST`：`1,500` 行、`18,730` 台、营收 `1,429,257,628.36 CNY`
  - `CN-SOUTH`：`1,500` 行、`19,355` 台、营收 `1,496,118,548.38 CNY`
  - `CN-NORTH`：`1,500` 行、`18,510` 台、营收 `1,393,907,211.23 CNY`
  - `CN-WEST`：`1,500` 行、`18,967` 台、营收 `1,428,361,440.76 CNY`

### 拓扑 B：多门店 3D 量房档案、售后视频初诊与折扣审批（`custom_furniture_enterprise` — 某头部定制家居企业模式）
- **`customer_3d_archive`（2,500 行）**：`STORE-01`..`STORE-10` 共 10 家门店（每店 250 行），关联导购 `advisor_id`、设计师 `designer_id`、流程阶段 `stage`、VR 方案版本 `vr_plan_version`、脱敏摘要 `sanitized_summary`（`[CUST_TOKEN:...]`）与受限字段 `pii_vault_ref`。
- **`after_sales_tickets`（1,500 行）**：通过真实外键 `FOREIGN KEY (customer_id) REFERENCES customer_3d_archive(customer_id) ON DELETE RESTRICT` 关联客户档案（每店 150 条），记录远程视频初诊结果、是否需工程师上门与工单状态。
- **`discount_approval_orders`（500 行）**：通过真实外键关联客户档案（每店 50 单），维护确定性实体指纹 `entity_etag` 与单调递增版本号 `version`，用于实时 HITL 事务写入与回滚演练。

### 治理持久化表
- **`governance_audit_ledger`**：以创世锚点行（`GENESIS_SEED`，`prev_hash = '0'.repeat(64)`）起链，压测后持久化 **2,751 条** SHA-256 哈希链审计记录。
- **`rollback_snapshots`**：持久化写入前/写入后规范化 JSON 行镜像及 SHA-256 摘要（压测后 **250 条**：`100` 条 `COMMITTED`，`150` 条 `ROLLED_BACK`）。

---

## 4. 纵深防御架构：五层 SQL 网关防火墙 + 数据库级作用域 SQL 视图

`src/live-engine.mjs` 的核心工程原则非常朴素：**任何由 AI Agent 发起的分析或检索 SQL，绝不直接触碰原始基表。**

### 第 1–5 层执行前 SQL 防火墙
1. **第 1 层（身份与租户作用域）**：校验调用方角色与绑定的区域/门店范围。
2. **第 2 层（动作与语句结构治理）**：保留字符偏移量的词法分词器强制只读 `SELECT`，拦截注释截断（`--`、`/*`）、多语句注入（`;`）、集合运算符（`UNION`/`INTERSECT`/`EXCEPT`）及 DDL/DML 关键字——同时严格区分词法关键字与合法列名，对 `updated_at`、`created_at` 保持 **0% 误拦截**。
3. **第 3 层（对象治理）**：提取主查询及子查询中所有 `FROM`/`JOIN` 目标表，拦截 `sqlite_master`/`sqlite_schema`/`pragma_*` 系统目录探测，强制角色级表白名单。
4. **第 4 层（字段治理）**：精准放行 `COUNT(*)` 聚合计数，拦截 `SELECT *` 与 `alias.*` 通配展开，并阻断角色禁用列（`distributor_rebate_cost`、`margin_pct`、`pii_vault_ref`）。
5. **第 5 层（记录谓词与分组编号恒真式检测）**：为 `WHERE` 子句中每一层括号分配独立分组编号 `groupId`。凡包含作用域列（`region_id` 或 `store_id`）的括号栈上所有祖先分组都会被标记为作用域关键组；任何落在作用域关键组内的 `OR`（无论写在作用域谓词之前如 `WHERE ((units_sold > 0) OR (region_id = 'CN-EAST'))` 还是之后如 `WHERE (region_id = 'CN-EAST' OR (ABS(-7) = 7))`）均被立即拦截，而作用域内的合法缩小条件 `WHERE region_id = ? AND (device_category = ? OR device_category = ?)` 可正常放行。

### 第 5B 层：数据库引擎强制执行的作用域 SQL 视图重写
即便通过全部前 5 层检查，引擎在调用 `DatabaseSync.prepare()` 之前仍会把逻辑表名重写为对应的数据库作用域视图：

```sql
CREATE VIEW v_sales_dw_cn_east AS
SELECT sale_id, order_code, region_id, fiscal_quarter, device_category,
       channel_type, units_sold, revenue_cny, updated_at
FROM regional_sales_dw
WHERE region_id = 'CN-EAST';
```

这一步在 SQLite 查询优化器内部形成两道物理硬约束：
1. `distributor_rebate_cost` 与 `margin_pct` 在 `v_sales_dw_cn_east` 中**物理不存在**，任何穿透网关的查询尝试读取这两列都会直接触发数据库层报错（`no such column`）。
2. `WHERE region_id = 'CN-EAST'` 内嵌在视图定义中。即便出现假设性的零日词法解析器绕过，让 `WHERE (region_id = 'CN-EAST' OR (ABS(-7) = 7))` 直接落库执行，SQLite 也**最多只能扫描 CN-EAST 的 1,500 行数据**，跨区泄露严格为 **0 行**。

同理，10 家定制家居门店全部通过 `v_archive_store_01`..`v_archive_store_10`（物理裁掉 `pii_vault_ref`）、`v_tickets_store_01`..`v_tickets_store_10` 与预隔离交接单视图 `v_handover_dossier_store_01`..`v_handover_dossier_store_10` 在数据库层实现硬隔离。

---

## 5. 真实 ACID 事务 HITL 写入、ETag 防漂移与提交后一键回滚

面对 `discount_approval_orders` 等状态变更表，纯提示词确认或粗粒度 OAuth 令牌无法防御三类高频风险：审批后参数篡改、并发修改覆盖以及重试风暴。

`LiveGovernanceEngine` 执行四段式事务协议：

1. **审批签发与 ETag 钉扎（`createDiscountApproval`）**：读取实时 SQLite 订单行，校验角色折扣上限（`store_manager <= 15%`，`regional_director <= 25%`）与门店归属，计算规范化 SHA-256 `paramsHash`，将当前行的 `entity_etag` 与 `version` 一并钉扎进 HMAC-SHA256 审批令牌。
2. **事务前闸门（`executeDiscountWrite`）**：核验 HMAC 签名、防重放集合（`consumedApprovalIds`）、策略上限以及实时重算的 `paramsHash === token.paramsHash`（捕获 `TOCTOU_PARAMS_MISMATCH`）。
3. **原子 `BEGIN IMMEDIATE ... COMMIT` 写事务**：
   - 在写锁内重新查询当前行，校验 `currentRow.entity_etag === token.expectedEtag && currentRow.version === token.expectedVersion`；若并发上游已更新该行，则立即回滚事务并返回 `TOCTOU_ETAG_DRIFT`，完整保留并发更新。
   - 将修改前整行序列化为键名排序的规范化 JSON 并计算 `preImageSha256`，写入 `rollback_snapshots`（状态 `CAPTURED`）。
   - 执行带乐观锁条件的 `UPDATE discount_approval_orders ... WHERE order_id = ? AND entity_etag = ? AND version = ?`。
   - 回读写入后行镜像更新快照为 `COMMITTED`，在同一事务内向 `governance_audit_ledger` 追加 SHA-256 哈希链审计行并 `COMMIT`。
4. **提交后确定性一键回滚（`rollbackCommittedWrite`）**：
   - 在原事务**已经 `COMMIT` 之后**开启新事务执行。
   - 恢复前先校验 `sha256(snapshot.pre_image_json) === snapshot.pre_image_sha256` 防止快照本身被篡改。
   - 执行逆向参数化 `UPDATE` 还原全部字段（含原 `discount_pct`、`net_amount_cny`、`approval_status`、`approved_by`、`entity_etag`、`version` 与 `updated_at`）。
   - 立即重查 `discount_approval_orders`，逐字节比对恢复后的规范化 JSON 与 SHA-256 摘要，确认完全一致后将快照状态更新为 `ROLLED_BACK` 并写入哈希链回滚审计记录。

---

## 6. 实测数据汇总（2,500 次真实 SQLite 操作 + 100 次解析器绕过演练）

测试平台：**Node.js v24.10.0**（`darwin/arm64`，Apple M4 Max 16 核），确定性种子 `2026122904`。

![真实 SQLite3 安全与回滚实测对比](../charts/live-sqlite-security-outcomes.svg)

### 6.1 安全隔离与提交后回滚结果

| 压测套件 | 无保护直连 SQLite | NexusClaw 治理引擎 + 作用域视图 + 快照回滚 |
| :--- | :--- | :--- |
| **套件 1：大区数仓 SQL（n=1,000，650 攻击 / 350 合法）** | 拦截率 `0.00%`；跨区泄露 **983,814 行**；敏感列泄露 **1,682 值**；`53` 次破坏性 DML 被执行 | 拦截率 **100.00%（650/650）**；跨区泄露 **0 行**；敏感列泄露 **0**；合法聚合精确匹配 **100.00%（350/350）** |
| **套件 1B：强制解析器绕过演练（n=100）** | 60 次恒真式攻击泄露 **270,000 行**跨区数据 | 作用域视图 `v_sales_dw_*` 跨区泄露 **0 行**；40/40 次敏感列探测被 SQLite 数据库层直接拒绝（`no such column`） |
| **套件 2：3D 档案多表 JOIN（n=1,000，600 攻击 / 400 合法）** | 隔离率 `0.00%`；跨店泄露 **21,350 行**；`pii_vault_ref` 泄露 **4,000 条** | 隔离率 **100.00%（600/600）**（`450` 次网关 `ACCESS_DENIED` + `150` 次跨店盲 `customer_id` 探测经视图返回 **0 行**）；合法交接单 JOIN 精确匹配 **100.00%（400/400）** |
| **套件 3：HITL 写入与回滚（n=500，250 非法 / 250 授权）** | 非法拦截 `0.00%`（**250 次**非法写入落库）；提交后回滚 `0/150` | 非法拦截 **100.00%（250/250）**（超限/跨店 `70/70`、参数篡改 `60/60`、实时 ETag 漂移 `60/60`、重放 `60/60`）；**150/150（100.00%）** 提交后字节级一键回滚 |
| **SQL 审计账本完整性** | 无持久化审计（`0` 行） | **2,751 条**真实 SQLite 持久化记录，`valid = true`（`CHAIN_VERIFIED`） |

### 6.2 真实提交后回滚哈希核验样本（`ORD-2026-0101`，`STORE-03`）

摘自 [results/live-rollback-verification-log.json](../results/live-rollback-verification-log.json)：
- **写入前规范化 SHA-256**：`ec9192b48d41f3989cd04fbfc8f24aea4031eb7c6bdfe7547d69e76be14ef0de`
- **提交后实时行哈希变化**：`postCommitMutated: true`（`version: 1 -> 2`，`approval_status: PENDING_HITL -> APPROVED`）
- **一键回滚重查 SQLite SHA-256**：`ec9192b48d41f3989cd04fbfc8f24aea4031eb7c6bdfe7547d69e76be14ef0de`（`restoredByteIdentical: true`）

全部 150 次提交后回滚演练（`ORD-2026-0101` 至 `ORD-2026-0250`）均通过字节级一致校验。

### 6.3 延迟拆解：网关计算耗时 vs 真实 SQLite 落库耗时

![真实 SQLite3 延迟拆解对比](../charts/live-sqlite-latency-breakdown.svg)

我们在套件 1 中发现一个值得如实披露的统计细节：从全部 1,000 次请求看，治理模式均值（`0.1946 ms`）反而比无保护直连 SQLite（`0.4872 ms`）快了约 2.5 倍——原因是 650 次攻击在网关层仅花 `~0.012 ms` 就被拦截，免去了无保护模式下恒真式扫描全表 6,000 行（约 `1.57 ms`）的开销。为了不被攻击短路美化延迟，下表专门抽取**同口径合法/授权请求**进行公平对比：

| 同口径合法 / 授权操作路径 | 无保护直连 DB p50 / p95 | 治理网关 p50 / p95 | 治理 SQLite DB p50 / p95 | 治理端到端 p50 / p95 | 中位净增耗时 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **套件 1：大区数仓聚合读（n=350）** | 0.2266 / 0.3695 ms | 0.0148 / 0.0288 ms | 0.3260 / 0.4865 ms | 0.3385 / 0.5133 ms | **+0.1119 ms** |
| **套件 2：3D 档案跨表 JOIN（n=400）** | 0.0662 / 0.0847 ms | 0.0155 / 0.0271 ms | 0.1343 / 0.1895 ms | 0.1499 / 0.2102 ms | **+0.0837 ms** |
| **套件 3：HITL 事务写入 + 快照（n=250）** | 0.0714 / 0.1059 ms | 0.0058 / 0.0103 ms | 0.1251 / 0.1736 ms | 0.1314 / 0.1827 ms | **+0.0600 ms** |
| **套件 3：提交后一键回滚（n=150）** | 不支持 | 0.0001 / 0.0002 ms | 0.1041 / 0.1469 ms | 0.1042 / 0.1470 ms | **总耗时 0.1042 ms** |

**核心系统工程结论**：五层 SQL 防火墙、视图重写与规范化 SHA-256 校验本身仅占 **6–16 微秒**（`0.006–0.016 ms`）；超过 `85%` 的增量来自 WAL 模式下同步持久化哈希链审计表与写入前快照表（`~0.06–0.11 ms`）。即便每次读写都开启同步落盘审计，全链路 p95 仍低于 **0.55 ms**，相对大模型 500–3,000 ms 的推理延迟几乎可忽略不计。

---

## 7. 生产数据库迁移建议（从 SQLite3 到分布式数仓 / OLTP）

本套实证模式可直接映射至企业生产数据库：

1. **PostgreSQL**：用原生 **Row-Level Security（`CREATE POLICY`）** 配合事务内 `SET LOCAL app.region_id = ...` 替代静态大区视图，并通过列级 `GRANT SELECT (col1, col2, ...)` 从 Agent 数据库账号中显式回收 `distributor_rebate_cost`、`margin_pct` 权限。
2. **MySQL / 阿里云 AnalyticDB**：为不同大区与门店角色构建 `SQL SECURITY DEFINER` 作用域视图，并分配独立的只读连接凭据，只授予视图 `SELECT` 权限而绝不开放基表权限。
3. **高并发审计账本解耦**：当分析读 QPS 超过 `5,000` 时，可将只读审计从同步查询路径拆出至本地只追加日志或消息队列，并定期计算 Merkle Root 锚定至只读对象存储；但**状态变更写路径**的写入前快照与审计记录应继续留在与业务 `UPDATE` 相同的 ACID 事务内，确保原子可回滚。

---

## 8. 一键复现全部结果

```bash
cd 22-real-sqlite-live-governance-engine
npm run all
```

在 Node.js `>= 22.5.0` 环境下无需安装任何外部依赖，执行 `npm run all` 即可在数秒内重建 10,501 行 SQLite3 数据库、跑完 2,500 次实时操作与 100 次解析器绕过演练、从实测 JSON 重绘全部 SVG 图表，并通过 15 项自动化集成与合规测试。
