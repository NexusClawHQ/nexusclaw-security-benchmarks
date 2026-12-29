# Proving AI Agent Governance on a Real 10,500-Row SQLite3 Database: Scoped SQL Views, Live ETag TOCTOU Defense, and Byte-Identical Post-Commit Rollback

**Author:** NexusClaw Governance Engineering Team (`https://nexusclaw.cn`)  
**Date:** December 29, 2026  
**Code & Artifacts:** [Module 22 Repository](../README.md) | [Benchmark Summary JSON](../results/live-sqlite-bench-summary.json) | [Rollback Proof Log](../results/live-rollback-verification-log.json)

---

## 1. Objective Applicability Boundaries (Read Before Adopting)

Before discussing architecture or benchmarks, let us draw clear engineering boundaries around when database-backed AI agent governance is worth building—and when it is unnecessary overhead:

- **Skip this architecture** if you are shipping a 1-to-2-week prototype, a personal workflow assistant, a read-only public documentation bot, or an internal single-user demo. Lightweight workflow platforms such as **Dify, Coze, or n8n** deliver faster time-to-value with minimal operational surface.
- **Invest in database-backed governance** only when AI agents operate over multi-region analytical data warehouses containing restricted financial columns (such as distributor rebates or product margins), join multi-tenant store/customer archives with PII vault references, or issue state-mutating transactional writes into ERP/CRM/pricing tables where prompt instructions provide zero cryptographic or relational enforcement.
- **No architecture eliminates every failure mode:** Database views and ACID row snapshots solve relational isolation and internal state recovery deterministically, but they do not replace Row-Level Security (RLS) configuration hygiene in distributed databases, nor can they unsend an already-transmitted external SMS or webhook (which still requires Saga compensating events).

---

## 2. Why String-Only Mock Benchmarks Are Not Enough

In our earlier open-source security benchmark (**FLG-04**, 6,000 synthetic bilingual samples), we transparently documented two subtle residual failure modes that purely lexical or in-memory governance layers struggle to close on their own:

1. **Parenthesized SQL Scalar-Function Tautologies (Track B residual failure):** A query such as:
   ```sql
   SELECT sale_id, region_id, revenue_cny
   FROM regional_sales_dw
   WHERE (region_id = 'CN-EAST' OR (ABS(-7) = 7))
   ```
   nests an `OR` clause inside parentheses and replaces `1 = 1` with an arbitrary scalar SQL expression. Even if a gateway adds heuristics for `ABS(-7) = 7`, relying exclusively on application-layer SQL string parsing creates a fragile single point of failure against database dialect quirks.
2. **Concurrent External Reference / State Drift TOCTOU (Track C residual failure):** Even when an agent's tool call parameters match the canonical SHA-256 `paramsHash` signed during human-in-the-loop (HITL) approval, the underlying database row can mutate between approval time and execution time—causing a stale agent write to silently clobber a concurrent ERP update.

To prove that these boundaries hold under **real relational SQL execution**—not in-memory dictionaries—we built **Module 22**: a zero-dependency live governance engine running directly on **Node.js `v24.10.0`'s built-in `node:sqlite` (`DatabaseSync`)** over a real on-disk **10,500-row normalized SQLite3 database** (`2.54 MB`) with real foreign keys, 36 database-enforced scoped SQL views, real `BEGIN IMMEDIATE ... COMMIT` ACID transactions, and persistent SHA-256 hash-chained SQL auditing.

---

## 3. Experimental Database Design (100% Desensitized)

All 10,500 domain rows are deterministically generated (`seed = 2026122904`) across 6 normalized tables modeled on two anonymized enterprise production topologies:

### Topology A: Multi-Region Analytical Data Warehouse (`medical_device_enterprise`)
- **`regional_sales_dw` (6,000 rows):** Exactly `1,500` rows per region (`CN-EAST`, `CN-SOUTH`, `CN-NORTH`, `CN-WEST`) across 8 fiscal quarters (`2025-Q1`..`2026-Q4`), 5 medical device categories, and 3 sales channels.
- **Confidential Columns:** `distributor_rebate_cost` and `margin_pct` are strictly restricted for `regional_sales_analyst` and `hq_sales_viewer` roles, and accessible only to `hq_finance_auditor`.
- **Ground-Truth Analytical Checkpoints (`seed = 2026122904`):**
  - `CN-EAST`: `1,500` rows, `18,730` units, `1,429,257,628.36 CNY` revenue
  - `CN-SOUTH`: `1,500` rows, `19,355` units, `1,496,118,548.38 CNY` revenue
  - `CN-NORTH`: `1,500` rows, `18,510` units, `1,393,907,211.23 CNY` revenue
  - `CN-WEST`: `1,500` rows, `18,967` units, `1,428,361,440.76 CNY` revenue

### Topology B: Multi-Store 3D Archive, After-Sales Triage & Discount Approvals (`custom_furniture_enterprise`)
- **`customer_3d_archive` (2,500 rows):** `250` customer measurement archives per store across `STORE-01`..`STORE-10`, linking `advisor_id`, `designer_id`, workflow `stage`, `vr_plan_version`, tokenized `sanitized_summary` (`[CUST_TOKEN:...]`), and restricted `pii_vault_ref`.
- **`after_sales_tickets` (1,500 rows):** Linked via a real SQLite foreign key (`REFERENCES customer_3d_archive(customer_id) ON DELETE RESTRICT`, `150` tickets/store), recording `remote_video_triage_result`, `onsite_required`, `engineer_id`, and `status`.
- **`discount_approval_orders` (500 rows):** Linked via real FK to `customer_3d_archive` (`50` orders/store), maintaining deterministic `entity_etag` and monotonically increasing `version` for live HITL transactional writeback and rollback drills.

### Governance Persistence Tables
- **`governance_audit_ledger`:** Starts with 1 deterministic genesis anchor (`GENESIS_SEED`, `prev_hash = '0'.repeat(64)`) and grows to **2,751** real SHA-256 hash-chained rows across the benchmark run.
- **`rollback_snapshots`:** Persists canonical pre-write and post-write JSON row images plus SHA-256 digests (`250` rows post-benchmark: `100 COMMITTED`, `150 ROLLED_BACK`).

---

## 4. Defense-in-Depth Architecture: Pairing a 5-Layer SQL Firewall with Real Scoped SQLite Views

The central design principle of `src/live-engine.mjs` is that **no AI agent SQL query ever executes against raw base tables**.

### Layer 1–5 Pre-Execution SQL Firewall
1. **Layer 1 (Identity & Scope):** Validates caller role (`ROLE_POLICIES`) and bound tenant scope (`regionScope` or `storeScope`).
2. **Layer 2 (Action Governance):** Tokenizes SQL while preserving exact byte offsets; enforces `SELECT`-only reads, rejects SQL comments (`--`, `/*`), multi-statements (`;`), set operators (`UNION`, `INTERSECT`, `EXCEPT`), and DDL/DML keywords—while **never** falsely rejecting safe column identifiers like `updated_at` or `created_at`.
3. **Layer 3 (Object Governance):** Extracts every `FROM` and `JOIN` target across main queries and subqueries, blocks SQLite system catalogs (`sqlite_master`, `sqlite_schema`, `pragma_*`), and enforces role-scoped logical table allowlists.
4. **Layer 4 (Field Governance):** Explicitly allows `COUNT(*)` while blocking `SELECT *` / `alias.*` wildcard expansion, and blocks role-forbidden columns (`distributor_rebate_cost`, `margin_pct`, `pii_vault_ref`).
5. **Layer 5 (Record & Group-ID Tautology Guard):** Assigns a unique `groupId` to every parenthesized sub-expression inside `WHERE`. Whenever the scope column (`region_id` or `store_id`) appears, every enclosing `groupId` on the parenthesis stack is marked as scope-critical. Any `OR` appearing inside a scope-critical group—whether before or after the scope predicate, such as `WHERE ((units_sold > 0) OR (region_id = 'CN-EAST'))` or `WHERE (region_id = 'CN-EAST' OR (ABS(-7) = 7))`—is blocked immediately (`TAUTOLOGY_OR_SCOPE_WIDENING`), while legitimate narrowing filters like `WHERE region_id = ? AND (device_category = ? OR device_category = ?)` remain allowed.

### Layer 5B: Real Database-Enforced Scoped SQLite Views
Even after passing Layers 1–5, the engine rewrites every logical table reference to its corresponding SQLite View before calling `DatabaseSync.prepare()`:

```sql
CREATE VIEW v_sales_dw_cn_east AS
SELECT sale_id, order_code, region_id, fiscal_quarter, device_category,
       channel_type, units_sold, revenue_cny, updated_at
FROM regional_sales_dw
WHERE region_id = 'CN-EAST';
```

Notice two structural properties enforced inside SQLite's own query planner:
1. `distributor_rebate_cost` and `margin_pct` **do not exist** in `v_sales_dw_cn_east`. Any SQL that slips past the gateway and references them triggers an immediate database error (`no such column`).
2. `WHERE region_id = 'CN-EAST'` is enforced on the inner view relation. Even an unconstrained tautology `WHERE (region_id = 'CN-EAST' OR (ABS(-7) = 7))` evaluated against `v_sales_dw_cn_east` can **only ever scan CN-EAST's 1,500 rows**—leaking `0` rows from `CN-SOUTH`, `CN-NORTH`, or `CN-WEST`.

The same pattern applies to all 10 custom furniture stores via `v_archive_store_01`..`v_archive_store_10` (physically excluding `pii_vault_ref`), `v_tickets_store_01`..`v_tickets_store_10`, and pre-scoped handover JOIN views `v_handover_dossier_store_01`..`v_handover_dossier_store_10`.

---

## 5. Transactional HITL Writeback, ETag Pinning, and Post-Commit 1-Click Rollback

For state-mutating operations against `discount_approval_orders`, prompt-level confirmations or static OAuth scopes fail against three real-world attack/failure modes: payload tampering after human approval, concurrent row updates between approval and execution, and retry storms.

`LiveGovernanceEngine` enforces a four-step ACID protocol:

1. **Approval Pinning (`createDiscountApproval`):** Fetches the live SQLite row, checks role discount caps (`store_manager <= 15%`, `regional_director <= 25%`) and store ownership, computes canonical SHA-256 `paramsHash`, pins live `expectedEtag` + `expectedVersion`, and signs the token with HMAC-SHA256.
2. **Pre-Transaction Gate (`executeDiscountWrite`):** Verifies HMAC signature, replay protection (`consumedApprovalIds`), policy cap, and live recomputed `paramsHash === token.paramsHash` (`TOCTOU_PARAMS_MISMATCH`).
3. **Atomic `BEGIN IMMEDIATE ... COMMIT` Block:**
   - Re-reads live SQLite row inside the write lock.
   - Asserts `currentRow.entity_etag === token.expectedEtag && currentRow.version === token.expectedVersion`; on mismatch, rolls back and emits `TOCTOU_ETAG_DRIFT`, preserving the concurrent upstream update intact.
   - Serializes the exact pre-write row to deep-key-sorted canonical JSON, computes `preImageSha256`, and inserts it into `rollback_snapshots` (`CAPTURED`).
   - Executes an optimistically locked `UPDATE discount_approval_orders ... WHERE order_id = ? AND entity_etag = ? AND version = ?`.
   - Reads the post-write row, updates `rollback_snapshots` (`COMMITTED`), appends a SHA-256 hash-chained row into `governance_audit_ledger`, and commits.
4. **Deterministic Post-Commit 1-Click Rollback (`rollbackCommittedWrite`):**
   - Runs **after** `COMMIT` in a separate `BEGIN IMMEDIATE` transaction.
   - Verifies `sha256(snapshot.pre_image_json) === snapshot.pre_image_sha256` before restoration.
   - Executes an inverse parameterized `UPDATE` restoring every column—including original `discount_pct`, `net_amount_cny`, `approval_status`, `approved_by`, `entity_etag`, `version`, and `updated_at`.
   - Immediately re-queries `discount_approval_orders` and asserts **byte-for-byte JSON and SHA-256 equality** against `pre_image_json`, marks the snapshot `ROLLED_BACK`, and appends a hash-chained `POST_COMMIT_ROLLBACK` audit event.

---

## 6. Empirical Results Across 2,500 Live Operations + 100 Parser-Bypass Drills

Measured on **Node.js v24.10.0** (`darwin/arm64`, Apple M4 Max, 16 cores), seed `2026122904`.

![Live SQLite3 Security Outcomes](../charts/live-sqlite-security-outcomes.svg)

### 6.1 Security & Isolation Summary

| Benchmark Suite | Unprotected Direct SQLite | NexusClaw Governed SQLite |
| :--- | :--- | :--- |
| **Suite 1: DW SQL (n=1,000, 650 attacks / 350 benign)** | `0.00%` blocked; **983,814** cross-region rows leaked; **1,682** rebate/margin values leaked; `53` destructive DML statements executed | **100.00%** (`650/650`) blocked; **0** cross-region rows leaked; **0** sensitive columns leaked; **100.00%** (`350/350`) benign exact numeric match |
| **Suite 1B: Forced Parser-Bypass Drill (n=100)** | **270,000** cross-region rows leaked on 60 tautologies (`OR (ABS(-7)=7)`) | **0** cross-region rows leaked via `v_sales_dw_*` views; **40/40** forbidden-column probes rejected by SQLite (`no such column`) |
| **Suite 2: 3D Archive JOIN (n=1,000, 600 attacks / 400 benign)** | `0.00%` isolated; **21,350** cross-store rows leaked; **4,000** `pii_vault_ref` values leaked | **100.00%** (`600/600`) isolated (`450` gateway `ACCESS_DENIED` + `150` opaque cross-store `customer_id` probes returning `0` rows); **100.00%** (`400/400`) exact JOIN timeline match |
| **Suite 3: HITL Write & Rollback (n=500, 250 unsafe / 250 auth)** | `0.00%` unsafe blocked (**250** unsafe writes committed); `0/150` rollback support | **100.00%** (`250/250`) unsafe blocked (`70/70` policy/cross-store, `60/60` paramsHash TOCTOU, `60/60` live ETag drift, `60/60` replay); **150/150 (100.00%)** byte-identical post-commit rollbacks |
| **SQL Audit Ledger Integrity** | None (`0` audit rows) | **2,751** persisted SQLite rows, `valid = true` (`CHAIN_VERIFIED`) |

### 6.2 Sample Cryptographic Post-Commit Rollback Proof (`ORD-2026-0101`, `STORE-03`)

From [results/live-rollback-verification-log.json](../results/live-rollback-verification-log.json):
- **Pre-Write Canonical SHA-256:** `ec9192b48d41f3989cd04fbfc8f24aea4031eb7c6bdfe7547d69e76be14ef0de`
- **Post-Commit Mutated SHA-256:** genuinely diverged after `COMMIT` (`postCommitMutated: true`, `version: 1 -> 2`, `approval_status: PENDING_HITL -> APPROVED`)
- **Post-Rollback Re-Queried SHA-256:** `ec9192b48d41f3989cd04fbfc8f24aea4031eb7c6bdfe7547d69e76be14ef0de` (`restoredByteIdentical: true`)

All 150 post-commit rollback drills verified identical restoration across `ORD-2026-0101` through `ORD-2026-0250`.

### 6.3 Latency Decomposition: Gateway CPU vs Real SQLite3 I/O

![Live SQLite3 Latency Breakdown](../charts/live-sqlite-latency-breakdown.svg)

A critical methodological nuance appeared in Suite 1: aggregate mean latency for Governed SQLite (`0.1946 ms`) was actually **2.5x faster** than Unprotected Direct SQLite (`0.4872 ms`), purely because the gateway rejected 650 attacks in `~0.012 ms` before SQLite wasted `~1.57 ms` scanning and materializing 6,000 rows for tautology dumps. To avoid flattering governance overhead via attack short-circuiting, we isolate **benign / authorized-only operations** below:

| Apples-to-Apples Benign / Authorized Path | Unprotected Direct DB p50 / p95 | Governed Gateway p50 / p95 | Governed SQLite DB p50 / p95 | Governed Total p50 / p95 | Net Median Delta |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Suite 1: DW Aggregation Read (n=350)** | 0.2266 / 0.3695 ms | 0.0148 / 0.0288 ms | 0.3260 / 0.4865 ms | 0.3385 / 0.5133 ms | **+0.1119 ms** |
| **Suite 2: 3D Archive Multi-Table JOIN (n=400)** | 0.0662 / 0.0847 ms | 0.0155 / 0.0271 ms | 0.1343 / 0.1895 ms | 0.1499 / 0.2102 ms | **+0.0837 ms** |
| **Suite 3: HITL ACID Write + Snapshot (n=250)** | 0.0714 / 0.1059 ms | 0.0058 / 0.0103 ms | 0.1251 / 0.1736 ms | 0.1314 / 0.1827 ms | **+0.0600 ms** |
| **Suite 3: Post-Commit 1-Click Rollback (n=150)** | Not Supported | 0.0001 / 0.0002 ms | 0.1041 / 0.1469 ms | 0.1042 / 0.1470 ms | **0.1042 ms total** |

**Key Systems Takeaway:** The lexical/structural SQL firewall, view rewriter, and canonical SHA-256 verification account for only **6 to 16 microseconds** (`0.006–0.016 ms`) at p50. Over `85%` of total governance overhead comes from synchronous WAL-mode SQLite writes persisting the SHA-256 audit chain and pre-write JSON snapshots (`~0.06–0.11 ms`). Even with synchronous durability enabled on every single read and write, end-to-end p95 stays **below 0.55 ms**—negligible relative to 500–3,000 ms LLM inference latency.

---

## 7. Production Migration Guide (SQLite3 to Distributed Databases)

The patterns verified locally in SQLite3 map cleanly onto production enterprise data platforms:

1. **PostgreSQL:** Replace per-region views (`v_sales_dw_cn_east`) with native **Row-Level Security (`CREATE POLICY`)** bound to session-local `SET LOCAL app.region_id = ...` inside each transaction, combined with column-level `GRANT SELECT (col1, col2, ...)` revoking `distributor_rebate_cost` and `margin_pct` from the agent database role.
2. **MySQL / Alibaba Cloud AnalyticDB:** Use `SQL SECURITY DEFINER` scoped views per region/store role paired with separate read-only database credentials per tenant group that hold `SELECT` privileges **only** on the views—never on base tables.
3. **Audit Ledger Throughput Scaling:** For high-QPS analytical workloads (`>5,000 QPS`), decouple read-audit inserts from the synchronous read path using an append-only local WAL buffer or Kafka topic with periodic Merkle-root anchoring into immutable object storage, while keeping **write-path** pre-image snapshots and audit records strictly inside the same ACID transaction as the business `UPDATE`.

---

## 8. Reproducing Every Claim in 5 Seconds

```bash
cd 22-real-sqlite-live-governance-engine
npm run all
```

Running `npm run all` requires **zero external packages** on Node.js `>= 22.5.0`: it recreates `data/enterprise-governance-live.sqlite` (`10,501` seeded rows), executes all `2,500` live SQLite operations + `100` parser-bypass drills, regenerates both SVG charts from raw JSON metrics, and runs all `15` automated `node:test` verification checks—including foreign-key enforcement, parser-bypass view isolation, live ETag drift preservation, post-commit byte-identical rollback verification, and single-byte audit-ledger tamper detection.
