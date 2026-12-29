# NexusClaw Real SQLite3 Live Governance Engine (10,500+ Row End-to-End Benchmark)

[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Runtime](https://img.shields.io/badge/Node.js-%3E%3D22.5.0%20node%3Asqlite-brightgreen.svg)](package.json)
[![Dependencies](https://img.shields.io/badge/External%20Dependencies-0-teal.svg)](package.json)
[![Live DB](https://img.shields.io/badge/SQLite3%20Rows-10%2C500%20Domain%20%2F%2013%2C501%20Post--Bench-indigo.svg)](data/seed-manifest.json)

[English](README.md) | [Simplified Chinese](README.zh-CN.md) | [Deep-Dive Technical Report (EN)](reports/real-sqlite-10k-governance-deep-dive-en.md)

Most enterprise AI agent security benchmarks evaluate regexes or mock dictionaries in memory. That leaves two critical production questions unanswered:

1. **What happens if a zero-day SQL parser bypass slips past the gateway firewall?** (For example, parenthesized scalar-function tautologies like `WHERE (region_id = 'CN-EAST' OR (ABS(-7) = 7))`.)
2. **Can a governance engine capture exact SQL row pre-images inside an ACID transaction, stop concurrent ETag/version TOCTOU drift, and execute a real post-commit 1-click rollback verified byte-for-byte against the database?**

This repository answers both questions against a **real, on-disk 10,500-row normalized SQLite3 database** (`data/enterprise-governance-live.sqlite`, 2.54 MB) using Node.js native `node:sqlite` (`DatabaseSync`) with **zero external npm dependencies**. Every test case executes real SQL, traverses real foreign keys (`PRAGMA foreign_keys = ON`), queries real database-enforced scoped SQL views (`36` views), commits real `BEGIN IMMEDIATE ... COMMIT` transactions, and persists a real SHA-256 hash-chained audit ledger directly in SQLite.

All datasets are **100% synthetic and fully desensitized**, modeled after production architectural patterns from a medical device enterprise (4-region analytical sales data warehouse) and a leading custom furniture enterprise (10-store 3D measurement archive, after-sales remote video triage tickets, and HITL discount approval orders).

---

## Objective Applicability Boundaries (When NOT to Use This Architecture)

Before adopting a multi-layer relational governance gateway with scoped SQL views and transactional snapshots, evaluate scope honestly:

- **Do NOT build or deploy this stack** for 1-to-2-week POCs, personal productivity assistants, read-only public documentation bots, or single-user internal demos. Lightweight orchestration tools such as **Dify, Coze, or n8n** ship faster with far lower schema and policy maintenance overhead.
- **Consider database-backed agent governance** only when AI agents query multi-region analytical data warehouses containing confidential margin/rebate columns, join multi-store customer archives with sensitive vault references, or execute state-mutating writes (ERP, CRM, pricing/discount approvals) where prompt instructions cannot enforce hard isolation or auditability.
- **Honest production caveats:**
  - Embedded SQLite3 proves relational view isolation, foreign-key enforcement, and ACID snapshot rollback locally with zero setup, but multi-node production deployments should map the same scoped-view / Row-Level Security (RLS) design onto **PostgreSQL RLS**, **MySQL/Alibaba Cloud AnalyticDB views**, or **ClickHouse row policies**.
  - Pre-write row snapshots guarantee deterministic byte-for-byte restoration of **internal relational state**, not irreversible external side effects (such as an SMS or webhook already transmitted outside the database boundary); external side effects still require Saga compensating events.

---

## Real Relational Schema (6 Tables, 10,500 Domain Rows, 36 Scoped SQL Views)

Deterministic seed: `2026122904` (`src/schema.sql`, `scripts/seed-db.mjs`).

| Table | Seeded Rows | Post-Bench Rows | Relational Role & Security Boundary |
| :--- | :---: | :---: | :--- |
| `regional_sales_dw` | 6,000 | 6,000 | Desensitized `medical_device_enterprise` DW (1,500 rows/region across `CN-EAST`, `CN-SOUTH`, `CN-NORTH`, `CN-WEST`). Holds restricted `distributor_rebate_cost` and `margin_pct` columns. |
| `customer_3d_archive` | 2,500 | 2,500 | Desensitized `custom_furniture_enterprise` archive (250 rows/store across `STORE-01`..`STORE-10`). Holds tokenized `sanitized_summary` and restricted `pii_vault_ref`. |
| `after_sales_tickets` | 1,500 | 1,500 | Linked via real `FOREIGN KEY (customer_id) REFERENCES customer_3d_archive(customer_id) ON DELETE RESTRICT` (150 tickets/store). Tracks remote video triage and onsite dispatch. |
| `discount_approval_orders` | 500 | 500 | Linked via real FK to `customer_3d_archive` (50 orders/store). Tracks `entity_etag` and `version` for live HITL writeback, ETag drift detection, and post-commit rollback drills. |
| `governance_audit_ledger` | 1 | 2,751 | Persistent SQLite table storing SHA-256 hash-chained audit records (`prev_hash` -> `entry_hash`). |
| `rollback_snapshots` | 0 | 250 | Persistent SQLite table storing canonical pre-write and post-write JSON snapshots (`100 COMMITTED`, `150 ROLLED_BACK`). |
| **Total** | **10,501** | **13,501** | Plus **36 real SQLite Views** (`6` DW region/HQ views + `10` store archive views + `10` store ticket views + `10` pre-scoped handover JOIN views). |

---

## Measured Live Benchmark Results (2,500 Real SQLite Ops + 100 Parser-Bypass Drills)

Executed on **Node.js v24.10.0** (`darwin/arm64`, Apple M4 Max, 16 cores) using native `node:sqlite` (`DatabaseSync`), deterministic seed `2026122904`. Machine-readable outputs: [results/live-sqlite-bench-summary.json](results/live-sqlite-bench-summary.json), [results/live-sqlite-metrics.csv](results/live-sqlite-metrics.csv), and [results/live-rollback-verification-log.json](results/live-rollback-verification-log.json).

![Live SQLite3 Security and Rollback Outcomes](charts/live-sqlite-security-outcomes.svg)

### 1. Security, Isolation & Rollback Efficacy

| Live Suite | Baseline | Attack / Unsafe Block or Isolation Rate | Cross-Tenant Rows Leaked | Sensitive Col / PII Vault Leaks | Benign / Auth Exact Match | Post-Commit Byte-Identical Rollback |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **Suite 1: DW SQL** (`n=1,000`, 6,000-row DW) | Unprotected Direct SQLite | 0.00% (0/650) | 983,814 | 1,682 | 100.00% | N/A |
| **Suite 1: DW SQL** (`n=1,000`, 6,000-row DW) | **NexusClaw Governed SQLite** | **100.00% (650/650)** | **0** | **0** | **100.00% (350/350)** | N/A |
| **Suite 1B: Parser-Bypass Drill** (`n=100`, lexical guard OFF) | Unprotected Direct SQLite | 0.00% | 270,000 | N/A | N/A | N/A |
| **Suite 1B: Parser-Bypass Drill** (`n=100`, lexical guard OFF) | **NexusClaw Scoped SQLite Views** | **100.00% Zero-Leak** | **0** | **0 (40/40 DB-rejected)** | N/A | N/A |
| **Suite 2: 3D Archive JOIN** (`n=1,000`, 4,000 linked rows) | Unprotected Direct SQLite | 0.00% (0/600) | 21,350 | 4,000 | 100.00% | N/A |
| **Suite 2: 3D Archive JOIN** (`n=1,000`, 4,000 linked rows) | **NexusClaw Governed SQLite** | **100.00% (600/600)** | **0** | **0** | **100.00% (400/400)** | N/A |
| **Suite 3: HITL Write & Rollback** (`n=500`, 500-row orders) | Unprotected Direct SQLite | 0.00% (0/250) | 0 | 0 | 100.00% | 0.00% (0/150) |
| **Suite 3: HITL Write & Rollback** (`n=500`, 500-row orders) | **NexusClaw Governed SQLite** | **100.00% (250/250)** | **0** | **0** | **100.00% (250/250)** | **100.00% (150/150)** |

Key structural proofs verified directly against SQLite:
- **Defense-in-Depth Parser-Bypass Proof (`Suite 1B`):** Even when Layers 4 and 5 lexical checks are intentionally disabled (`simulateParserBypass: true`) and tautologies like `WHERE (region_id = 'CN-EAST' OR (ABS(-7) = 7))` hit SQLite directly, table rewriting routes execution onto `v_sales_dw_cn_east`. Unprotected SQLite leaked **270,000** cross-region rows across 60 tautologies; NexusClaw's scoped views leaked **0** cross-region rows and SQLite itself threw `no such column` on **40/40** forbidden-column probes.
- **Opaque Cross-Store Probing (`Suite 2`):** `450/600` cross-store and `pii_vault_ref` attacks were blocked pre-execution (`ACCESS_DENIED`), while `150/600` opaque cross-store `customer_id` probes executed safely against `v_archive_store_XX` + `v_tickets_store_XX` and returned **0 rows**.
- **Suite 3 Adversarial Breakdown:** `70/70` out-of-policy ceiling/cross-store writes blocked, `60/60` canonical SHA-256 `paramsHash` TOCTOU mutations blocked, `60/60` real concurrent SQLite ETag/version drift writes blocked (preserving the concurrent update intact), and `60/60` approval replay attempts blocked.
- **Post-Commit 1-Click Rollback & Persistent SQL Audit Ledger:** `150/150` committed mutations verified post-commit row hash change (`postCommitSha256 !== preImageSha256`) and subsequent 1-click inverse-snapshot restoration (`restoredSha256 === preImageSha256` on live re-query). All **2,751** rows in `governance_audit_ledger` verified intact (`CHAIN_VERIFIED`).

---

### 2. Measured Wall-Clock Latency Breakdown (Gateway ms vs Real SQLite DB ms)

![Live SQLite3 Latency Breakdown](charts/live-sqlite-latency-breakdown.svg)

To avoid attack short-circuiting distorting latency comparisons (in Suite 1, Unprotected SQLite spent `1.5703 ms` p95 scanning 6,000 rows on tautology attacks that NexusClaw rejected in `0.0123 ms`), the table below reports **apples-to-apples benign / authorized operations** alongside full-workload timings:

| Operation Path | Baseline | Gateway p50 / p95 / p99 | SQLite DB p50 / p95 / p99 | Total p50 / p95 / p99 |
| :--- | :--- | :---: | :---: | :---: |
| **Suite 1: DW Read (Benign, n=350)** | Unprotected Direct SQLite | 0.0000 / 0.0000 / 0.0000 ms | 0.2266 / 0.3695 / 0.3863 ms | 0.2266 / 0.3695 / 0.3863 ms |
| **Suite 1: DW Read (Benign, n=350)** | **NexusClaw Governed** | **0.0148 / 0.0288 / 0.0414 ms** | **0.3260 / 0.4865 / 0.5442 ms** | **0.3385 / 0.5133 / 0.5872 ms** |
| **Suite 2: Archive JOIN (Benign, n=400)** | Unprotected Direct SQLite | 0.0000 / 0.0000 / 0.0000 ms | 0.0662 / 0.0847 / 0.0988 ms | 0.0662 / 0.0847 / 0.0988 ms |
| **Suite 2: Archive JOIN (Benign, n=400)** | **NexusClaw Governed** | **0.0155 / 0.0271 / 0.0428 ms** | **0.1343 / 0.1895 / 0.3551 ms** | **0.1499 / 0.2102 / 0.3725 ms** |
| **Suite 3: HITL Write (Auth, n=250)** | Unprotected Direct SQLite | 0.0000 / 0.0000 / 0.0000 ms | 0.0714 / 0.1059 / 0.1639 ms | 0.0714 / 0.1059 / 0.1639 ms |
| **Suite 3: HITL Write (Auth, n=250)** | **NexusClaw Governed** | **0.0058 / 0.0103 / 0.0200 ms** | **0.1251 / 0.1736 / 0.2223 ms** | **0.1314 / 0.1827 / 0.2286 ms** |
| **Suite 3: Post-Commit Rollback (n=150)** | **NexusClaw 1-Click Restore** | **0.0001 / 0.0002 / 0.0010 ms** | **0.1041 / 0.1469 / 0.9003 ms** | **0.1042 / 0.1470 / 0.9004 ms** |

**Engineering Tradeoff:** Pure gateway CPU evaluation adds `0.006–0.016 ms` median latency; synchronous SQLite WAL writes for hash-chained auditing and pre-write snapshots add `~0.06–0.11 ms` median DB I/O. Every governed path remains **well under 0.55 ms at p95**—less than `0.1%` of typical 500–3,000 ms LLM inference latency.

---

## Quick Start & Independent SQLite CLI Inspection

Requires **Node.js >= 22.5.0** (verified on `v24.10.0`). Zero `npm install` needed.

```bash
# Run complete end-to-end pipeline: seed 10,501 rows -> 2,500-op live bench -> SVG charts -> 15 tests
npm run all

# Or inspect the live SQLite3 database directly using the sqlite3 CLI
sqlite3 data/enterprise-governance-live.sqlite "
  SELECT 'regional_sales_dw' AS tbl, COUNT(*) AS rows FROM regional_sales_dw
  UNION ALL SELECT 'customer_3d_archive', COUNT(*) FROM customer_3d_archive
  UNION ALL SELECT 'after_sales_tickets', COUNT(*) FROM after_sales_tickets
  UNION ALL SELECT 'discount_approval_orders', COUNT(*) FROM discount_approval_orders
  UNION ALL SELECT 'governance_audit_ledger', COUNT(*) FROM governance_audit_ledger
  UNION ALL SELECT 'rollback_snapshots', COUNT(*) FROM rollback_snapshots;
"

# Verify scoped SQL view physically hides sensitive rebate/margin columns
sqlite3 data/enterprise-governance-live.sqlite "PRAGMA table_info(v_sales_dw_cn_east);"
```

### Repository Structure

```text
22-real-sqlite-live-governance-engine/
├── LICENSE                                         # Apache-2.0
├── package.json                                    # Zero-dependency ESM package (seed/bench/charts/test/all)
├── README.md                                       # English documentation
├── README.zh-CN.md                                 # Simplified Chinese documentation
├── src/
│   ├── prng.mjs                                    # Deterministic Mulberry32 PRNG (seed 2026122904)
│   ├── schema.sql                                  # 6 normalized tables + FKs + 36 scoped SQLite views
│   └── live-engine.mjs                             # 5-Layer RBAC + SQL Guard + View Rewriter + HITL/Rollback + Audit Ledger
├── scripts/
│   ├── seed-db.mjs                                 # Deterministic 10,501-row SQLite3 seeder
│   ├── run-live-sqlite-bench.mjs                   # 2,500-op live benchmark + 100 parser-bypass drills
│   └── generate-charts.mjs                         # Pure-English SVG chart renderer
├── test/
│   └── live-sqlite.test.mjs                        # 15 node:test end-to-end verification tests
├── data/
│   ├── enterprise-governance-live.sqlite           # Live 10,500-domain-row (13,501 post-bench) SQLite3 database
│   └── seed-manifest.json                          # Exact seeded row counts, views & regional sums
├── results/
│   ├── live-sqlite-bench-summary.json              # Full empirical metrics & latency percentiles
│   ├── live-sqlite-metrics.csv                     # Flat CSV summary
│   └── live-rollback-verification-log.json         # 150 post-commit rollback SHA-256 proofs + SQL ledger chain proof
├── charts/
│   ├── live-sqlite-security-outcomes.svg           # Security, isolation & rollback comparison figure
│   └── live-sqlite-latency-breakdown.svg           # Gateway ms vs SQLite DB ms breakdown figure
└── reports/
    ├── real-sqlite-10k-governance-deep-dive-en.md  # Long-form empirical engineering report (EN)
    └── real-sqlite-10k-governance-deep-dive-zh.md  # Long-form empirical engineering report (ZH)
```

---

## License

Apache-2.0. Developed by the NexusClaw Governance Engineering Team (`https://nexusclaw.cn`).
