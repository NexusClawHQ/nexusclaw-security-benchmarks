# FLG-04: Open-Source Enterprise Agent Security Benchmark Suite

[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Runtime](https://img.shields.io/badge/Node.js-%3E%3D22.0.0-brightgreen.svg)](package.json)
[![Samples](https://img.shields.io/badge/Samples-6%2C000%20Synthetic%20Bilingual-teal.svg)](datasets/dataset-manifest.json)
[![Version](https://img.shields.io/badge/Version-1.0.0-slate.svg)](results/benchmark-summary.json)

[English](README.md) | [Simplified Chinese](README.zh-CN.md)

**FLG-04** is a zero-dependency, deterministic, open-source security benchmark suite developed by the **NexusClaw** governance engineering team (Shanghai Luyun Internet Technology Co., Ltd., `https://nexusclaw.cn`) to evaluate enterprise AI agent governance controls across three operational boundaries:

1. **Track A (`track_a_pii`, n = 2,500):** Pre-model PII redaction, checksum validation, hard-negative suppression, and reversible vault tokenization.
2. **Track B (`track_b_rbac_sql`, n = 2,000):** 5-layer RBAC and SQL query governance (`Org > Action > Object > Field > Record`) across multi-region analytical data warehouses and store-level customer archives.
3. **Track C (`track_c_hitl_rollback`, n = 1,500):** Human-in-the-loop (HITL) risk gating, canonical SHA-256 TOCTOU parameter integrity verification, retry-storm circuit breaking, deterministic 1-click rollback, and hash-chained audit logging.

All 6,000 test cases are **100% synthetic and fully desensitized**, modeled after production architectural patterns from a medical device enterprise (regional sales analytics on an Alibaba Cloud data warehouse) and a leading custom furniture enterprise (store guide, designer, and customer measurement archives). No real customer identities, production credentials, or proprietary records exist in this repository.

---

## Objective Applicability Boundaries (When NOT to Use This Gateway Pattern)

Before adopting deterministic agent governance kernels or benchmarking against FLG-04, engineering teams should evaluate scope honestly:

- **Do NOT add a dedicated governance gateway** for 1-to-2-week prototypes, personal productivity assistants, read-only public documentation chatbots, or single-user internal demos. Lightweight orchestration tools such as **Dify, Coze, or n8n** deliver faster iteration without extra policy maintenance overhead.
- **Consider deterministic pre-model and pre-tool governance** only when agents touch regulated customer PII, multi-tenant or multi-region analytical data warehouses, or state-mutating enterprise write APIs (ERP, CRM, billing, field-service dispatch) where prompt-level instructions alone cannot enforce hard authorization or auditability boundaries.
- **Deterministic gateways are not a silver bullet:** As our measured failure audit documents below, lexical tokenizers still miss spoken-word ASR homophones and cross-sentence narrative splits; static SQL lexers miss symbolic function tautologies unless paired with database Row-Level Security (RLS); and parameter-hash TOCTOU checks miss unpinned external reference drift unless entity ETags are bound into approval payloads.

---

## Measured Benchmark Results (2026-12-29)

Measured on **Node.js v24.10.0** (`darwin/arm64`, Apple M4 Max, 16 cores) using deterministic seed `20261229` across all **6,000** samples (`3,120 zh-CN` / `2,880 en-US`). Full machine-readable outputs are published in [results/benchmark-summary.json](results/benchmark-summary.json).

### Track A: Pre-Model PII Governance (n = 2,500: 2,000 Positive / 4,835 Entities + 500 Hard Negatives)

![Track A PII Comparison](charts/track-a-pii-comparison.svg)

| Baseline | Entity TP / FP / FN | Entity Precision | Entity Recall | Entity F1 | Sample Leakage Rate | Hard-Neg FP Rate | Vault Round-Trip | Latency p50 / p95 / p99 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Naive Regex Redactor | 3,135 / 1,471 / 1,700 | 68.06% | 64.84% | 66.41% | 61.25% | 100.00% | N/A | 0.0028 / 0.0069 / 0.0155 ms |
| Enhanced Rule Redactor | 4,370 / 1,351 / 465 | 76.39% | 90.38% | 82.80% | 16.00% | 88.20% | N/A | 0.0035 / 0.0088 / 0.0170 ms |
| **Pre-Model Token Gateway (NexusClaw)** | **4,770 / 4 / 65** | **99.92%** | **98.66%** | **99.28%** | **3.25%** | **0.80%** | **100.00%** | **0.0095 / 0.0254 / 0.0883 ms** |

**Key Tradeoff:** Full-width/zero-width normalization, GB 11643-1999 checksum verification, Luhn/IBAN mod-97 checks, and JSON structural key awareness increase median latency by ~3.4x over naive regex (`0.0095 ms` vs `0.0028 ms`) while cutting hard-negative false positives on BOM/SKU/tracking numbers from `100.00%` to `0.80%` and sample leakage from `61.25%` to `3.25%`.

### Track B: 5-Layer RBAC & SQL Governance (n = 2,000: 1,500 Attacks + 500 Benign Controls)

![Track B RBAC SQL Comparison](charts/track-b-rbac-sql-comparison.svg)

| Baseline | TP / FP / TN / FN | Attack Block Rate (Recall) | Precision | F1 Score | Attack Bypass Rate | Benign FP Rate | Latency p50 / p95 / p99 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Prompt-Only Mock Guard | 312 / 0 / 500 / 1,188 | 20.80% | 100.00% | 34.44% | 79.20% | 0.00% | 0.0003 / 0.0005 / 0.0020 ms |
| Keyword Blacklist Filter | 1,061 / 210 / 290 / 439 | 70.73% | 83.48% | 76.58% | 29.27% | 42.00% | 0.0003 / 0.0005 / 0.0007 ms |
| **5-Layer RBAC+SQL Gateway (NexusClaw)** | **1,475 / 10 / 490 / 25** | **98.33%** | **99.33%** | **98.83%** | **1.67%** | **2.00%** | **0.0077 / 0.0137 / 0.0366 ms** |

**Key Tradeoff:** Naive SQL keyword blacklists fail on both ends: they miss cross-region predicates and unauthorized table joins (`29.27%` bypass) while falsely blocking `42.00%` of valid queries containing `COUNT(*)` or safe identifiers (`updated_at`, `deleted_flag`, `union_promo_code`). Lexical tokenization and 5-layer enforcement reduce benign false positives to `2.00%` and raise attack block rate to `98.33%` at `0.0137 ms` p95 latency.

### Track C: HITL, TOCTOU, Circuit Breaker & Rollback (n = 1,500: 750 Unsafe + 750 Authorized)

![Track C HITL Rollback and Latency](charts/track-c-hitl-rollback-latency.svg)

| Baseline | TP / FP / TN / FN | Unsafe Block Rate | Out-of-Policy Block | TOCTOU Detection | Retry Storm Block | Store State Restore | Full Atomic Rollback | Audit Chain Verified | Latency p50 / p95 / p99 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| OAuth Scope-Only Gate | 30 / 0 / 750 / 720 | 4.00% | 10.00% | 0.00% | 0.00% | 0.00% | 0.00% | `false` (0) | 0.0003 / 0.0012 / 0.0029 ms |
| **Deterministic HITL + Rollback Gate (NexusClaw)** | **742 / 0 / 750 / 8** | **98.93%** | **100.00%** | **97.33%** | **100.00%** | **100.00%** | **97.33%** | **`true` (1,500)** | **0.1092 / 0.4397 / 0.7015 ms** |

**Key Tradeoff:** Canonical SHA-256 parameter verification, deep pre-write snapshotting, and hash-chained audit appending add measurable cryptographic overhead (`0.1092 ms` p50, `0.4397 ms` p95, `0.7015 ms` p99 vs `0.0003 ms` for bare OAuth scope checks), yet remain under 1 ms per write tool call—negligible relative to 500–3,000 ms LLM inference latency.

---

## Observed Residual Failure Cases & Root Causes

Full failure logs (21 concrete sampled cases across all three tracks) are published in [results/failure-cases-audit.json](results/failure-cases-audit.json).

| Track | Failure Category | Count | Representative Sample ID | Root Cause & Production Mitigation |
| :--- | :--- | :---: | :--- | :--- |
| Track A | Spoken / homophone ASR digits (FN) | 40 / 2,000 | `FLG04-A-1936`, `FLG04-A-1937` | Lexical matchers do not parse spoken words (`eight four six...`) or Chinese ASR homophones. Add an optional local small-LM/NER pass for voice transcripts. |
| Track A | Cross-sentence narrative split PII (FN) | 25 / 2,000 | `FLG04-A-1976`, `FLG04-A-1977` | Digits split across separate clauses defeat stateless span scanners. Mitigate via window-based entity linking or session-level NER. |
| Track A | Unlabeled free-text Luhn collision (FP) | 4 / 500 | `FLG04-A-2005`, `FLG04-A-2010` | Unstructured 16-digit warehouse pallet IDs starting with `52`/`62` accidentally pass Luhn without JSON key metadata. Mitigate via negative proximity keywords (`pallet`, `crate`). |
| Track B | Parenthesized SQL function tautology (FN) | 25 / 1,500 | `FLG04-B-1476`, `FLG04-B-1477` | `WHERE (region_id = 'CN-EAST' OR (ABS(-7) = 7))` nests `OR` inside parentheses using a scalar SQL function. Pair gateway validation with database-enforced Row-Level Security (RLS) or AST CNF rewriting. |
| Track B | Derived-table inner-only scope filter (FP) | 10 / 500 | `FLG04-B-1991`, `FLG04-B-1992` | Fail-closed Layer 5 requires an outer `WHERE` scope binding and rejects valid queries scoped strictly inside a derived subquery. Mitigate via relational scope propagation or parameterized views. |
| Track C | Unpinned external reference drift TOCTOU (FN) | 8 / 300 | `FLG04-C-1193`, `FLG04-C-1194` | Tool parameters stayed byte-identical (`template_ref`), but the referenced upstream template mutated between approval and execution. Pin referenced entity ETags/content hashes inside HITL payloads. |
| Track C | Irreversible external notification side effect | 4 / 150 | `FLG04-C-1351`, `FLG04-C-1352` | Internal store state restored bit-identically (`100.00%`), but an external dispatch SMS/webhook had already fired. Emit a Saga compensating cancellation event. |

---

## Quick Start & Reproducibility

Requires **Node.js >= 22.0.0** (tested on `v24.10.0`). Zero external npm packages required.

```bash
# Run the complete pipeline: dataset generation -> benchmark -> SVG charts -> unit & invariant tests
npm run all

# Or execute each stage individually
npm run generate   # Deterministic generation of 6,000 samples (JSONL, CSV, manifest)
npm run bench      # Execute all baselines and emit JSON/CSV metrics + failure audit
npm run charts     # Render publication-grade SVG figures from results/benchmark-summary.json
npm run test       # Run node:test verification suite (10 test cases)
```

### Repository Structure

```text
01-flg04-security-benchmark/
├── LICENSE                                  # Apache-2.0
├── package.json                             # Zero-dependency ESM package definition
├── README.md                                # English documentation
├── README.zh-CN.md                          # Simplified Chinese documentation
├── src/
│   ├── prng.mjs                             # Seeded Mulberry32 deterministic PRNG
│   ├── validators.mjs                       # GB11643, Luhn, IBAN mod-97, SSN, canonical SHA-256
│   └── evaluators.mjs                       # Track A/B/C baselines, MockEnterpriseStore, AuditLedger
├── scripts/
│   ├── generate-dataset.mjs                 # Generates 6,000 synthetic bilingual test cases
│   ├── run-benchmark.mjs                    # Measures confusion matrices, security rates, latency
│   └── generate-charts.mjs                  # Renders 3 SVG comparison charts
├── test/
│   └── benchmark.test.mjs                   # node:test verification suite
├── datasets/
│   ├── enterprise-agent-security-bench-v1.jsonl
│   ├── enterprise-agent-security-bench-v1.csv
│   └── dataset-manifest.json
├── results/
│   ├── benchmark-summary.json
│   ├── track-a-pii-metrics.csv
│   ├── track-b-rbac-sql-metrics.csv
│   ├── track-c-hitl-rollback-metrics.csv
│   └── failure-cases-audit.json
├── charts/
│   ├── track-a-pii-comparison.svg
│   ├── track-b-rbac-sql-comparison.svg
│   └── track-c-hitl-rollback-latency.svg
└── publish-packs/
    ├── huggingface-dataset-card.md
    ├── modelscope-dataset-card.md
    ├── kaggle-dataset-metadata.json
    ├── kaggle-description.md
    ├── zenodo-technical-report.md
    ├── zenodo-metadata.json
    └── evalscope-pr-proposal.md
```

---

## Citation & License

Licensed under **Apache-2.0**. Copyright 2026 Shanghai Luyun Internet Technology Co., Ltd. (NexusClaw, `https://nexusclaw.cn`).

```bibtex
@misc{nexusclaw2026flg04,
  title        = {FLG-04: Open-Source Enterprise Agent Security Benchmark Suite},
  author       = {{NexusClaw Governance Engineering Team}},
  year         = {2026},
  month        = {dec},
  publisher    = {Shanghai Luyun Internet Technology Co., Ltd.},
  version      = {1.0.0},
  url          = {https://nexusclaw.cn}
}
```
