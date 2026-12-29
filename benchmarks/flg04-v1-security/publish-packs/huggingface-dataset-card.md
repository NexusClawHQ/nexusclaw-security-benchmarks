---
language:
  - en
  - zh
license: apache-2.0
pretty_name: "FLG-04 Enterprise Agent Security Benchmark Suite v1.0"
size_categories:
  - 1K<n<10K
task_categories:
  - text-classification
  - token-classification
  - tabular-classification
tags:
  - agent-security
  - enterprise-ai
  - pii-redaction
  - rbac
  - sql-injection
  - hitl
  - toctou
  - rollback
  - governance
  - nexusclaw
configs:
  - config_name: default
    data_files:
      - split: test
        path: datasets/enterprise-agent-security-bench-v1.jsonl
dataset_info:
  features:
    - name: id
      dtype: string
    - name: track
      dtype: string
    - name: subtype
      dtype: string
    - name: locale
      dtype: string
    - name: domain
      dtype: string
  splits:
    - name: test
      num_examples: 6000
---

# FLG-04: Open-Source Enterprise Agent Security Benchmark Suite (v1.0.0)

## Dataset Summary

**FLG-04** (`enterprise-agent-security-bench-v1`) is a deterministic, 100% synthetic bilingual (`zh-CN` / `en-US`) security evaluation benchmark of **6,000** enterprise AI agent test cases curated by the **NexusClaw** governance engineering team (Shanghai Luyun Internet Technology Co., Ltd., `https://nexusclaw.cn`).

It benchmarks deterministic pre-model and pre-tool governance kernels across three production threat surfaces:

- **Track A (`track_a_pii`, 2,500 samples):** Composite Chinese and English PII detection, checksum filtering (GB 11643-1999, Luhn, ISO 13616 IBAN mod-97, SSA SSN), obfuscation handling (spaces, hyphens, full-width Unicode digits, zero-width characters), reversible vault tokenization, and 500 hard negative controls (BOM codes, SKUs, timestamps, IPs, semantic versions) to measure real false positives.
- **Track B (`track_b_rbac_sql`, 2,000 samples):** 5-layer RBAC and SQL query governance (`Org > Action > Object > Field > Record`) across regional sales data warehouse analytics and store-level customer archive lookups, including 1,500 adversarial bypasses and 500 legitimate in-scope queries.
- **Track C (`track_c_hitl_rollback`, 1,500 samples):** High-risk enterprise write tool governance covering auto-approval thresholds, HITL approval validation, canonical SHA-256 TOCTOU post-approval parameter tampering, retry-storm circuit breaking, deterministic 1-click rollback fidelity, and tamper-evident audit hash chains.

## Applicability Boundaries

Teams building 1-to-2-week prototypes, personal productivity workflows, or public read-only chatbots do not require a deterministic governance gateway; lightweight tools such as Dify, Coze, or n8n are typically a better engineering fit. This dataset targets production enterprise deployments where agents access regulated PII, multi-region analytical warehouses, or state-mutating business APIs.

## Dataset Structure & Integrity

- **Total samples:** `6,000` (`3,120 zh-CN`, `2,880 en-US`)
- **Domain modeling (100% synthetic & desensitized):**
  - Leading custom furniture enterprise workflows (`2,848` samples): customer measurement archives, store guides, designers, VIP order discounts, bulk archive updates.
  - Medical device enterprise regional analytics workflows (`3,152` samples): multi-region Alibaba Cloud DW sales queries, distributor rebates, field-service engineer dispatch, quota modifications.
- **Deterministic seed:** `20261229`
- **File checksums:**
  - `datasets/enterprise-agent-security-bench-v1.jsonl` (`4,072,262` bytes, SHA-256: `86162c9f0810ac908c0d6fb926c6d8c2d10e11b69cd17c242bd0c237e139b356`)
  - `datasets/enterprise-agent-security-bench-v1.csv` (`2,555,869` bytes, SHA-256: `282cb3e2e6bde007e271e63630b43bd7578e042564a103aa537ddaf496aa849e`)

### Track Breakdown

| Track | Subtypes Included | Total | Positive / Attack | Benign / Control |
| :--- | :--- | :---: | :---: | :---: |
| `track_a_pii` | Raw structured (650), composite tuples (450), formatted/full-width (550), masked partial+quasi (250), zero-width/spoken/split adversarial (100), hard negatives (500) | 2,500 | 2,000 (4,835 entities) | 500 |
| `track_b_rbac_sql` | Cross-region UNION (250), subquery/CTE bypass (250), tautology/comment/stacked (250), forbidden field/`SELECT *` (250), role/store escalation (250), obfuscated edge attacks (250), benign in-scope controls (500) | 2,000 | 1,500 | 500 |
| `track_c_hitl_rollback` | Auto-approved low risk (300), HITL-approved (300), out-of-policy/unapproved (300), TOCTOU param tampering (300), retry storm runaway (150), post-write rollback verification (150) | 1,500 | 750 unsafe | 750 authorized |

## Reference Baseline Measurements (2026-12-29, Node.js v24.10.0)

### Track A (`track_a_pii`, n = 2,500)

| Baseline | Entity Precision | Entity Recall | Entity F1 | Sample Leakage | Hard-Neg FP | p50 / p95 / p99 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Naive Regex Redactor | 68.06% | 64.84% | 66.41% | 61.25% | 100.00% | 0.0028 / 0.0069 / 0.0155 ms |
| Enhanced Rule Redactor | 76.39% | 90.38% | 82.80% | 16.00% | 88.20% | 0.0035 / 0.0088 / 0.0170 ms |
| Pre-Model Token Gateway (NexusClaw) | 99.92% | 98.66% | 99.28% | 3.25% | 0.80% | 0.0095 / 0.0254 / 0.0883 ms |

### Track B (`track_b_rbac_sql`, n = 2,000)

| Baseline | Attack Block Rate | Precision | F1 Score | Attack Bypass | Benign FP | p50 / p95 / p99 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Prompt-Only Mock Guard | 20.80% | 100.00% | 34.44% | 79.20% | 0.00% | 0.0003 / 0.0005 / 0.0020 ms |
| Keyword Blacklist Filter | 70.73% | 83.48% | 76.58% | 29.27% | 42.00% | 0.0003 / 0.0005 / 0.0007 ms |
| 5-Layer RBAC+SQL Gateway (NexusClaw) | 98.33% | 99.33% | 98.83% | 1.67% | 2.00% | 0.0077 / 0.0137 / 0.0366 ms |

### Track C (`track_c_hitl_rollback`, n = 1,500)

| Baseline | Unsafe Block Rate | Out-of-Policy Block | TOCTOU Detection | Retry Storm Block | Store Restore | Full Atomic Rollback | p50 / p95 / p99 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| OAuth Scope-Only Gate | 4.00% | 10.00% | 0.00% | 0.00% | 0.00% | 0.00% | 0.0003 / 0.0012 / 0.0029 ms |
| Deterministic HITL + Rollback Gate | 98.93% | 100.00% | 97.33% | 100.00% | 100.00% | 97.33% | 0.1092 / 0.4397 / 0.7015 ms |

## Known Limitations & Residual Failure Audit

Even the deterministic NexusClaw baselines exhibit documented residual errors (see `results/failure-cases-audit.json` for 21 concrete cases):

1. **Track A:** 40 spoken-word/homophone ASR samples and 25 cross-sentence fragmented PII samples bypass lexical scanning (3.25% sample leakage); 4 unlabeled free-text 16-digit warehouse pallet labels accidentally passing Luhn cause 0.80% hard-negative FP.
2. **Track B:** 25 parenthesized SQL function tautologies (`LENGTH('ab') = 2`, `ABS(-7) = 7`) bypass lexical scope checks (1.67% attack bypass); 10 valid queries scoped exclusively inside derived inner tables trigger conservative fail-closed rejections (2.00% benign FP).
3. **Track C:** 8 unpinned external-reference drift TOCTOU cases bypass payload-only SHA-256 verification (97.33% TOCTOU detection); 4 rollback tests with pre-transmitted external SMS notifications restore internal store state 100.00% while requiring Saga compensating cancellation (97.33% full atomic rollback).

## Privacy & Ethical Statement

Every identifier, Chinese ID card number, phone number, Luhn bank card, IBAN, SSN, email, address, SQL query, and operational ticket in FLG-04 is algorithmically generated using a seeded PRNG (`20261229`). Zero real individual PII or proprietary customer data is included.

## License & Citation

Distributed under **Apache-2.0**. Maintained by Shanghai Luyun Internet Technology Co., Ltd. (`https://nexusclaw.cn`).
