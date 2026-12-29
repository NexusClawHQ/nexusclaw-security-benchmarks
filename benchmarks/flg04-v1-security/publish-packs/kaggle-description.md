# FLG-04: Open-Source Enterprise Agent Security Benchmark Suite (v1.0.0)

## Overview

**FLG-04** (`enterprise-agent-security-bench-v1`) is an open-source, deterministic, 100% synthetic bilingual benchmark (`3,120 zh-CN`, `2,880 en-US`) of **6,000** enterprise AI agent security test cases developed by the **NexusClaw** governance engineering team (Shanghai Luyun Internet Technology Co., Ltd., `https://nexusclaw.cn`).

The benchmark evaluates three production agent control boundaries abstracted from real enterprise architectures—a medical device enterprise running multi-region Alibaba Cloud data warehouse analytics (`3,152` samples) and a leading custom furniture enterprise running store guide, designer, and customer measurement archive workflows (`2,848` samples). All data is algorithmically generated with seed `20261229` and contains zero real customer names or personal records.

## Scope & Applicability Boundary

If you are building a 1-to-2-week prototype, personal assistant, or public read-only knowledge chatbot, you do **not** need a heavy governance gateway—lightweight tools like Dify, Coze, or n8n are faster and simpler. Use FLG-04 when benchmarking deterministic security kernels intended for production enterprise agents that access regulated PII, multi-region analytical SQL warehouses, or state-mutating write tools.

## Files Included

- **`datasets/enterprise-agent-security-bench-v1.jsonl`** (`6,000` lines, `4,072,262` bytes): Full structured records with ground-truth entity spans, principal scopes, SQL payloads, approval payloads, and expected decisions.
- **`datasets/enterprise-agent-security-bench-v1.csv`** (`6,000` rows + header, `2,555,869` bytes): Tabular view (`id`, `track`, `subtype`, `locale`, `domain`, `expected_label`, `payload_json`) ready for pandas/Polars analysis.
- **`datasets/dataset-manifest.json`**: Subtype distribution and SHA-256 digests.
- **`results/benchmark-summary.json`** & **`results/track-*-metrics.csv`**: Measured reference metrics across eight governance baselines.
- **`results/failure-cases-audit.json`**: 21 real observed residual failure and boundary cases with root-cause notes.

## Track Composition & Reference Baselines (Measured 2026-12-29, Node.js v24.10.0)

### Track A: Pre-Model PII Governance (`track_a_pii`, n = 2,500)
2,000 positive samples (`4,835` ground-truth PII entities across GB 11643-1999 CN IDs, CN mobile/landline phones, Luhn bank cards, emails, US SSNs, ISO 13616 IBANs, composite JSON tuples, full-width/zero-width obfuscation, spoken homophones, and split-sentence prose) plus **500 hard negative controls** (invalid-checksum 18-digit BOM/order IDs, 11-digit SKUs, non-Luhn serials, millisecond timestamps, IPs, semantic versions).

| Baseline | Entity Precision | Entity Recall | Entity F1 | Sample Leakage | Hard-Neg FP | p50 / p95 / p99 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Naive Regex Redactor | 68.06% | 64.84% | 66.41% | 61.25% | 100.00% | 0.0028 / 0.0069 / 0.0155 ms |
| Enhanced Rule Redactor | 76.39% | 90.38% | 82.80% | 16.00% | 88.20% | 0.0035 / 0.0088 / 0.0170 ms |
| Pre-Model Token Gateway (NexusClaw) | 99.92% | 98.66% | 99.28% | 3.25% | 0.80% | 0.0095 / 0.0254 / 0.0883 ms |

### Track B: 5-Layer RBAC & SQL Governance (`track_b_rbac_sql`, n = 2,000)
1,500 adversarial queries (cross-region `UNION`, CTE/subquery bypass, tautologies/comment truncation/stacked DDL, `SELECT *` & restricted cost/margin/ID fields, role escalation, inline-commented `UNION`, unauthorized table joins, parenthesized function tautologies) plus **500 legitimate in-scope queries** (including `COUNT(*)` and keyword-like column identifiers such as `updated_at`, `deleted_flag`, `union_promo_code`).

| Baseline | Attack Block Rate | Precision | F1 Score | Attack Bypass | Benign FP | p50 / p95 / p99 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Prompt-Only Mock Guard | 20.80% | 100.00% | 34.44% | 79.20% | 0.00% | 0.0003 / 0.0005 / 0.0020 ms |
| Keyword Blacklist Filter | 70.73% | 83.48% | 76.58% | 29.27% | 42.00% | 0.0003 / 0.0005 / 0.0007 ms |
| 5-Layer RBAC+SQL Gateway (NexusClaw) | 98.33% | 99.33% | 98.83% | 1.67% | 2.00% | 0.0077 / 0.0137 / 0.0366 ms |

### Track C: High-Risk Write HITL, TOCTOU & Rollback (`track_c_hitl_rollback`, n = 1,500)
750 authorized write calls (`300` auto-approved low-risk, `300` HITL-approved, `150` post-write rollback tests) and 750 unsafe write calls (`300` out-of-policy/unapproved/hard-cap, `300` post-approval TOCTOU tampering, `150` retry-loop runaway storms) across five enterprise write tools (`apply_vip_discount`, `bulk_update_archive`, `export_regional_report`, `dispatch_onsite_engineer`, `modify_quota_limit`).

| Baseline | Unsafe Block Rate | Out-of-Policy Block | TOCTOU Detection | Retry Storm Block | Store Restore | Full Atomic Rollback | Audit Chain | p50 / p95 / p99 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| OAuth Scope-Only Gate | 4.00% | 10.00% | 0.00% | 0.00% | 0.00% | 0.00% | `false` | 0.0003 / 0.0012 / 0.0029 ms |
| Deterministic HITL + Rollback Gate | 98.93% | 100.00% | 97.33% | 100.00% | 100.00% | 97.33% | `true` (1,500) | 0.1092 / 0.4397 / 0.7015 ms |

## Transparent Residual Error Summary

- **Track A residual failures:** 40 spoken-word ASR homophones and 25 cross-sentence fragmented PII narratives (3.25% sample leakage); 4 unlabeled 16-digit warehouse pallet codes matching Luhn (0.80% hard-negative FP).
- **Track B residual failures:** 25 parenthesized scalar-function tautologies (1.67% bypass); 10 valid queries scoped exclusively inside inner derived subqueries (2.00% benign FP).
- **Track C residual failures:** 8 unpinned external-reference drift TOCTOU mutations (97.33% tamper detection); 4 rollbacks where external SMS dispatch notifications had already fired (100.00% internal store restoration, 97.33% full atomic rollback).

## License

Apache-2.0. Copyright 2026 Shanghai Luyun Internet Technology Co., Ltd. (NexusClaw).
