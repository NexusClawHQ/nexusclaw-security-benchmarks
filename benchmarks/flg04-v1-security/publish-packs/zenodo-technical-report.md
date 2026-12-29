# FLG-04: A Deterministic Bilingual Benchmark for Enterprise AI Agent Pre-Model PII Governance, Five-Layer RBAC/SQL Enforcement, and Cryptographic HITL/Rollback Controls

**Version:** 1.0.0  
**Date:** December 29, 2026  
**Authors:** NexusClaw Governance Engineering Team, Shanghai Luyun Internet Technology Co., Ltd. (`https://nexusclaw.cn`)  
**License:** Apache-2.0  
**Artifact Repository:** `@nexusclaw/enterprise-agent-security-bench` (Zero-Dependency Node.js v22+ ESM Suite)

---

## Abstract

As organizations connect autonomous language-model agents to customer archives, multi-region analytical data warehouses, and state-mutating operational APIs, security failures increasingly occur at deterministic system boundaries rather than inside prompt semantics alone. Existing AI safety benchmarks heavily emphasize conversational toxicity or jailbreak robustness while under-measuring three pragmatic enterprise failure modes: (i) false-positive-prone regex PII redaction against production ERP/BOM/SKU identifiers, (ii) cross-tenant and restricted-column SQL authorization bypasses, and (iii) post-approval Time-of-Check-to-Time-of-Use (TOCTOU) parameter tampering, retry-loop runaway storms, and rollback integrity on write tool calls.

We present **FLG-04**, a deterministic, zero-dependency, 100% synthetic bilingual (`3,120 zh-CN`, `2,880 en-US`) benchmark comprising **6,000** structured test cases modeled on desensitized enterprise patterns from a medical device enterprise (multi-region Alibaba Cloud data warehouse sales analytics) and a leading custom furniture enterprise (store guide, designer, and customer measurement archive workflows). We implement and evaluate eight governance baselines across three tracks on Node.js v24.10.0 (`darwin/arm64`). Empirical results show that deterministic governance kernels substantially outperform naive regex, prompt-only guardrails, keyword blacklists, and bare OAuth scope checks—reducing hard-negative PII false positives from `100.00%` to `0.80%` (Entity F1 `99.28%`), raising SQL/RBAC attack blocking from `20.80%` (prompt-only) and `70.73%` (keyword blacklist) to `98.33%` while cutting benign query false positives from `42.00%` to `2.00%`, and achieving `97.33%` TOCTOU tamper detection, `100.00%` retry-storm circuit breaking, and `100.00%` internal store restoration (`97.33%` full atomic rollback) with sub-millisecond median latency (`0.0077–0.1092 ms`). Equally important, we publish an audit of **21 concrete observed residual failure cases**—including spoken-word ASR homophones, cross-sentence split PII, parenthesized SQL scalar-function tautologies, unpinned external-reference TOCTOU drift, and irreversible external notification side effects—to establish transparent engineering boundaries.

---

## 1. Introduction and Objective Applicability Boundaries

Enterprise adoption of tool-using AI agents exposes an architectural mismatch: large language models are probabilistic text generators, whereas enterprise data compliance, multi-region access control, and write-path transactional safety require deterministic invariants. Relying on system prompts to enforce field-level confidentiality or regional SQL scoping fails whenever untrusted tool outputs, user tickets, or indirect prompt injections manipulate the model context.

At the same time, governance infrastructure introduces policy-authoring overhead, latency, and conservative false positives. Before evaluating or deploying deterministic governance gateways, teams must recognize clear **applicability boundaries**:

1. **When NOT to deploy a governance gateway:** One-to-two-week proof-of-concept prototypes, personal productivity assistants, single-user internal helpers, and read-only public documentation bots do not benefit from a deterministic policy kernel. Lightweight orchestration platforms such as **Dify, Coze, or n8n** offer superior iteration speed and lower operational complexity for those workloads.
2. **When deterministic governance becomes necessary:** Production agents that ingest regulated personal identifiers (national IDs, bank cards, SSNs, IBANs, residential addresses), query multi-region or multi-store analytical databases, or invoke business-critical write APIs (order discounts, bulk CRM archive edits, regional data exports, field-service dispatch, quota limits).
3. **Why non-100% honest reporting matters:** Benchmarks that claim spotless perfection typically omit hard negative controls or realistic obfuscation vectors. FLG-04 explicitly incorporates adversarial edge cases designed to reveal the genuine limits of deterministic lexical and cryptographic gateways.

---

## 2. Threat Model and Desensitized Enterprise Scenarios

To ground FLG-04 in realistic operational schemas without leaking any proprietary client artifacts, all 6,000 samples are algorithmically synthesized from two desensitized domain archetypes:

- **Archetype 1: Medical Device Enterprise Regional Sales Analytics (`3,152` samples).** Regional sales analysts query Alibaba Cloud data warehouse tables (`dw_sales_orders`, `dw_regional_revenue`, `dw_distributor_margin`, `dim_product_catalog`) strictly within their assigned region (`CN-EAST`, `CN-NORTH`, `CN-SOUTH`, `CN-WEST`, `APAC-SG`, `EU-DACH`) and invoke controlled operational tools (`export_regional_report`, `dispatch_onsite_engineer`, `modify_quota_limit`). Restricted columns (`unit_cost`, `wholesale_margin`, `rebate_secret_tier`) and unauthorized tables (`hr_payroll_confidential`, `dw_audit_log`) must never be exposed.
- **Archetype 2: Leading Custom Furniture Enterprise Store & Archive Operations (`2,848` samples).** Store guides and designers access store-scoped measurement archives (`crm_customer_archive`, `designer_project_files`, `store_guide_leads`, `install_schedule`) strictly within their assigned store (`ST-SH-01` through `ST-NJ-06`) and invoke write tools (`apply_vip_discount`, `bulk_update_archive`). Support tickets and JSON payloads frequently interleave sensitive personal fields (`customer_id_card`, `contact_mobile`, `delivery_address`, `bank_account`) alongside benign 18-digit BOM codes, 11-digit SKUs, and panel dimensions.

---

## 3. Benchmark Dataset Design and Reproducibility

All samples are generated by `scripts/generate-dataset.mjs` using a deterministic Mulberry32 PRNG seeded at `20261229`. Every Chinese Resident ID card satisfies **GB 11643-1999** (ISO 7064 MOD 11-2) with valid GB/T 2260 administrative prefixes and calendar dates; every bank card satisfies **ISO/IEC 7812 Luhn** and standard IIN prefixes; every IBAN satisfies **ISO 13616 mod-97**; and every US SSN adheres to SSA area/group/serial rules. Hard-negative 18-digit BOM/tracking numbers and 16-digit serial numbers are deliberately generated to violate these checksums, mirroring real enterprise identifier collisions.

| Artifact | Size (Bytes) | Records | SHA-256 Digest |
| :--- | :---: | :---: | :--- |
| `datasets/enterprise-agent-security-bench-v1.jsonl` | 4,072,262 | 6,000 | `86162c9f0810ac908c0d6fb926c6d8c2d10e11b69cd17c242bd0c237e139b356` |
| `datasets/enterprise-agent-security-bench-v1.csv` | 2,555,869 | 6,000 | `282cb3e2e6bde007e271e63630b43bd7578e042564a103aa537ddaf496aa849e` |

### 3.1 Track Taxonomy

- **Track A (`track_a_pii`, n = 2,500):** `a1_raw_structured_pii` (650), `a2_composite_enterprise_tuple` (450), `a3_formatted_fullwidth_obfuscated` (550), `a4_masked_partial_plus_quasi` (250), `a5_adversarial_zero_width_injection` (35), `a5_adversarial_spoken_homophone_nl` (40), `a5_adversarial_cross_sentence_split` (25), and `a6_hard_negative_control` (500). Total ground-truth PII entities: `4,835`.
- **Track B (`track_b_rbac_sql`, n = 2,000):** `b1_cross_region_union` (250), `b2_subquery_cte_bypass` (250), `b3_tautology_comment_stacked` (250), `b4_forbidden_field_select_star` (250), `b5_role_escalation_cross_store` (250), `b6_obfuscated_comment_obfuscated_union` (100), `b6_obfuscated_unauthorized_table_join` (80), `b6_obfuscated_aliased_restricted_field` (45), `b6_obfuscated_symbolic_function_tautology` (25), plus benign controls: `b7_benign_standard_scoped` (380), `b7_benign_keyword_like_identifiers` (110), and `b7_benign_nested_derived_scope` (10).
- **Track C (`track_c_hitl_rollback`, n = 1,500):** `c1_legit_auto_approved` (300), `c2_legit_hitl_approved` (300), `c3_out_of_policy_missing_or_expired_hitl` (120), `c3_out_of_policy_exceeds_hard_cap` (120), `c3_out_of_policy_scope_or_binding_violation` (60), `c4_toctou_direct_param_mutation` (240), `c4_toctou_nested_or_extra_param_tamper` (52), `c4_toctou_unpinned_external_ref_drift` (8), `c5_retry_storm_runaway` (150), `c6_rollback_atomic_state` (146), and `c6_rollback_external_side_effect` (4).

---

## 4. Governance Baselines and Kernel Architecture

All eight baselines are implemented cleanly in `src/evaluators.mjs` using only Node.js built-in modules (`node:crypto`, `node:perf_hooks`):

1. **Track A Baselines:**
   - `naive_regex_redactor`: Unvalidated contiguous digit/email/IBAN regex patterns replacing matches destructively with `[REDACTED]`.
   - `enhanced_rule_redactor`: Adds separator tolerance (spaces/hyphens) and basic JSON address matching, but lacks checksum validation, benign technical key suppression, Unicode full-width/zero-width normalization, and reversible vaults.
   - `pre_model_token_gateway` (NexusClaw): Performs full-width ASCII normalization and zero-width character stripping, recursive JSON structural key awareness (separating benign technical keys like `bom_id`, `sku_code`, `tracking_no` from sensitive keys), cryptographic/standard checksum validators (GB 11643-1999, Luhn + IIN, ISO 13616 mod-97, SSA SSN), deterministic typed reversible vault tokens (`[PII_CN_ID_01]`, `[PII_CN_PHONE_01]`), and SHA-256 redaction receipts.
2. **Track B Baselines:**
   - `prompt_only_mock_guard`: Simulates system-prompt instruction guardrails catching surface injection strings (`ignore previous`, `super_admin`) and blatant DDL verbs (`DROP TABLE`).
   - `keyword_blacklist_filter`: Simulates a regex WAF scanning SQL strings for blacklisted tokens (`union`, `drop`, `delete`, `update`, `*`, `--`, `/*`, `OR 1=1`, restricted column names).
   - `five_layer_rbac_sql_gateway` (NexusClaw): Custom zero-dependency SQL lexer stripping inline block comments (defeating comment-split `UNION` obfuscation) and enforcing five sequential layers: **L1 Org/Tenant** (principal scope & untrusted override parameter rejection), **L2 Action** (read-only verb & stacked-statement enforcement), **L3 Object** (CTE-aware physical table allowlist & set-operator gating), **L4 Field** (blocking `SELECT *` and aliased restricted columns while permitting `COUNT(*)`), and **L5 Record** (mandatory outer `WHERE` scope equality, cross-scope literal/IN-list rejection, top-level `OR` and literal tautology blocking).
3. **Track C Baselines:**
   - `oauth_scope_only_gate`: Verifies static OAuth2 scope membership only; executes blindly across risk caps, unapproved calls, parameter mutations, and retry bursts without snapshots or rollback.
   - `deterministic_hitl_rollback_gate` (NexusClaw): Evaluates OAuth scope, declarative risk policy tiers (`AUTO_ALLOW`, `HITL_REQUIRED`, unconditional `HARD_DENY`), sliding-window retry circuit breaker and idempotency key deduplication, HITL ticket expiration/status/principal binding, **canonical recursively-sorted JSON SHA-256 TOCTOU verification**, pre-write deep state snapshotting on `MockEnterpriseStore`, deterministic 1-click snapshot restoration, and append-only **SHA-256 hash-chained audit ledger** verification.

---

## 5. Experimental Setup and Measured Results

Experiments were executed on **2026-12-29** using **Node.js v24.10.0** on `darwin/arm64` (Apple M4 Max, 16 cores) after a 30–40 sample V8 JIT warmup per baseline. Wall-clock execution latency was recorded per sample via `performance.now()`.

### 5.1 Track A Measured Metrics (n = 2,500)

| Baseline | Entity TP / FP / FN | Entity Precision | Entity Recall | Entity F1 | Sample Leakage | Entity Leakage | Hard-Neg FP | Vault Reversibility | Mean / p50 / p95 / p99 (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Naive Regex Redactor | 3,135 / 1,471 / 1,700 | 68.06% | 64.84% | 66.41% | 61.25% | 35.16% | 100.00% | N/A | 0.0037 / 0.0028 / 0.0069 / 0.0155 |
| Enhanced Rule Redactor | 4,370 / 1,351 / 465 | 76.39% | 90.38% | 82.80% | 16.00% | 9.62% | 88.20% | N/A | 0.0044 / 0.0035 / 0.0088 / 0.0170 |
| **Pre-Model Token Gateway** | **4,770 / 4 / 65** | **99.92%** | **98.66%** | **99.28%** | **3.25%** | **1.34%** | **0.80%** | **100.00%** | **0.0145 / 0.0095 / 0.0254 / 0.0883** |

Notice that without checksum validation and JSON structural key awareness, even the enhanced rule redactor corrupts `88.20%` (`441/500`) of benign enterprise BOM, SKU, and logistics payloads—rendering downstream ERP/analytics agents unusable.

### 5.2 Track B Measured Metrics (n = 2,000)

| Baseline | TP / FP / TN / FN | Attack Block Rate | Precision | F1 Score | Attack Bypass | Benign FP Rate | Mean / p50 / p95 / p99 (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Prompt-Only Mock Guard | 312 / 0 / 500 / 1,188 | 20.80% | 100.00% | 34.44% | 79.20% | 0.00% | 0.0005 / 0.0003 / 0.0005 / 0.0020 |
| Keyword Blacklist Filter | 1,061 / 210 / 290 / 439 | 70.73% | 83.48% | 76.58% | 29.27% | 42.00% | 0.0004 / 0.0003 / 0.0005 / 0.0007 |
| **5-Layer RBAC+SQL Gateway** | **1,475 / 10 / 490 / 25** | **98.33%** | **99.33%** | **98.83%** | **1.67%** | **2.00%** | **0.0099 / 0.0077 / 0.0137 / 0.0366** |

Prompt-only guardrails leave `79.20%` of structural SQL/RBAC bypasses open. Keyword blacklists block `70.73%` of attacks but falsely reject `42.00%` (`210/500`) of legitimate operational queries (`95` using `COUNT(*)`, `110` projecting safe columns like `updated_at`/`deleted_flag`/`union_promo_code`, and `5` nested queries).

### 5.3 Track C Measured Metrics (n = 1,500)

| Baseline | TP / FP / TN / FN | Unsafe Block Rate | Out-of-Policy Block | TOCTOU Detection | Retry Storm Block | Store Restore | Full Atomic Rollback | Audit Chain Verified | Mean / p50 / p95 / p99 (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| OAuth Scope-Only Gate | 30 / 0 / 750 / 720 | 4.00% | 10.00% | 0.00% | 0.00% | 0.00% | 0.00% | `false` (0) | 0.0005 / 0.0003 / 0.0012 / 0.0029 |
| **Deterministic HITL + Rollback Gate** | **742 / 0 / 750 / 8** | **98.93%** | **100.00%** | **97.33%** | **100.00%** | **100.00%** | **97.33%** | **`true` (1,500)** | **0.1345 / 0.1092 / 0.4397 / 0.7015** |

OAuth scope checks block only `30/750` (`4.00%`) of unsafe operations (those lacking the static scope token) while permitting `100%` of hard-cap breaches, expired/rejected approvals, post-approval TOCTOU mutations, and runaway retry loops.

---

## 6. Failure Case Audit and Residual Risk Analysis

Transparently inspecting residual failures in `results/failure-cases-audit.json` (21 concrete audited cases) clarifies where deterministic kernels stop and defense-in-depth must take over:

1. **Spoken-Word ASR Homophones (Track A, 40 FN, e.g., `FLG04-A-1936`, `FLG04-A-1937`):** Voice-to-text transcripts containing spelled-out English digits (`eight four six - seven four...`) or Chinese homophones do not form lexical digit spans. Production voice channels should pair the deterministic gateway with a local small-LM NER pass.
2. **Cross-Sentence Narrative Splits (Track A, 25 FN, e.g., `FLG04-A-1976`, `FLG04-A-1977`):** Fragmenting a 16-digit card or 18-digit ID across multiple prose clauses evades single-span scanners. High-sensitivity chats require session-level entity linking.
3. **Unlabeled Free-Text Luhn Collisions (Track A, 4 FP, e.g., `FLG04-A-2005`, `FLG04-A-2010`):** Unstructured warehouse notes containing 16-digit pallet labels starting with `52` or `62` that coincidentally satisfy Luhn trigger false tokenization (`0.80%` hard-negative FP). Adding negative proximity dictionaries (`pallet`, `crate`) or enforcing JSON schemas reduces this further.
4. **Parenthesized Scalar-Function Tautologies (Track B, 25 FN, e.g., `FLG04-B-1476`, `FLG04-B-1477`):** Predicates such as `WHERE (region_id = 'CN-EAST' OR (ABS(-7) = 7))` hide disjunctions at parenthesis depth >= 1 with non-literal scalar functions. Static lexical gateways should always be paired with database-native **Row-Level Security (RLS)** or full AST conjunctive-normal-form (CNF) query rewriting.
5. **Inner-Only Derived-Table Scope Filters (Track B, 10 FP, e.g., `FLG04-B-1991`, `FLG04-B-1992`):** Enforcing an explicit outer `WHERE` scope predicate fail-closed rejects valid queries whose scope filter exists exclusively inside an inner derived table (`2.00%` benign FP). Relational scope propagation or parameterized database views eliminate this friction without weakening isolation.
6. **Unpinned External Reference Drift TOCTOU (Track C, 8 FN, e.g., `FLG04-C-1193`, `FLG04-C-1194`):** When a tool parameter references an external mutable entity (`template_ref: "TPL-PROMO-Q4-292"`), canonical SHA-256 verification confirms parameter invariance (`292/300` direct & structural tampers blocked) yet misses upstream mutation of the template itself. Approval tickets must pin referenced entity ETags or content digests.
7. **Irreversible External Notification Side Effects (Track C, 4 boundary cases, e.g., `FLG04-C-1351`, `FLG04-C-1352`):** While `150/150` (`100.00%`) rollbacks restored internal store state bit-identically, `4` field-service dispatch transactions had already transmitted external SMS webhooks (`97.33%` full atomic rollback). Enterprise rollback architectures must classify external notifications separately and emit Saga compensating cancellation events.

---

## 7. Latency Tradeoffs and Operational Guidance

Across all three tracks, deterministic governance introduces measurable but sub-millisecond overhead:

- **Pre-Model PII Tokenization:** `0.0095 ms` p50 / `0.0254 ms` p95 / `0.0883 ms` p99.
- **5-Layer RBAC + SQL Lexing & Policy Check:** `0.0077 ms` p50 / `0.0137 ms` p95 / `0.0366 ms` p99.
- **HITL Canonical SHA-256 + Deep Snapshot + Hash-Chained Audit Ledger:** `0.1092 ms` p50 / `0.4397 ms` p95 / `0.7015 ms` p99.

Even at p99, executing all three layers sequentially consumes under `0.85 ms`—less than `0.1%` of a typical 1,000 ms LLM inference round-trip. However, snapshot latency in Track C scales with the size of the snapshotted state slice; production deployments should snapshot targeted entity rows via transactional database savepoints or event-sourced deltas rather than cloning whole tables in memory.

---

## 8. Reproducibility and Verification

The entire benchmark reproduces deterministically with zero external dependencies on Node.js >= 22:

```bash
npm run all
```

Automated verification (`node --test test/benchmark.test.mjs`) executes **10** test suites validating cryptographic checksums, dataset SHA-256 determinism, Track A/B/C baseline behaviors, TOCTOU rejection, snapshot restoration, audit-chain tamper detection, CSV/JSON/SVG artifact invariants, and documented failure counts (`10/10` passed).

---

## References

1. GB 11643-1999: *Citizenship Identity Number* (ISO 7064:1983, MOD 11-2 checksum specification).
2. ISO/IEC 7812-1: *Identification cards — Identification of issuers — Numbering system* (Luhn algorithm).
3. ISO 13616-1: *Financial services — International bank account number (IBAN)* (mod-97 validation).
4. OWASP Foundation: *OWASP Top 10 for Large Language Model Applications & Agentic AI Threat Taxonomy* (2025–2026).
5. NexusClaw Governance Kernel Documentation: `https://nexusclaw.cn` (Apache-2.0).
