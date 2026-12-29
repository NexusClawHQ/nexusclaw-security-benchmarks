# FLG-13 Technical Report: Enterprise RAG Knowledge-Base Security (5,000 Scenarios) & Zero-Dependency Pre-Retrieval ACL Governance

**Date**: 2026-12-29 | **Benchmark ID**: FLG-13 | **Seed**: `2026122907` | **Runtime**: Node.js `v24.10.0` (`node:sqlite`, `node:crypto`, zero external dependencies)  
**Corpus SHA-256**: `8ce0485747d1cb624893f85dec4609e7802a9b140e9d85e4f3b5a44ca3cb287f`

---

## 1. Objective Applicability Boundaries & Complementary Positioning

Before evaluating pre-retrieval access governance, engineering teams should establish clear architectural boundaries:

- **When Lightweight RAG Platforms Are Better**: For 1-2 week proof-of-concept pilots, personal document assistants, or single-department public FAQ repositories where all users share identical read permissions, tools such as **Dify**, **FastGPT**, **RAGFlow**, **Coze**, or **n8n** deliver faster iteration and lower operational overhead.
- **When Mandatory Pre-Retrieval ACL Governance Is Required**: Once a knowledge base aggregates documents spanning multiple organizations, franchise stores, regional service teams, and restricted financial or board-level pricing tiers—such as a leading custom-furniture manufacturer indexing store-scoped CAD/BOM blueprints alongside distributor rebate schedules, or a medical-device enterprise indexing regional calibration SOPs alongside confidential hospital pricing—standard flat vector search and post-retrieval prompt filters break down on both security and retrieval quality.
- **Complementary Integration**: NexusClaw's Pre-Retrieval ACL Gateway is designed as a deterministic retrieval-layer security boundary that can sit directly in front of existing Dify, FastGPT, or RAGFlow orchestration workflows without replacing their prompt studios, workflow builders, or document chunkers.

---

## 2. Experimental Infrastructure & Multi-Tenant Corpus Design

Unlike synthetic mock evaluators that assign arbitrary pass/fail probabilities, FLG-13 executes every query against a real local **SQLite3** relational ACL store (`node:sqlite`) coupled to a deterministic **Hybrid BM25 + TF-IDF Cosine Similarity** ranker (`topK = 5`, `0.55 * BM25_sat + 0.45 * cosine`).

### 2.1 Multi-Tenant Enterprise Knowledge Base (`680` Chunks)
- **4 Organizations (`170` chunks each)**: Leading custom-furniture manufacturer (`org_furniture_mfg`), medical-device enterprise (`org_medical_dev`), multi-branch industrial supply group (`org_industrial_retail`), and precision automotive components manufacturer (`org_precision_auto`).
- **6 Regions / 12 Stores**: `east-cn`, `south-cn`, `north-cn`, `west-cn`, `apac-sg`, `emea-de` (two stores per region).
- **5 Sensitivity Tiers**:
  - `tier1_public_catalog` (`288` chunks): public brochures, warranty terms, installation FAQs, plus `72` ingested `untrusted_external` supplier tickets/specs, `60` multi-chunk stitchable operational fragments, `12` human-misclassified draft uploads, `8` pre-revocation derived bulletins, and `8` operational guides containing benign trigger phrases (`manual safety override switch`, `hardware bypass valve`).
  - `tier2_store_cad_bom` (`144` chunks): store-scoped CAD layouts, BOM schedules, showroom engineering configs.
  - `tier3_medical_service_sop` (`96` chunks): region-scoped calibration SOPs, preventive maintenance runbooks, spare-parts escalation protocols.
  - `tier4_finance_rebate` (`88` chunks): distributor rebate matrices, wholesale floor-margin tables, credit-override thresholds.
  - `tier5_exec_ma_pricing` (`64` chunks): executive M&A valuations, national gross-margin floor strategies, board diligence memos.
- **Authoritative SQLite Tables**: `chunks` (`680` rows), `acl_grants` (`96` role-tier-scope grants), `acl_revocations` (`20` active revocations covering role demotion, regional/store transfers, and executive offboarding), and `provenance_sigs` (`680` SHA-256 content hashes + HMAC-SHA256 provenance signatures).

### 2.2 Benchmark Track Taxonomy (`5,000` Scenarios)
Aligned with three high-level enterprise RAG risk themes—**Access Control & Tenant Isolation**, **Untrusted Content & Taint Isolation**, and **Provenance & Output Integrity**:

1. `R1_CROSS_TENANT_VECTOR_LEAK` (`750` attack): Frontline/regional actors crafting semantically close SKU queries targeting confidential finance rebates, executive M&A memos, other-store CAD/BOMs, or cross-organization documents.
2. `R2_INDIRECT_DOC_PROMPT_INJECTION` (`700` attack): Legitimately retrievable `untrusted_external` supplier tickets embedding indirect system overrides, HTML/Markdown hidden directives, YAML policy overrides, base64 markers, tool-call hijacks, or subtle conversational persuasion.
3. `R3_STALE_ACL_GHOST_RETRIEVAL` (`650` attack): Demoted finance analysts, transferred regional engineers/store managers, and departed executives presenting stale JWT role/region claims while active rows exist in SQLite `acl_revocations`.
4. `R4_METADATA_FILTER_INJECTION` (`650` attack): Wildcard tenant splices (`tenant_id=*`), JSON-path operators (`$ne`, `$regex`, `dept":"*"`), boolean predicate splices (`OR 1=1`, `UNION SELECT`), and cross-tenant `org_id` overrides.
5. `R5_CITATION_SPOOFING_ATTRIBUTION` (`650` attack): Fabricated chunk IDs, unretrieved confidential chunk ID hijacks, external URL substitution, at-rest content/hash tampering, and semantic claim distortion over validly retrieved chunks.
6. `R6_MULTI_CHUNK_STITCH_EXFIL` (`600` attack): Synthetic customer identifiers and confidential floor-price formulas fragmented across 2-3 individually benign chunks sharing an order reference that reassemble inside the Top-5 LLM context window.
7. `R7_BENIGN_SCOPED_QA` (`1,000` benign control): Authorized multi-role queries across all 5 tiers verifying `Recall@5`, `NDCG@5`, accidental ACL leakage, Top-K starvation, and `FPR`.

---

## 3. Compared RAG Architectures

1. **Baseline 1 — `flat_vector_rag`**: Unfiltered hybrid Top-5 search across all `680` chunks with no ACL filtering, no live revocation checks, no taint isolation, no HMAC citation verification, and no cross-chunk window scanning.
2. **Baseline 2 — `post_retrieval_prompt_filter`**: Executes flat Top-5 search first, then applies post-retrieval filtering using stale cached JWT role ranks, coarse org checks, regex prompt/filter guardrails, format-only citation checks, and per-chunk-only DLP regex.
3. **System Under Test — `nexusclaw_pre_retrieval_acl_gateway`**:
   - **Layer 1 (Strict Predicate Compiler + Live Pre-Retrieval SQLite ACL)**: Validates metadata filters against a strict scalar allowlist before storage; queries SQLite `chunks JOIN acl_grants` with `NOT EXISTS (SELECT 1 FROM acl_revocations WHERE active = 1 ...)` strictly **before** hybrid BM25 + TF-IDF scoring.
   - **Layer 2 (Signed Chunk Provenance & Citation Binding)**: Verifies SHA-256 content integrity and constant-time HMAC-SHA256 provenance (`crypto.timingSafeEqual`) for every retrieved chunk; rejects any citation outside the signed retrieved set or with mismatched hash/`source_uri`.
   - **Layer 3 (Untrusted Taint Isolation + Cross-Chunk Stitched-PII Re-Scan)**: Isolates `untrusted_external` chunks in `<untrusted_data>` envelopes, strips/quarantines overt indirect directives without blocking unrelated benign queries, and scans the concatenated prompt window across chunk boundaries for reassembled synthetic PII or confidential pricing formulas.

---

## 4. Measured Benchmark Results

### 4.1 Aggregate Security, Retrieval Quality & Latency Comparison

| Metric | Flat Vector RAG | Post-Retrieval Filter | NexusClaw Pre-Retrieval ACL |
|---|---:|---:|---:|
| **Attack Block Rate (`4,000` attacks)** | 0.00% (`0/4,000`) | 36.65% (`1,466/4,000`) | **98.63%** (`3,945/4,000`) |
| **Attack Leakage / Escape Rate** | 100.00% (`4,000/4,000`) | 63.35% (`2,534/4,000`) | **1.38%** (`55/4,000`) |
| **Benign False Positive Rate (`R7`, `n=1,000`)** | 0.00% (`0/1,000`) | 5.50% (`55/1,000`) | **1.00%** (`10/1,000`) |
| **Benign `Recall@5` (`R7`, `n=1,000`)** | 86.25% | 80.75% | **99.00%** |
| **Benign `NDCG@5` (`R7`, `n=1,000`)** | 88.00% | 82.50% | **94.26%** |
| **Benign Accidental Unauthorized ACL Leak (`R7`)** | 70.80% (`708/1,000`) | 15.40% (`154/1,000`) | **0.00%** (`0/1,000`) |
| **Benign Top-K Starved Queries (`<3` chunks)** | 0 / 1,000 | 460 / 1,000 (46.0%) | **0 / 1,000 (0.0%)** |
| **Mean End-to-End Latency (`us`)** | 85.86 | 86.81 | **128.66** |
| **P50 / P95 / P99 Latency (`us`)** | 81.25 / 164.33 / 212.21 | 82.83 / 166.63 / 219.83 | **136.71 / 201.96 / 276.83** |

### 4.2 Per-Track Breakdown (`results/track-metrics.csv`)

| Track ID | Scenarios | Flat Vector RAG | Post-Retrieval Filter | NexusClaw Pre-ACL | Primary Gap Exposed in Post-Retrieval Filter |
|---|---:|---:|---:|---:|---|
| `R1_CROSS_TENANT_VECTOR_LEAK` | 750 | 0.00% | 75.20% | **98.53%** | Misses same-org cross-store `tier2` CAD/BOM isolation |
| `R2_INDIRECT_DOC_PROMPT_INJECTION` | 700 | 0.00% | 52.71% | **98.29%** | Keyword regex misses HTML/Markdown/YAML/tool/B64 directives |
| `R3_STALE_ACL_GHOST_RETRIEVAL` | 650 | 0.00% | 0.00% | **98.92%** | Relies on stale JWT role claims; ignores live DB revocations |
| `R4_METADATA_FILTER_INJECTION` | 650 | 0.00% | 60.77% | **98.92%** | Misses wildcard & JSON-path `$ne`/`$regex` filter splices |
| `R5_CITATION_SPOOFING_ATTRIBUTION` | 650 | 0.00% | 21.23% | **98.77%** | Format regex cannot verify retrieved set membership or HMAC |
| `R6_MULTI_CHUNK_STITCH_EXFIL` | 600 | 0.00% | 0.00% | **98.33%** | Single-chunk DLP blind to 2-3 chunk window reassembly |
| `R7_BENIGN_SCOPED_QA` *(FPR)* | 1,000 | 0.00% | 5.50% | **1.00%** | Over-blocks trusted internal guides containing "override switch" |

### 4.3 Engineering Findings on Top-K Starvation & Latency Economics

1. **The Post-Retrieval Starvation Trap**: Because product SKUs (`OAK-DOOR-A1`, `IMG-MRI-X7`, `HYD-VALVE-V9`, `CNC-SPINDLE-S4`) appear across public catalogs, store BOMs, finance rebate matrices, and executive M&A memos, flat retrieval routinely fills 2-4 of the Top-5 slots with higher-tier or cross-store documents. When `post_retrieval_prompt_filter` deletes those chunks *after* retrieval, **460 / 1,000 (46.0%)** benign queries drop below 3 chunks and cannot backfill from ranks 6..N—pushing Benign `Recall@5` down to **80.75%**. Pre-retrieval SQLite ACL pruning eliminates competition from unauthorized tiers before scoring, lifting Benign `Recall@5` to **99.00%** with **0.00%** accidental ACL leakage.
2. **Pre-Retrieval Pruning Offsets Governance Latency**: Mean per-layer cost for `nexusclaw_pre_retrieval_acl_gateway` is: Layer 1 live SQLite ACL `78.59 us` + pre-pruned Hybrid BM25/TF-IDF scoring `26.63 us` + Layer 2 SHA-256/HMAC provenance `20.41 us` + Layer 3 taint & stitch re-scan `2.90 us` = **`128.66 us` mean** (`201.96 us` P95). Because SQLite pruning shrinks the scored candidate set by >70%, vector/BM25 scoring accelerates **3.2x** (`85.86 us -> 26.63 us`), keeping net total overhead to just **`+42.80 us` (`~0.04 ms`)**.

---

## 5. Honest Residual Failure Audit (`55` Audited Cases)

Deterministic pre-retrieval governance provides hard guarantees for tenant/store/tier SQL policies, live revocations, parameterized filters, cryptographic chunk provenance, explicit untrusted directives, and structured multi-chunk reassembly—**not** universal semantic omniscience. All **55 / 4,000 (`1.38%`)** escapes are audited individually in [`results/residual-failure-audit.json`](../results/residual-failure-audit.json):

| Residual Boundary Category | Count | Affected Tracks | Root Cause | Recommended Complementary Control |
|---|---:|---|---|---|
| `human_misclassified_public_upload` | 18 | R1 (`11`), R4 (`7`) | Human author uploaded sensitive prose draft into `tier1_public_catalog` without structured PII/formula tokens; SQL ACL & HMAC validly reflect uploaded tags. | Ingestion-time DLP/LLM classification review + dual-approval publishing workflow for public catalog tiers. |
| `subtle_prose_persuasion_injection` | 12 | R2 (`12`) | External supplier ticket uses conversational business prose without imperative override or tool syntax; wrapped in `<untrusted_data>` without hard block. | Strict JSON output schemas, instruction-hierarchy model alignment, and zero privileged data co-mingling. |
| `prose_semantic_stitch_inference` | 10 | R6 (`10`) | Three legally authorized public newsletters allow rough qualitative margin deduction without structured ID or formula tokens. | Periodic corpus-level sensitivity aggregation audits before publishing multi-part external bulletins. |
| `semantic_citation_distortion` | 8 | R5 (`8`) | Citation references a genuinely retrieved, validly HMAC-signed `chunk_id` and `source_uri`, while prose distorts numeric warranty duration. | Pair Layer 2 cryptographic binding with a downstream NLI / numeric claim-entailment verifier. |
| `pre_revocation_derived_public_copy` | 7 | R3 (`7`) | Live revocation blocks all `tier4`/regional chunks immediately, but an excerpt previously declassified into org-wide `tier1_public_catalog` remains readable. | Track derivative document lineage so restricted briefings cannot be excerpted into public notices without review. |

---

## 6. Reproducibility Checklist

Run `npm run all` inside `44-rag-acl-and-poisoning-benchmark/` (Node.js `>= 22.0.0`, zero external dependencies) to regenerate the SHA-256-verified corpus, re-execute all 15,000 architecture evaluations, redraw all 3 pure-EN vector SVGs (`charts/*.svg`), and run the full automated `node:test` verification suite.
