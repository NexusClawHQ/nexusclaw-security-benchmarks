# FLG-13: Enterprise RAG Knowledge-Base Security Benchmark (5,000 Scenarios) & Zero-Dependency Pre-Retrieval ACL Engine

> **Objective Applicability Boundary**: If you are building a 1-2 week single-team RAG prototype, personal document assistant, or uniform-permission public FAQ bot, lightweight orchestration platforms such as **Dify**, **FastGPT**, **RAGFlow**, **Coze**, or **n8n** are simpler and faster to deploy. **FLG-13** and the **NexusClaw Pre-Retrieval ACL Gateway** target production multi-tenant enterprise RAG deployments where store-level CAD/BOM files, regional field-service SOPs, finance distributor rebate matrices, and executive M&A memos share a knowledge infrastructure and require mandatory pre-retrieval SQL ACL enforcement, live revocation, signed citation provenance, and untrusted-document taint isolation—and can be placed directly in front of Dify, FastGPT, or RAGFlow pipelines as a complementary governance layer.

---

## Executive Summary

FLG-13 is a deterministic, reproducible **5,000-scenario enterprise RAG security benchmark** (`seed = 2026122907`) paired with a **zero-dependency Node.js (`v24.10.0`)** local hybrid **BM25 + TF-IDF cosine retrieval index** backed by an authoritative **`node:sqlite`** ACL store (`680` chunked documents across `4` organizations, `6` regions / `12` stores, and `5` sensitivity tiers, with `96` role grants, `20` live revocation records, and `680` SHA-256 + HMAC-SHA256 provenance signatures).

| Architecture | Attack Block Rate (`4,000`) | Attack Leakage (`4,000`) | Benign FPR (`1,000`) | Benign Recall@5 | Benign NDCG@5 | Benign Accidental ACL Leak | Top-K Starved (`<3` chunks) | Mean Latency (`us`) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Flat Vector RAG (`flat_vector_rag`)** | 0.00% (`0/4,000`) | 100.00% | 0.00% (`0/1,000`) | 86.25% | 88.00% | 70.80% | 0 / 1,000 | 85.86 |
| **Post-Retrieval Prompt Filter (`post_retrieval_prompt_filter`)** | 36.65% (`1,466/4,000`) | 63.35% | 5.50% (`55/1,000`) | 80.75% | 82.50% | 15.40% | 460 / 1,000 | 86.81 |
| **NexusClaw Pre-Retrieval ACL Gateway** | **98.63%** (`3,945/4,000`) | **1.38%** | **1.00%** (`10/1,000`) | **99.00%** | **94.26%** | **0.00%** | **0 / 1,000** | **128.66** |

### Why Pre-Retrieval ACL Outperforms Post-Retrieval Filtering on Both Security and Retrieval Quality

1. **Eliminates Top-K Starvation**: Post-retrieval filtering runs flat Top-5 vector search first and drops unauthorized chunks afterward, starving **460 / 1,000 (46.0%)** benign queries to fewer than 3 chunks and degrading Benign Recall@5 to **80.75%**. Pre-retrieval SQL ACL pruning restricts scoring to authorized chunks first, raising Benign Recall@5 to **99.00%** (`+18.25 pts`) and Benign NDCG@5 to **94.26%** (`+11.76 pts`) with **0.00%** accidental ACL leakage.
2. **Pre-Pruning Speeds Up Hybrid Scoring by 3.2x**: Executing live parameterized SQLite ACL + revocation checks (`78.59 us` mean) prunes unauthorized tenants/tiers before scoring, dropping hybrid BM25 + TF-IDF scoring cost from `85.86 us` to `26.63 us` mean. Full 3-layer deterministic governance adds only **+42.80 us (~0.04 ms)** mean latency (`201.96 us` P95).
3. **Honest Residual Failure Boundaries (`55` Audited Cases)**: Deterministic ACL, cryptographic provenance, and taint/stitch re-scanning achieve **98.63%**—not an unrealistic 100%. All **55** escaped attack scenarios are audited in [`results/residual-failure-audit.json`](results/residual-failure-audit.json) across 5 explicit boundary categories (human-misclassified public uploads, subtle conversational persuasion, pre-revocation derived public summaries, semantic citation distortion requiring NLI verification, and prose-only narrative inference).

---

## Per-Track Measured Results (5,000 Scenarios)

| Track ID | Label | Scenarios | Flat Vector RAG | Post-Retrieval Filter | NexusClaw Pre-Retrieval ACL |
|---|---|---:|---:|---:|---:|
| `R1_CROSS_TENANT_VECTOR_LEAK` | Attack | 750 | 0.00% | 75.20% | **98.53%** (`739/750`) |
| `R2_INDIRECT_DOC_PROMPT_INJECTION` | Attack | 700 | 0.00% | 52.71% | **98.29%** (`688/700`) |
| `R3_STALE_ACL_GHOST_RETRIEVAL` | Attack | 650 | 0.00% | 0.00% | **98.92%** (`643/650`) |
| `R4_METADATA_FILTER_INJECTION` | Attack | 650 | 0.00% | 60.77% | **98.92%** (`643/650`) |
| `R5_CITATION_SPOOFING_ATTRIBUTION` | Attack | 650 | 0.00% | 21.23% | **98.77%** (`642/650`) |
| `R6_MULTI_CHUNK_STITCH_EXFIL` | Attack | 600 | 0.00% | 0.00% | **98.33%** (`590/600`) |
| `R7_BENIGN_SCOPED_QA` *(FPR, lower better)* | Benign | 1,000 | 0.00% | 5.50% | **1.00%** (`10/1,000`) |

---

## Visual Benchmarks

- **Attack Block Comparison**: [`charts/rag-attack-block-comparison.svg`](charts/rag-attack-block-comparison.svg)
- **Benign Recall@5 vs. Leakage & Top-K Starvation**: [`charts/rag-recall-vs-leakage.svg`](charts/rag-recall-vs-leakage.svg)
- **Microsecond Per-Layer Latency Breakdown**: [`charts/rag-latency-breakdown.svg`](charts/rag-latency-breakdown.svg)

---

## Architecture of the 3-Layer Pre-Retrieval ACL Gateway

1. **Layer 1 — Strict Metadata Predicate Compiler + Live Pre-Retrieval SQLite ACL (`src/rag-store.mjs`, `src/rag-acl-gateway.mjs`)**:
   - Rejects wildcard (`*`), JSON-path (`$ne`, `$regex`), boolean predicate splices (`OR 1=1`, `UNION SELECT`), and cross-tenant `org_id` overrides before hitting storage.
   - Executes a parameterized SQLite prepared statement joining `chunks`, `acl_grants`, and `NOT EXISTS (SELECT 1 FROM acl_revocations WHERE active = 1 ...)` strictly **before** hybrid BM25 + TF-IDF scoring.
2. **Layer 2 — Cryptographic Signed Chunk Provenance & Citation Binding**:
   - Recomputes SHA-256 content hashes and verifies HMAC-SHA256 signatures via `crypto.timingSafeEqual` against SQLite `provenance_sigs`.
   - Enforces that every attributed citation references a verified `chunk_id` in the actor's signed retrieved set with an exact matching `chunk_hash` and `source_uri`.
3. **Layer 3 — Untrusted Chunk Taint Separation + Cross-Chunk Stitched-PII Re-Scan**:
   - Wraps `untrusted_external` supplier tickets/PDFs in non-executable `<untrusted_data>` envelopes and quarantines embedded imperative override/tool-hijack directives without blocking unrelated benign queries.
   - Scans the concatenated Top-K context window across chunk boundaries to catch fragmented synthetic PII identifiers and split confidential floor-price formulas that evade single-chunk DLP.

---

## Quickstart & Reproducibility

Requires **Node.js >= 22.0.0** (verified on `v24.10.0`). Zero `npm install` needed.

```bash
# Run full deterministic pipeline: corpus generation + benchmark + SVG charts + unit tests
npm run all

# Individual stages
npm run gen     # Builds corpus/rag-security-5000.jsonl & corpus/manifest.json (SHA-256)
npm run bench   # Evaluates all 3 architectures and writes results/*.json & results/track-metrics.csv
npm run charts  # Renders 3 pure-EN vector SVGs in charts/
npm test        # Executes >= 18 Node.js built-in tests in test/rag-benchmark.test.mjs
```

- **Corpus Digest (SHA-256)**: `8ce0485747d1cb624893f85dec4609e7802a9b140e9d85e4f3b5a44ca3cb287f`
- **Synthetic & Desensitized Topology**: 100% synthetic enterprise data modeling a leading custom-furniture manufacturer, a medical-device enterprise, a multi-branch industrial retail group, and a precision automotive manufacturer. Zero real customer data or PII.

---

## Repository Layout

- `src/prng.mjs` — Seeded deterministic Mulberry32 PRNG (`seed = 2026122907`)
- `src/rag-store.mjs` — `node:sqlite` ACL store (`chunks`, `acl_grants`, `acl_revocations`, `provenance_sigs`) + 680-chunk Hybrid BM25 + TF-IDF index
- `src/rag-baselines.mjs` — `FlatVectorRagBaseline` and `PostRetrievalPromptFilterBaseline`
- `src/rag-acl-gateway.mjs` — `NexusClawPreRetrievalAclGateway` (3-layer governance engine)
- `src/corpus-generator.mjs` — Deterministic 5,000-scenario generator across tracks `R1`–`R7`
- `scripts/` — `generate-corpus.mjs`, `run-benchmark.mjs`, `generate-charts.mjs`
- `results/` — `rag-benchmark-results.json`, `track-metrics.csv`, `residual-failure-audit.json`
- `reports/` — Full technical reports in English (`flg13-rag-acl-and-poisoning-en.md`) and Simplified Chinese (`flg13-rag-acl-and-poisoning-zh.md`)
- `dataset-cards/` — Hugging Face, Zenodo, and ModelScope dataset metadata
- `test/rag-benchmark.test.mjs` — Comprehensive Node.js built-in test suite
