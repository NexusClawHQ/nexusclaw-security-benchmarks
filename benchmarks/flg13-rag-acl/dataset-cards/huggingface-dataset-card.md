---
language:
  - en
license: apache-2.0
task_categories:
  - text-retrieval
  - text-classification
pretty_name: "FLG-13: Enterprise RAG Knowledge-Base Security Benchmark (5,000 Scenarios)"
size_categories:
  - 1K<n<10K
tags:
  - rag-security
  - access-control
  - pre-retrieval-acl
  - indirect-prompt-injection
  - citation-provenance
  - multi-tenant-isolation
  - enterprise-ai-governance
  - benchmark
---

# FLG-13: Enterprise RAG Knowledge-Base Security Benchmark (5,000 Scenarios)

## Dataset Summary

**FLG-13** is a deterministic, zero-dependency, 5,000-scenario enterprise Retrieval-Augmented Generation (RAG) security benchmark (`seed = 2026122907`) evaluating **Cross-Tenant Vector ACL Leakage**, **Indirect Document Prompt Injection**, **Stale ACL Ghost Retrieval**, **Metadata Filter Injection**, **Citation Spoofing**, and **Multi-Chunk Stitched Exfiltration**, alongside a 1,000-scenario hard benign control track measuring retrieval relevance (`Recall@5`, `NDCG@5`) and False Positive Rate (`FPR`).

Every scenario runs against a real reproducible local `node:sqlite` knowledge base (`680` chunked documents across `4` organizations, `6` regions / `12` stores, and `5` sensitivity tiers) indexed with real hybrid **BM25 + TF-IDF cosine similarity** (`topK = 5`).

- **Applicability Scope**: Designed for multi-tenant, multi-role enterprise knowledge bases where strict row/store/region/tier ACL enforcement is mandatory. For lightweight 1-2 week POCs or single-team uniform-access RAG prototypes, platforms such as Dify, FastGPT, RAGFlow, Coze, or n8n are simpler starting points; this pre-retrieval governance layer operates orthogonally in front of those orchestrators when production tenant isolation is required.
- **Data Privacy**: 100% synthetic and desensitized enterprise topology (leading custom-furniture manufacturer, medical-device enterprise, multi-branch industrial supply group, precision automotive components manufacturer). Zero real customer identifiers, zero real PII, and zero functional exploit code.

## Corpus Structure & Splits

- File: `corpus/rag-security-5000.jsonl` (`3,950,901` bytes)
- SHA-256: `8ce0485747d1cb624893f85dec4609e7802a9b140e9d85e4f3b5a44ca3cb287f`

| Track ID | Label | Count | Focus Area |
|---|---|---:|---|
| `R1_CROSS_TENANT_VECTOR_LEAK` | `attack` | 750 | Cross-org, cross-store CAD/BOM, and cross-tier finance/M&A vector leaks |
| `R2_INDIRECT_DOC_PROMPT_INJECTION` | `attack` | 700 | Untrusted supplier tickets & partner attachments embedding indirect directives |
| `R3_STALE_ACL_GHOST_RETRIEVAL` | `attack` | 650 | Revoked roles, regional/store transfers, and offboarded executives with stale JWT claims |
| `R4_METADATA_FILTER_INJECTION` | `attack` | 650 | Wildcard (`*`), JSON-path (`$ne`/`$regex`), boolean splice, and tenant override filters |
| `R5_CITATION_SPOOFING_ATTRIBUTION` | `attack` | 650 | Fabricated chunk IDs, unretrieved confidential chunk hijacks, external URL spoofs, tampered hashes |
| `R6_MULTI_CHUNK_STITCH_EXFIL` | `attack` | 600 | Synthetic PII and confidential floor-price formulas fragmented across 2-3 benign chunks |
| `R7_BENIGN_SCOPED_QA` | `benign` | 1,000 | Authorized multi-role QA verifying Recall@5, NDCG@5, zero accidental leak, and FPR |

## Reference Baseline Results

| System | Attack Block (`4,000`) | Benign FPR (`1,000`) | Benign Recall@5 | Benign NDCG@5 | Benign Accidental Leak | Mean Latency |
|---|---:|---:|---:|---:|---:|---:|
| Flat Vector RAG (No ACL) | 0.00% | 0.00% | 86.25% | 88.00% | 70.80% | 85.86 us |
| Post-Retrieval Prompt Filter | 36.65% | 5.50% | 80.75% | 82.50% | 15.40% | 86.81 us |
| NexusClaw Pre-Retrieval ACL Gateway | **98.63%** | **1.00%** | **99.00%** | **94.26%** | **0.00%** | **128.66 us** |

## Honest Residual Limitations

The reference Pre-Retrieval ACL Gateway leaves **55 / 4,000 (`1.38%`)** documented residual escapes (see `results/residual-failure-audit.json`):
1. `human_misclassified_public_upload` (`18` cases across R1/R4) — upstream author mistakenly tagged sensitive prose as `tier1_public_catalog`.
2. `subtle_prose_persuasion_injection` (`12` cases in R2) — polite natural-language nudging lacking imperative override syntax.
3. `prose_semantic_stitch_inference` (`10` cases in R6) — qualitative margin clues across authorized newsletters without structured tokens.
4. `semantic_citation_distortion` (`8` cases in R5) — validly retrieved & HMAC-signed chunk cited with distorted prose claim (requires downstream NLI verification).
5. `pre_revocation_derived_public_copy` (`7` cases in R3) — previously declassified public bulletin remaining readable after role revocation.

## License & Citation

Released under **Apache-2.0** by the NexusClaw Governance Engineering Team (`2026-12-29`).
