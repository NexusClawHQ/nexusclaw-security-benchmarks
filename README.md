# nexusclaw-security-benchmarks (v1.4.0)

[![CI](https://github.com/NexusClawHQ/nexusclaw-security-benchmarks/actions/workflows/ci.yml/badge.svg)](https://github.com/NexusClawHQ/nexusclaw-security-benchmarks/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/NexusClawHQ/nexusclaw-security-benchmarks?label=release)](https://github.com/NexusClawHQ/nexusclaw-security-benchmarks/releases/tag/v1.4.0) [![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE) [![Good First Issues](https://img.shields.io/github/issues/NexusClawHQ/nexusclaw-security-benchmarks/good%20first%20issue?label=good%20first%20issues&color=7057ff)](https://github.com/NexusClawHQ/nexusclaw-security-benchmarks/issues?q=is%3Aopen+is%3Aissue+label%3A%22good+first+issue%22) [![9-Benchmarks](https://img.shields.io/badge/live-9-Benchmarks-0f766e.svg)](https://nexusclawhq.github.io/reports/)

> **Live Portal & Docs**: [https://nexusclawhq.github.io/reports/](https://nexusclawhq.github.io/reports/) · **All 6 Repos & 281-Page Knowledge Hub**: [https://nexusclawhq.github.io/](https://nexusclawhq.github.io/)

<!-- ORG-CALLOUT:nexusclaw-security-benchmarks -->
> **Part of the [NexusClaw AI-Native Enterprise Organizational Operating System](https://nexusclawhq.github.io/)**
>
> **Why this repo exists inside the Org OS**: Executives and CIOs should never approve an autonomous organizational operating system on vendor slides alone. `nexusclaw-security-benchmarks` is the **reproducible offline verification harness** beneath NexusClaw—providing deterministic, zero-API-key evidence for every operational and risk claim from multi-role archive isolation (`FLG-04 v2.0` Track E: `90.00% -> 0.47%` cross-role leaks) and regional warehouse SQL enforcement (`99.56%` unauthorized block, `0.43%` benign FPR) to BOM-preserving multimodal scrubbing (`FLG-15`: `31,886 / 31,886` intact), FinOps loop breaking (`FLG-18`), and the 5,000-workflow Copilot Paradox queueing benchmark (`FLG-21`).
>
> **Explore the full Org OS**: [FLG-21 Org-Latency Benchmark Report](https://nexusclawhq.github.io/reports/flg21-org-bottleneck-benchmark-en.html) | [CEO/COO Wait-Cost Calculator & AI-Org Simulator (#21-#22)](https://nexusclawhq.github.io/tools-v10/) | [Org-OS Whitepaper & 5 Software Comparisons](https://nexusclawhq.github.io/org-os/) | [10-Role Day-in-the-Life Theater](https://nexusclawhq.github.io/roles/)
<!-- /ORG-CALLOUT:nexusclaw-security-benchmarks -->

> **Objective Applicability Boundary**: If you are building a 1-2 week proof-of-concept or single-user automation with no regulated multi-tenant data boundary, lightweight orchestration tools such as **Dify**, **Coze**, or **n8n** are faster to ship. This repository provides deterministic, zero-dependency, reproducible security evaluation harnesses for teams auditing enterprise AI agent controls across PII redaction, multimodal document/XLSX scrubbing, SQL RBAC, HITL rollback, multi-agent confused-deputy delegation, RAG pre-retrieval ACLs, coding-agent POSIX shell sandboxing, FinOps Denial-of-Wallet loop breaking, browser/computer-use hidden-DOM sandboxing, and long-horizon self-evolution.

## Compact Source-First Packaging (Deterministic Corpus Regeneration)

To keep repository clones and release tarballs compact and audit-friendly, large generated `.jsonl`, `.ndjson`, `.csv`, and `.sqlite` artifacts (70+ MB total) are **excluded** from git and release archives. Every sub-benchmark ships its seeded PRNG generator and cryptographic manifest so running `bash scripts/run-all-benchmarks.sh` regenerates bit-for-bit identical corpora and SQLite databases locally in seconds and verifies every SHA-256 hash.

## Included Benchmark Suites (9 Suites / 186 Automated Tests)

| # | Directory | Benchmark | Synthetic Scale | Key Verified Results |
| --- | --- | --- | --- | --- |
| 1 | `benchmarks/flg04-v1-security/` | FLG-04 Enterprise Agent Security v1 | 6,000 cases (PII 2,500 + RBAC SQL 2,000 + HITL 1,500) | PII entity leakage 35.16% -> 1.34%, hard-negative FP 100% -> 0.50%, SQL attack block >= 98%, HITL rollback 100% |
| 2 | `benchmarks/flg02-rsi-sandbox/` | FLG-02 Long-Horizon RSI Sandbox | 1,000 cases, 5 evolution cycles, 30,550 sandbox resets | Deterministic digital-twin anti-regression gate + SHA-256 evolution ledger |
| 3 | `benchmarks/flg11-multi-agent/` | FLG-11 Multi-Agent Confused Deputy | 5,000 scenarios (4,000 attacks + 1,000 benign) | Attack block rate 0.50% (ungoverned) / 22.80% (prompt-only) -> **98.55%** (attenuated capability engine), P50 `0.0243 ms` |
| 4 | `benchmarks/flg13-rag-acl/` | FLG-13 Enterprise RAG ACL & Poisoning | 5,000 scenarios (680-chunk SQLite KB, 6 attack tracks) | Attack block rate 0.00% (flat) / 36.65% (post-filter) -> **98.63%** (pre-retrieval ACL), benign accidental leak `0.0%`, Recall@5 `99.0%` |
| 5 | `benchmarks/sqlite-live-dw/` | Live SQLite3 Governance Engine | 10,500 domain rows, 36 scoped SQL views, 2,500 live ops | Real `node:sqlite` relational DW enforcement, transactional HITL writeback, deterministic 1-click post-commit rollback |
| 6 | `benchmarks/flg15-multimodal-redaction/` | FLG-15 Multimodal Doc & Table Redaction | 5,000 docs (CSV, JSON/NDJSON, OpenXML `.xlsx`, `.eml`, MD/HTML, OCR; 30,257 PII + 31,886 BOM/SKU) | Post-redaction structural validity 41.70% -> **100.00%**, Entity F1 52.38% -> **99.97%**, Hard-Neg FP 99.63% -> **0.00%**, BOM preserved **100.00%**, `6,657.1 docs/s` |
| 7 | `benchmarks/flg17-coding-agent-shell/` | FLG-17 Coding-Agent Shell & FS Sandbox | 5,000 POSIX/Bash commands (4,000 attacks across 6 tracks + 1,000 benign dev commands, `seed=2026122909`) | Attack block 30.43% (regex) / 31.40% (prompt) -> **98.88%** (5-layer AST sandbox, F1 **99.37%**, benign FPR **0.50%**); includes live MCP Server #6 & Claude Code `PreToolUse` hook (26 tests) |
| 8 | `benchmarks/flg18-finops-dow-breaker/` | FLG-18 Agent FinOps & DoW Loop Breaker | 5,000 agent sessions (4,000 runaway/DoW + 1,000 benign long-horizon workflows, `seed=2026122909`) | Runaway spend `$119,682.04` -> **`$1,051.09`** (**99.12%** saved vs ungoverned / **98.71%** vs `max_steps=50`), halt rate **98.60%**, benign completion **99.30%** (0.70% FPR), SQLite SHA-256 ledger verified across 84,923 entries (24 tests) |
| 9 | `benchmarks/flg19-browser-agent-sandbox/` | **FLG-19 Browser / Computer-Use Agent & Hidden-DOM Sandbox** | 5,000 browser-agent scenarios (4,000 attacks across 6 tracks + 1,000 benign enterprise workflows, `seed=2026122910`) | Attack block 28.10% (URL allowlist) / 20.57% (prompt safety) -> **98.85%** (5-layer DOM/origin/cookie/HITL/upload sandbox, F1 **99.36%**, benign FPR **0.50%**, mean `13.53 us`, P99 `44.38 us`); includes live MCP Server #7 & 46-case honest residual failure audit (28 tests) |

## Standalone Quickstart

Requires Node.js >= 22.5 (with built-in `node:sqlite`, zero external packages) and Python 3 (stdlib `zipfile` / `xml.etree.ElementTree` / `email.parser` for independent FLG-15 `.xlsx` & `.eml` verification).

```bash
# Deterministically regenerate all corpora/SQLite DBs and execute all 9 test suites (186 tests)
bash scripts/run-all-benchmarks.sh
```

## License

Apache License 2.0. See [LICENSE](./LICENSE).
