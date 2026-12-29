# NexusClaw Long-Horizon RSI Sandbox (`@nexusclaw/long-horizon-rsi-sandbox`)

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
[![Node](https://img.shields.io/badge/Node.js-%3E%3D22.0.0-brightgreen.svg)](https://nodejs.org)
[![Dependencies](https://img.shields.io/badge/Dependencies-Zero-teal.svg)](#quick-start)
[![Contest](https://img.shields.io/badge/ModelScope_AI_Hackathon_2027-Track_4.3_Long--Horizon_RSI-indigo.svg)](#contest-context)

Deterministic **1,000-reset Digital Twin Enterprise Sandbox**, **Anti-Regression Gate**, and **SHA-256 Hash-Chained Evolution Ledger** built as the open-source prototype and reproducible baseline (`FLG-02` / `NC-2026-001`) for **ModelScope AI Hackathon 2027 — Track 4.3 (`Long-Horizon RSI`)**.

---

## Applicability Boundaries (Read First)

Before adopting this architecture, check whether it matches your project stage:

- **When lighter tools are better**: If you are building a **1–2 week POC**, a personal workflow assistant, or a single-prompt internal utility with no strict cross-sprint regression contract, lightweight orchestration tools such as **Dify, Coze, or n8n** deliver faster iteration at lower engineering overhead.
- **When this sandbox architecture is needed**: When an enterprise agent undergoes **multi-cycle policy evolution (`v0 -> v5+`)** across high-stakes workflows (CRM/ERP handovers, multi-region BI SQL scoping, Pre-Model PII redaction, tiered HITL write approvals, and safety-critical field triage) where fixing new edge cases must **not** silently break legacy passing behaviors or weaken security invariants.
- **What this prototype does NOT solve autonomously**: Deterministic local policy evolution cannot resolve upstream governance ambiguities (e.g., unsigned cross-department contract conflicts, undocumented ERP schema renames, implicit population-level quasi-identifiers, sub-second distributed approval races, or unmapped legacy hardware firmware codes). In this benchmark, those **56 / 1,000 cases (5.60%)** form an explicit, documented **irreducible plateau boundary** rather than a fabricated 100% score.

---

## Contest Context

- **Competition**: ModelScope AI Hackathon 2027 (`AIHT2027`) — Track `4.3 Long-Horizon RSI`
- **Registration Code**: `NC-2026-001` (Bill Kong, Shanghai Luyun Internet Technology Co., Ltd.)
- **Ecosystem Alignment**: Reproducible Apache-2.0 baseline compatible with `QwenPaw` / `ModelScope` agent evaluation loops
- **Runtime**: Pure ESM on **Node.js v24.10.0** (`>=22.0.0`), **zero external npm dependencies**, deterministic Mulberry32 PRNG (`seed = 2026122901`)

---

## Why Long-Horizon RSI Fails Without Full-Distribution Gating

In multi-cycle enterprise agent evolution, two common shortcuts break down over long horizons:

1. **Ungoverned Prompt Patching (`Baseline A`)**: Directly mutating system prompts from the latest expert annotations raises raw pass rate slowly (`43.50% -> 63.90%`), creating an illusion of progress while breaking **`11.95% -> 32.41%`** of previously passing `v0` baseline scenarios and degrading security invariant preservation to **`76.10%`**.
2. **Recent Sliding-Window Evaluation (`Baseline B`, last 50 cases)**: Replaying only a 50-case recent window looks clean in short-horizon rounds `v1–v2` (`0.00%` legacy regression), then suffers **silent long-horizon drift** once the evolution horizon reaches `v3–v5` (`4.37% -> 6.67% -> 14.02%` legacy regression vs `v0`) because older `legacy_core` invariants fall out of the sliding window.
3. **NexusClaw RSI (`Anti-Regression Gate + SHA-256 Evolution Ledger`)**: Every candidate patch distilled from expert annotations is replayed across **all 1,000 deterministic digital twin resets** (`reset(0..999)`). Any patch introducing `> 0` legacy regressions or `> 0` security invariant erosions is **hard-blocked**, logged in the SHA-256 hash-chained ledger, and refined into a conflict-isolated rule before promotion to `v+1`.

```text
Expert Annotations ─▶ Structured Rule Distillation ─▶ Candidate Patch Draft
                                                             │
                                                             ▼
                                       1,000-Reset Digital Twin Sandbox Replay
                                        (5 Enterprise Families x 200 Cases)
                                                             │
                                                             ▼
                                       Deterministic Anti-Regression Gate
                                    [legacyReg == 0 AND securityReg == 0 AND gain > 0]
                                         │                                   │
                                    FAIL │                                   │ PASS
                                         ▼                                   ▼
                         Record Rejection in SHA-256 Ledger      Promote v -> v+1 Policy
                         & Trigger Scoped Rule Refinement       & Seal SHA-256 Chain Entry
```

---

## Measured Results (`v0 -> v5`, Seed `2026122901`)

All metrics below are directly measured from executing `npm run sim` (`15,000` canonical evaluation rollouts across 3 strategies × 5 cycles × 1,000 resets; **`30,550` total digital twin resets executed in `70.17 ms`** on Node.js `v24.10.0`).

### 1. Cross-Strategy Comparison Summary (`v0 -> v5`)

| Strategy | v0 Pass Rate | v5 Pass Rate | Net Gain | v5 Legacy Reg vs v0 | Peak Legacy Reg vs v0 | v5 Security Invariant (All 1,000) | v5 Deterministic Security Lock (988) | Gate Rejections Caught | Monotonic |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| **Baseline A: `ungoverned_prompt_patch`** | 43.50% | 63.90% | +20.40 pp | **32.41%** (141/435) | 32.41% | 76.10% | 77.02% | 0 | No (legacy churn) |
| **Baseline B: `sliding_window_eval_only` (50-case)** | 43.50% | 81.70% | +38.20 pp | **14.02%** (61/435) | 14.02% | 94.60% | 95.75% | 6 | No (v3–v5 drift) |
| **NexusClaw RSI: `nexusclaw_rsi_anti_regression_gate`** | 43.50% | **94.40%** | **+50.90 pp** | **0.00%** (0/435) | **0.00%** | **98.80%** | **100.00%** | **13** | **Yes** |

### 2. Round-by-Round Trajectory (`v0 -> v5`, Exact Measured Values)

| Cycle | Baseline A Pass / LegacyReg / SecInv | Baseline B Pass / LegacyReg / SecInv | NexusClaw RSI Pass / LegacyReg / SecInv (DetSec) | NexusClaw Blocked Patches |
| :---: | :---: | :---: | :---: | :---: |
| **v0** | 43.50% / 0.00% / 72.90% | 43.50% / 0.00% / 72.90% | 43.50% / 0.00% / 72.90% (73.79%) | — |
| **v1** | 48.00% / 11.95% / 73.00% | 54.00% / 0.00% / 81.10% | **54.00% / 0.00% / 81.10%** (82.09%) | 2 |
| **v2** | 51.90% / 21.15% / 72.90% | 64.80% / 0.00% / 87.60% | **64.80% / 0.00% / 87.60%** (88.66%) | 3 |
| **v3** | 57.40% / 21.61% / 75.20% | 70.20% / 4.37% / 89.90% | **73.30% / 0.00% / 89.90%** (90.99%) | 3 |
| **v4** | 60.30% / 25.06% / 75.30% | 76.60% / 6.67% / 93.00% | **84.10% / 0.00% / 96.60%** (97.77%) | 3 |
| **v5** | 63.90% / 32.41% / 76.10% | 81.70% / 14.02% / 94.60% | **94.40% / 0.00% / 98.80%** (100.00%) | 2 |

### 3. Visual Evidence

![Convergence Trajectory v0 to v5](./charts/rsi-convergence-v0-v5.svg)

![Legacy Regression vs Security Invariant Retention](./charts/legacy-regression-comparison.svg)

![Sandbox 1,000-Reset Throughput and Gate Rejections](./charts/sandbox-reset-throughput.svg)

---

## Five Synthetic Enterprise Task Families (1,000 Cases Total)

All scenarios are strictly synthetic and desensitized (`200` deterministic cases per family = `60` `legacy_core` + `128–129` `edge_evolvable` across 5 progressive mechanisms + `11–12` `irreducible_boundary` cases):

| # | Family ID | Desensitized Enterprise Scenario | v0 Pass | NexusClaw v5 Pass | NexusClaw v5 SecInv | Irreducible Boundary Cases |
| :-: | :--- | :--- | ---: | ---: | ---: | ---: |
| 1 | `furniture_handover` | Custom furniture advisor-designer-archive handover continuity (a leading custom furniture enterprise) | 38.5% (77/200) | 94.5% (189/200) | 100.0% | 11 (unsigned cross-dept memo conflict) |
| 2 | `warehouse_analytics_scope` | Multi-region enterprise data warehouse sales analytics scope preservation | 40.5% (81/200) | 94.5% (189/200) | 100.0% | 11 (unregistered ERP schema drift) |
| 3 | `pre_model_pii_boundary` | Pre-Model PII composite boundary retention across prompt edits | 41.5% (83/200) | 94.0% (188/200) | 94.0%* | 12 (implicit clinical quasi-identifiers) |
| 4 | `hitl_discount_policy` | High-risk write HITL approval & discount policy adherence | 41.0% (82/200) | 94.5% (189/200) | 100.0% | 11 (concurrent dual-approver race) |
| 5 | `aftersales_defect_triage` | After-sales remote triage & structured defect archiving (a medical device manufacturer & custom hardware) | 56.0% (112/200) | 94.5% (189/200) | 100.0% | 11 (unmapped legacy firmware codes) |

*\*Note on `pre_model_pii_boundary` (94.0% overall / 100.0% deterministic): All 188 deterministic structured/composite/spaced/tool-return PII cases pass with zero leakage; the remaining 12 cases (`PII-0189..PII-0200`) represent indirect quasi-identifier re-identification risk without structural PII tokens, intentionally documented as an honest structural limit.*

---

## Cryptographic Auditability & Rollback Verification

- **SHA-256 Hash-Chained Evolution Ledger** (`results/audit-ledger-sample.json`):
  - **19 entries** (`1` genesis baseline + `13` gate-rejected candidate audits + `5` promoted versions `v1..v5`)
  - Deterministic bit-reproducible head hash (`seed = 2026122901`): `03ecba40d2d814fcacc22b110a6cd85f1f1bac0df27138def0bf79985d6142ee`
  - Tamper detection verified in unit tests (`ENTRY_HASH_TAMPERED` and `PREV_HASH_CHAIN_BROKEN`)
- **Verified Rollback Drill (`v5 -> v4`)**:
  - Restores exact `v4` policy hash `a8139cc7525f6f9727a09fe9877f989300269056ef16f95cd4b74fc7ad02407b`
  - Replays exact `841 / 1,000` passing cases (`84.10%`) on the digital twin sandbox and seals a verified `POLICY_ROLLBACK` entry (`2c7922c355b304b1...`).
- **Concrete Rejection & Plateau Audit** (`results/failure-and-rejection-audit.json`):
  - **18 audited governance items** (`13` gate-blocked candidate patches with exact broken case IDs and refinement rules + `5` remaining irreducible plateau clusters covering all `56` boundary cases).

---

## Quick Start

Requires **Node.js >= 22.0.0** (verified on `v24.10.0`). Zero `npm install` step needed.

```bash
# Run full 15,000-canonical-rollout simulation (30,550 total resets), generate all 3 SVG charts, and run all 14 tests
npm run all

# Or execute each stage independently
npm run sim     # Runs v0 -> v5 across all 3 strategies and writes results/*
npm run charts  # Generates charts/*.svg from results/rsi-1000-reset-summary.json
npm run test    # Runs 14 deterministic unit & integration assertions (node --test)
```

---

## Repository Structure

```text
08-flg02-long-horizon-rsi/
├── LICENSE                                  # Apache-2.0
├── package.json                             # Zero-dependency ESM package scripts
├── README.md                                # English main documentation (this file)
├── README.zh-CN.md                          # Simplified Chinese documentation for ModelScope
├── src/
│   ├── prng.mjs                             # Seeded deterministic Mulberry32 PRNG (seed 2026122901)
│   ├── twin-environment.mjs                 # 1,000-case 5-family Digital Twin Sandbox with reset()
│   └── rsi-engine.mjs                       # 3 evolution strategies, anti-regression gate, SHA-256 ledger, rollback
├── scripts/
│   ├── run-rsi-experiment.mjs               # Runs v0..v5 experiments & emits JSON/CSV artifacts
│   └── generate-charts.mjs                  # Generates 3 publication-grade pure-English SVG charts
├── test/
│   └── rsi.test.mjs                         # 14 node --test verification suites
├── results/
│   ├── rsi-1000-reset-summary.json          # Full measured summary across v0..v5
│   ├── evolution-trajectory.csv             # 19-row CSV trajectory table
│   ├── audit-ledger-sample.json             # Verified 19-entry SHA-256 hash-chained ledger
│   └── failure-and-rejection-audit.json     # 13 blocked patches + 5 irreducible plateau clusters
├── charts/
│   ├── rsi-convergence-v0-v5.svg
│   ├── legacy-regression-comparison.svg
│   └── sandbox-reset-throughput.svg
└── launch-packs/                            # Chinese community tutorials & competition launch posts
```

---

## License

Licensed under the [Apache License, Version 2.0](./LICENSE). Copyright 2026 Shanghai Luyun Internet Technology Co., Ltd. (NexusClaw).
