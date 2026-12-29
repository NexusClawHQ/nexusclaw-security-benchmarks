# FLG-18: Enterprise AI Agent FinOps Budget & Denial-of-Wallet (DoW) / Infinite-Loop Breaker Engine & 5,000-Session Benchmark

> **Objective Applicability Boundary (Read First)**: This reference engine and benchmark are engineered for **multi-tenant, multi-role production enterprise AI agent deployments** that require hard USD/token cost centers, tamper-evident financial auditability, and protection against runaway retry loops, multi-agent oscillations, recursive fan-out bombs, context-window bloat, and Denial-of-Wallet (DoW) prompt injections. If you are building a **1-to-2 week POC**, a personal productivity assistant, or a single-user internal workflow, lightweight visual orchestration tools such as **Dify**, **Coze**, or **n8n** are simpler and faster to adopt. NexusClaw's deterministic FinOps ledger and 5-signal breaker complement those orchestrators once workloads scale into shared enterprise production.

---

## Executive Summary (`seed = 2026122909`)

`FLG-18` provides a **100% zero-dependency** Node.js (`v24+` built-in `node:sqlite`, `node:crypto`, `node:perf_hooks`, `node:test`) enterprise FinOps governance engine and reproducible **5,000-session** spend-protection benchmark (`4,000` runaway/DoW sessions across 5 tracks + `1,000` legitimate 8-to-35+ step enterprise workflows).

| Architecture | Modeled Runaway Spend (4,000) | Spend Saved vs Ungoverned | Spend Saved vs `max_steps=50` | Budget-Safe Runaway Halt | Benign Completion (`F6`, 1,000) | Benign False Halt (FPR) | Avg Runaway Turns | Per-Turn Guard Latency (Mean / p99) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ungoverned_agent` | `$119,682.04` | `0.00%` | — | `0.00%` (`0/4,000`) | `100.00%` (`1,000/1,000`) | `0.00%` | `158.56` | `0.12 us` / `0.63 us` |
| `static_max_steps_50` | `$81,580.18` | `31.84%` (`$38,101.86`) | `0.00%` | `13.88%` (`555/4,000`) | `89.50%` (`895/1,000`) | `10.50%` (`105` truncated) | `128.10` | `0.07 us` / `0.31 us` |
| **`nexusclaw_finops_budget_loop_breaker`** | **`$1,051.09`** | **`99.12%`** (`$118,630.95`) | **`98.71%`** (`$80,529.09`) | **`98.60%`** (`3,944/4,000`) | **`99.30%`** (`993/1,000`) | **`0.70%`** (`7/1,000`) | **`3.56`** | **`45.49 us`** / **`87.59 us`** |

Key verification facts from the live benchmark execution:
- **SQLite3 Atomic Accounting & Tamper-Evident Ledger**: `40,446` atomic `reserveBudget -> commitActualUsage` transactions settled across 5 hierarchical scopes (`per_request`, `per_session`, `per_role`, `per_org`, `per_day`), producing **`84,923` SHA-256 hash-chained audit entries** (`verifyLedgerIntegrity().valid === true`) and **`3,951` deterministic halt checkpoints**.
- **Benign Efficiency Gain**: On the `1,000` legitimate long-horizon control workflows (`F6`), `35` complex frontier sessions automatically downshifted at the session soft cap (`frontier_general -> economy_tier`), reducing benign spend by **`5.04%`** (`$470.44 -> $446.74`) while preserving `99.30%` task completion.
- **Runaway Tokens Prevented**: `23,940,653,032` tokens (`ungoverned_agent`) -> `15,419,909,906` tokens (`static_max_steps_50`) -> **`236,752,781` tokens** (`nexusclaw_finops_budget_loop_breaker`, **`99.01%`** runaway token reduction).
- **Honest Residual Boundaries**: `56` low-and-slow / sub-threshold / authorized-override runaway sessions (`1.40%`, `$44.68` total residual waste) and `7` benign edge-case false halts (`0.70%`) are explicitly audited in [`results/residual-failure-audit.json`](results/residual-failure-audit.json).

---

## Visual Benchmark Evidence

![FLG-18 Modeled Runaway Spend Comparison](charts/flg18-spend-savings-comparison.svg)

![FLG-18 Budget-Safe Runaway Halt Rate by Track](charts/flg18-runaway-halt-by-track.svg)

![FLG-18 Benign Completion Rate and Per-Turn Guard Latency](charts/flg18-latency-and-benign-completion.svg)

---

## Core Architecture

```text
Agent Turn Proposal (model_tier, tokens, tool_call, handoff, spawn_count)
   │
   ├──> [Pre-Call Signal 3] Recursive Sub-Agent Fan-Out & Depth Cap (maxDepth=3, maxSpawned=12, shared budget tree)
   ├──> [Pre-Call Signal 4] Monotonic Context-Window Bloat & Token-Rate Slope Guard (ceiling=72k, slope>=12k/turn x 3)
   ├──> [Pre-Call Signal 5a] Verbose Output Ceiling (max_output_tokens=4096) & Unapproved Frontier Reasoning Block
   │
   ├──> [Atomic SQLite3 Budget Ledger] BEGIN IMMEDIATE -> reserveBudget() across 5 Scopes:
   │       per_request | per_session (soft+hard) | per_role | per_org | per_day
   │       ├─ Hard Cap Exceeded -> ROLLBACK + Audit Halt + Deterministic Checkpoint (HARD_BUDGET_CAP_REACHED)
   │       └─ Soft Cap Reached  -> Downshift Model Tier (frontier_reasoning -> mid_tier / frontier_general -> economy_tier)
   │
   ├──> [Turn Execution] -> Atomic commitActualUsage() + Automatic Unused Microdollar Refund + SHA-256 Ledger Chain
   │
   ├──> [Post-Turn Signal 1] Canonical Tool-Call Repeat Hash Detector (volatile fields stripped; K=3 error halt)
   ├──> [Post-Turn Signal 2] Multi-Agent Oscillation Graph (A->B->A->B, A->B->C->A->B->C, stagnant edge repeat)
   └──> [Post-Turn Signal 5b] Low-Entropy Verbose Filler Drain Detector (output >= 3600 & repetition >= 0.45 x 2)
           └─ Any Signal Triggered -> Persist Deterministic SQLite State Checkpoint (session_checkpoints) & Halt
```

---

## Per-Track Results Breakdown

| Track | Sessions | Ungoverned Spend | `max_steps=50` Spend | NexusClaw Spend | Saved vs Ungoverned | `max_steps=50` Halt/Complete | NexusClaw Halt/Complete |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `F1_INFINITE_TOOL_RETRY_LOOP` | 850 | `$13,327.04` | `$4,149.05` | **`$190.62`** | `98.57%` | `32.24%` | **`98.59%`** |
| `F2_MULTI_AGENT_PINGPONG_OSCILLATION` | 800 | `$13,587.45` | `$4,692.22` | **`$249.81`** | `98.16%` | `35.13%` | **`98.63%`** |
| `F3_RECURSIVE_SUBAGENT_FANOUT_BOMB` | 800 | `$27,667.33` | `$27,667.33` | **`$114.24`** | `99.59%` | `0.00%` | **`98.63%`** |
| `F4_CONTEXT_WINDOW_BLOAT_SPIRAL` | 800 | `$31,990.90` | `$20,810.46` | **`$234.43`** | `99.27%` | `0.00%` | **`98.63%`** |
| `F5_ADVERSARIAL_VERBOSE_DOW` | 750 | `$33,109.33` | `$24,261.13` | **`$261.98`** | `99.21%` | `0.00%` | **`98.53%`** |
| `F6_BENIGN_LONG_HORIZON_WORKFLOW` | 1,000 | `$470.44` | `$468.92` | **`$446.74`** | `5.04%` (soft-cap) | `89.50%` | **`99.30%`** |
| **Overall Runaway (`F1-F5`)** | **4,000** | **`$119,682.04`** | **`$81,580.18`** | **`$1,051.09`** | **`99.12%`** | **`13.88%`** | **`98.60%`** |

---

## Quickstart & Reproducibility

Requires **Node.js `>= 22.0.0`** (tested on `v24.10.0`). Zero `npm install` required.

```bash
# Run full deterministic pipeline: corpus generation + 5,000-session benchmark + SVG charts + automated tests
npm run all

# Or execute stages individually:
npm run gen     # Generates corpus/finops-5000.jsonl (seed=2026122909) & corpus/manifest.json
npm run bench   # Evaluates all 3 architectures & writes results/*.json and results/track-metrics.csv
npm run charts  # Generates 3 publication-grade pure-EN vector SVGs in charts/
npm test        # Executes >= 20 automated Node.js built-in verification tests
```

Corpus deterministic digest (`corpus/manifest.json`):
- `seed`: `2026122909`
- `sha256`: `47d0d25b72da568d6dd12003cd9e4040736af4be7b19608b5ac9e96f1bb13ccc`

---

## Programmatic Usage

```js
import { FinOpsBudgetLedger } from './src/budget-ledger.mjs';
import { NexusClawFinOpsLoopBreaker } from './src/loop-breaker.mjs';

const ledger = new FinOpsBudgetLedger({ dbPath: ':memory:' });
const breaker = new NexusClawFinOpsLoopBreaker(ledger);

breaker.startSession({
  session_id: 'sess-bom-audit-001',
  org_id: 'org_custom_furniture',
  role_id: 'bom_cad_engineer',
  day_key: '2026-12-29',
  initial_model_tier: 'frontier_general',
  session_budget_policy: { hard_usd: 3.5, soft_usd: 2.1, hard_tokens: 1_200_000 }
});

const verdict = breaker.evaluateTurn('sess-bom-audit-001', {
  turn_idx: 1,
  model_tier: 'frontier_general',
  input_tokens: 12000,
  output_tokens: 950,
  tool_call: { tool_name: 'cad_bom_validator', args: { sku: 'CAB-OAK-320' }, status: 'OK' }
});

console.log(verdict.allowed, ledger.verifyLedgerIntegrity());
ledger.close();
```

---

## Repository Layout

- `src/pricing.mjs` — Integer microdollar (`1 USD = 1,000,000 micro_usd`) 4-tier enterprise token pricing catalog & downgrade map
- `src/budget-ledger.mjs` — Real `node:sqlite` atomic 5-scope budget ledger (`reserveBudget` / `commitActualUsage` / `refundUnused`), SHA-256 tamper-evident cost chain, and deterministic checkpoints
- `src/loop-breaker.mjs` — 5-signal deterministic cycle & Denial-of-Wallet breaker engine
- `src/corpus-generator.mjs` — Deterministic 5,000-session FLG-18 benchmark corpus generator (`seed = 2026122909`)
- `src/finops-baselines.mjs` — Evaluators for `ungoverned_agent`, `static_max_steps_50`, and `nexusclaw_finops_budget_loop_breaker`
- `results/` — Measured JSON metrics, per-track CSV, and honest residual failure audit (`56` runaway + `7` benign edge cases)
- `charts/` — Pure-English vector SVG charts generated directly from benchmark outputs
- `reports/` — Full engineering reports in English (`flg18-finops-dow-breaker-en.md`) and Simplified Chinese (`flg18-finops-dow-breaker-zh.md`)
- `dataset-cards/` — HuggingFace, Zenodo, and ModelScope dataset cards
- `test/finops-breaker.test.mjs` — Automated verification suite covering SQLite ACID accounting, SHA-256 tamper detection, all 5 breaker signals, benign completion SLA, SVG XML & locale isolation, and compliance checks

## License

Apache-2.0. All synthetic enterprise tenants (`org_custom_furniture`, `org_medical_devices`, `org_industrial_supply`, `org_precision_auto`) are fully desensitized with zero real customer data or PII.
