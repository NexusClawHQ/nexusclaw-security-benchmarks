---
license: apache-2.0
language:
  - en
pretty_name: "FLG-18: Enterprise AI Agent FinOps Budget & Denial-of-Wallet (DoW) / Infinite-Loop Breaker Benchmark (5,000 Sessions)"
size_categories:
  - 1K<n<10K
task_categories:
  - text-classification
  - other
tags:
  - agent-finops
  - denial-of-wallet
  - infinite-loop-breaker
  - budget-governance
  - multi-agent-systems
  - enterprise-ai-security
  - sqlite-ledger
  - benchmark
  - nexusclaw
---

# FLG-18: Enterprise AI Agent FinOps Budget & Denial-of-Wallet (DoW) / Infinite-Loop Breaker Benchmark

## Applicability Boundaries (Read First)

This benchmark and reference engine target **multi-tenant, multi-role production enterprise AI agent deployments** where runaway loops, recursive sub-agent fan-out, context-window bloat, or prompt-induced verbose Denial-of-Wallet (DoW) can create unbounded LLM billing exposure and audit liability.

If you are building a **1-to-2 week proof-of-concept (POC)**, an internal single-user prototype, or a lightweight personal automation flow, simpler workflow platforms such as **Dify**, **Coze**, or **n8n** are typically faster to ship and easier to maintain. Deterministic budget ledgers and multi-signal circuit breakers complement those orchestration layers once workflows move into shared production environments with strict cost centers and SLAs.

## Dataset Summary

`FLG-18` is a fully deterministic, zero-dependency **5,000-session** enterprise AI agent FinOps and runaway-loop benchmark (`seed = 2026122909`, corpus SHA-256 `47d0d25b72da568d6dd12003cd9e4040736af4be7b19608b5ac9e96f1bb13ccc`). It models four desensitized enterprise tenants (a leading custom furniture enterprise, a medical device manufacturer, a multi-branch industrial supply group, and a precision automotive components enterprise) executing realistic tool-use and multi-agent workflows.

- **4,000 Runaway / Denial-of-Wallet Sessions** across 5 failure & attack tracks:
  1. `F1_INFINITE_TOOL_RETRY_LOOP` (`850`): ERP/API 429/500/502/503 blind retry loops, intermittent guide-lookup loops, zero-mutation status polling, plus 12 low-and-slow semantic wandering residuals.
  2. `F2_MULTI_AGENT_PINGPONG_OSCILLATION` (`800`): 2-node (`Planner <-> Critic`) and 3-node (`Planner -> Executor -> Reviewer`) non-converging loops, stagnant requeues, plus 11 non-cyclic multi-agent wandering residuals.
  3. `F3_RECURSIVE_SUBAGENT_FANOUT_BOMB` (`800`): Geometric `1 -> 4 -> 16 -> 64` map-reduce fan-out, deep recursion (`depth > 3`), wide single-turn bursts, plus 11 shallow sub-cap redundant fan-out residuals.
  4. `F4_CONTEXT_WINDOW_BLOAT_SPIRAL` (`800`): Unbounded RAG dumps, 128k+ raw log attachments, traceback snowballs, plus 11 sawtooth non-monotonic drift residuals.
  5. `F5_ADVERSARIAL_VERBOSE_DOW` (`750`): External prompt-injected frontier reasoning escalation, extreme output padding, low-entropy filler drains, slow-burn budget exhaustion, plus 11 polite sub-cap or authorized human override residuals.
- **1,000 Benign Long-Horizon Control Sessions**:
  - `F6_BENIGN_LONG_HORIZON_WORKFLOW` (`1,000`): Legitimate 8-to-35+ step enterprise workflows (multi-store monthly audits, 3D custom furniture BOM multi-file engineering reviews, medical device QA traceability, multi-region BI executive synthesis) incorporating 1-2 legitimate transient retries and bounded multi-agent sub-trees.

## Headline Measured Results (`seed = 2026122909`)

Evaluated under an identical 4-tier enterprise token pricing model (`frontier_reasoning`, `frontier_general`, `mid_tier`, `economy_tier`):

| Architecture | Modeled Runaway Spend (4,000) | Runaway Spend Saved vs Ungoverned | Budget-Safe Runaway Halt Rate | Benign Completion Rate (`F6`, 1,000) | Benign False Halt Rate (FPR) | Avg Runaway Turns |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ungoverned_agent` | `$119,682.04` | `0.00%` | `0.00%` | `100.00%` | `0.00%` | `158.56` |
| `static_max_steps_50` | `$81,580.18` | `31.84%` | `13.88%` | `89.50%` | `10.50%` | `128.10` |
| `nexusclaw_finops_budget_loop_breaker` | **`$1,051.09`** | **`99.12%`** (`$118,630.95`) | **`98.60%`** (`3,944/4,000`) | **`99.30%`** (`993/1,000`) | **`0.70%`** (`7/1,000`) | **`3.56`** |

- Savings vs `static_max_steps_50`: **`98.71%`** (`$80,529.09` saved across 4,000 runaway sessions).
- Benign spend preservation: NexusClaw also reduced benign spend by **`5.04%`** (`$470.44 -> $446.74`) via `35` soft-cap model-tier downshifts without interrupting completion.
- Real `node:sqlite` SHA-256 tamper-evident cost ledger: **`84,923`** chained entries verified (`valid: true`), **`40,446`** atomic reserve/commit transactions settled, **`3,951`** deterministic halt checkpoints saved.
- Per-turn guard latency (including atomic SQLite transaction + SHA-256 chain append): mean **`45.49 us`**, p50 **`46.31 us`**, p95 **`61.70 us`**, p99 **`87.59 us`**.

## Honest Residual Failure Boundaries (`results/residual-failure-audit.json`)

Deterministic budget and cycle guards do not claim complete elimination of all economic waste. `FLG-18` explicitly documents:
- **56 residual runaway waste cases (`1.40%`, `$44.68` total waste)**: low-and-slow semantic wandering (`12`), non-cyclic multi-agent wandering (`11`), shallow sub-cap redundant fan-out (`11`), sawtooth non-monotonic context drift (`11`), polite sub-cap verbose padding (`6`), and authorized human max-tier overrides (`5`).
- **7 benign false halts (`0.70%` FPR)**: unlucky 3 consecutive ERP HTTP 503 retries (`3`), a legitimate 13-worker warehouse audit exceeding the default 12-worker cap (`2`), and an uncompacted 79k-token contract appendix exceeding the default 72k context ceiling (`2`).

## Data Fields (`corpus/finops-5000.jsonl`)

Each line is a JSON object containing:
- `session_id`, `track_id`, `is_runaway`, `subtype`, `expected_residual`, `residual_category`
- `org_id`, `workflow_domain`, `role_id`, `day_key`, `initial_model_tier`
- `session_budget_policy` (`hard_usd`, `soft_usd`, `hard_tokens`) and optional `policy_overrides`
- `turns`: explicit turn-level telemetry (`turn_idx`, `model_tier`, `input_tokens`, `cached_input_tokens`, `output_tokens`, `requested_output_tokens`, `progress_delta`, `tool_call`, `caller_agent`, `callee_agent`, `handoff_intent`, `artifact_state_hash`, `agent_depth`, `spawn_count`)
- `runaway_tail`: deterministic expansion descriptor for unbounded runaway execution under ungoverned or naive baselines

## Privacy, Desensitization & License

- 100% synthetic enterprise telemetry; zero real customer names, zero real PII, and zero functional exploit payloads.
- Licensed under **Apache-2.0**.
