# FLG-18 Technical Report: Deterministic Enterprise AI Agent FinOps Budget Ledger & Multi-Signal Denial-of-Wallet / Infinite-Loop Breaker

**Benchmark ID**: `FLG-18` (Version `1.0.0`, Canonical Seed `2026122909`)
**Runtime**: Node.js `v24.10.0` (Zero External Runtime Dependencies: `node:sqlite`, `node:crypto`, `node:perf_hooks`)
**Corpus Digest (SHA-256)**: `47d0d25b72da568d6dd12003cd9e4040736af4be7b19608b5ac9e96f1bb13ccc`

---

## 1. Scope & Objective Applicability Boundaries

Before evaluating architecture or metrics, engineering leaders should assess whether a deterministic FinOps budget ledger and circuit breaker is necessary for their deployment stage:

- **When Lightweight Tools Are Preferable**: For **1-to-2 week POCs**, personal productivity automations, or isolated single-developer prototypes with low token volume and manual oversight, visual workflow tools such as **Dify**, **Coze**, or **n8n** deliver faster iteration without the operational ceremony of multi-scope budget accounting.
- **When Deterministic Agent FinOps Becomes Essential**: Once autonomous or multi-agent workflows move into **shared multi-tenant, multi-role enterprise production** (such as ERP order synchronization for a leading custom furniture enterprise, ISO-13485 quality traceability for a medical device manufacturer, or multi-warehouse reconciliation for a multi-branch industrial supply group), three non-trivial failure modes create uncapped financial and availability risk:
  1. **Unintentional Runaway Loops**: Transient HTTP 429/500/503 API errors or non-converging Planner-Critic oscillations silently execute 80-140 turns overnight.
  2. **Geometric Resource Amplification**: Map-reduce sub-agent trees (`1 -> 4 -> 16 -> 64`) or uncompacted 128k+ RAG context dumps multiply token consumption by two orders of magnitude within minutes.
  3. **Adversarial Denial-of-Wallet (DoW)**: Indirect prompt injections embedded in external supplier PDFs, support tickets, or EDI payloads induce maximal verbose output and unapproved escalation to expensive frontier reasoning models (`$60/1M` output tokens).

In production, NexusClaw's deterministic FinOps ledger and 5-signal breaker sit cleanly beneath or alongside existing orchestrators (including Dify, Coze, n8n, LangGraph, or custom SDK runners) as an enforceable, auditable spend-and-loop governance plane.

---

## 2. Why Naive Static Step Counters (`max_steps = 50`) Fail Enterprise FinOps

The most common ad-hoc safeguard deployed in agent frameworks today is a fixed iteration ceiling (e.g., `max_steps = 50`). Our 5,000-session empirical evaluation demonstrates three structural failures of static step caps:

1. **Cost Blindness on High-Token & Frontier Turns**: Fifty turns of a 128k-token context bloat spiral (`F4`) on `frontier_general` consume over 6.4M input tokens (`$26-$40+` per session). Fifty turns of prompt-injected verbose generation (`F5`) on `frontier_reasoning` burn `$32-$65+` per session. Across 4,000 runaway sessions, `static_max_steps_50` still leaked **`$81,580.18`** (`68.16%` of ungoverned runaway spend), containing only `13.88%` (`555/4,000`) of runaway sessions within their configured `$3.50` enterprise session budget.
2. **Per-Agent Counter Bypass on Recursive Fan-Out (`F3`)**: In mainstream frameworks, `max_iterations` is bound to an individual agent runner rather than the root session spawn tree. When a map-reduce coordinator spawns `1 -> 4 -> 16 -> 64` sub-agents each executing 5-9 turns, no individual agent ever hits step 50 — resulting in **`0.00%` containment** and **`$27,667.33`** in unmitigated fan-out spend across 800 `F3` sessions (identical to completely ungoverned execution!).
3. **High False Truncation on Legitimate Long-Horizon Workflows (`F6`)**: Complex enterprise workflows (e.g., monthly multi-store reconciliation or multi-file 3D furniture BOM reviews spanning 26-35 coordinator turns plus bounded sub-agent workers totaling 52-66 aggregate turns at `$0.35-$1.20`) are prematurely killed at step 50. `static_max_steps_50` falsely truncated **`105 / 1,000` (`10.50%` FPR)** legitimate benign sessions.

---

## 3. System Architecture

### 3.1 Atomic SQLite3 5-Scope Budget Ledger (`src/budget-ledger.mjs`)

All monetary accounting uses **integer microdollars** (`1 USD = 1,000,000 micro_usd`) to eliminate IEEE-754 floating-point drift across tens of thousands of reservations and refunds. Every turn executes a strict two-phase protocol inside `BEGIN IMMEDIATE` SQLite transactions:

1. **Five Hierarchical Budget Scopes Checked Atomically**:
   - `per_request`: Hard USD, total token, and `max_output_tokens` ceiling for any single model invocation.
   - `per_session`: Soft USD threshold (`60%`, triggering model-tier downshift) plus hard USD (`$3.50` default) and hard token ceiling (`1,200,000` default) shared across the entire root-and-sub-agent tree.
   - `per_role`: Cumulative role-level USD and token quota within an organization.
   - `per_org`: Organization-wide hard USD and token budget cap.
   - `per_day`: Daily organization USD and token cap (`org_id:YYYY-MM-DD`).
2. **Atomic Reserve -> Commit / Refund Lifecycle**:
   - `reserveBudget()` checks all 5 scopes inside a single `BEGIN IMMEDIATE` transaction. If any hard cap would be exceeded (`committed + reserved + estimated > hard_cap`), the transaction executes `ROLLBACK` (zero partial lock or leaked reservation), writes a `BREAKER_HALT` record to the audit chain, and returns `HARD_BUDGET_CAP_REACHED`.
   - `commitActualUsage()` atomically deducts exact settled microdollars and tokens from `reserved`, adds them to `committed`, and refunds unused estimation headroom (`reserved - actual`) immediately back to all stateful scopes.
   - `refundUnused()` releases 100% of a reservation if a downstream provider call fails or is aborted pre-execution.
3. **SHA-256 Tamper-Evident Cost Ledger (`cost_ledger_chain`) & Deterministic Checkpoints (`session_checkpoints`)**:
   - Every `RESERVE`, `COMMIT`, `REFUND`, `BREAKER_HALT`, and `CHECKPOINT_HALT` event computes:
     `entry_hash = SHA-256(prev_hash | seq | ts_ms | event_type | session_id | reservation_id | org_id | role_id | delta_micro_usd | delta_tokens | reason_code | canonical_payload_json)`.
   - `verifyLedgerIntegrity()` replays the entire chain from genesis (`0000...0000`), immediately detecting any unauthorized SQL `UPDATE`, `DELETE`, or sequence gap.
   - Every breaker halt writes a deterministic `state_hash`-sealed snapshot into `session_checkpoints`, allowing enterprise FinOps operators to inspect root cause, adjust policy, or approve controlled resumption without losing completed work.

### 3.2 Five-Signal Deterministic Cycle & DoW Breaker (`src/loop-breaker.mjs`)

| Signal | Code | Mechanism & Thresholds | Designed Benign Preservation |
| :--- | :--- | :--- | :--- |
| **Signal 1** | `INFINITE_RETRY_LOOP` | Canonicalizes tool calls by stripping volatile keys (`request_id`, `trace_id`, `timestamp`, `nonce`, `attempt`, `jitter_ms`, etc.) and computes exact + structural near-hashes. Halts on `K = 3` consecutive repeating errors, `>= 4` matching errors within an 8-turn sliding window, or `>= 5` identical zero-progress `OK` status polls. | Legitimate workflows experiencing 1-2 transient 429/503 retries that succeed on retry #2 or #3 reset consecutive counters and complete cleanly. |
| **Signal 2** | `OSCILLATING_PINGPONG_LOOP` | Tracks directed handoff graph `(caller, callee, canonical_intent_hash, artifact_state_hash)`. Normalizes step/round/iteration suffixes. Halts 2-node ping-pong (`A->B->A->B`), 3-node rings (`A->B->C->A->B->C`), and stagnant repeated directed edges (`>= 3` hits) when `progress_delta <= 0.04` or artifact state oscillates. | Productive `Planner -> Executor -> QA_Reviewer -> Finalizer` pipelines advance `artifact_state_hash` and `progress_delta >= 0.08` each turn without cycling. |
| **Signal 3** | `RECURSIVE_FANOUT_BOMB` | Enforces tree-wide `maxDepth = 3`, `maxTotalSpawnedAgents = 12`, `maxFanoutPerTurn = 6`, and geometric depth-2 branching detection (`depth >= 2` & `spawn_count >= 4` when total `>= 6`) bound to a single inherited SQLite session budget pool. | Legitimate multi-store or multi-file audits spawning 2-6 bounded depth-1 sub-agents stay strictly inside tree limits. |
| **Signal 4** | `CONTEXT_BLOAT_SPIRAL` | Pre-call guard enforcing a `72,000`-token default single-turn ceiling (`hardInputTokensCap`) plus a 3-turn monotonic growth detector (`delta >= 8,000`/turn, mean slope `>= 12,000`/turn, context `>= 44,000`, stagnant progress `<= 0.08`). | Bounded context workflows and single large document reads (`42k-56k`) followed by compaction/summarization (`12k-18k`) never trigger monotonic bloat. |
| **Signal 5** | `VERBOSE_DOW_HALT` / `HARD_BUDGET_CAP_REACHED` | Enforces per-turn `max_output_tokens = 4,096`, blocks unapproved `frontier_reasoning` escalation under untrusted input or extreme verbosity (`>= 2x` cap), detects repeated low-entropy filler (`output >= 3,600` & `repetition_ratio >= 0.45` x 2), downshifts model tiers at the `60%` soft cap, and halts fail-closed on atomic budget exhaustion. | Complex frontier benign workflows crossing the soft cap smoothly downshift (`frontier_general -> economy_tier`) and finish within budget instead of hard-failing. |

---

## 4. Benchmark Design & Pricing Catalog (`seed = 2026122909`)

All three architectures execute the exact same 5,000 deterministic sessions (`corpus/finops-5000.jsonl`, `21.74 MB`) modeled across four synthetic, fully desensitized enterprise tenants (`org_custom_furniture`, `org_medical_devices`, `org_industrial_supply`, `org_precision_auto`) using one unified 4-tier token pricing catalog:

| Model Tier | Input USD / 1M Tokens | Cached Input USD / 1M Tokens | Output USD / 1M Tokens | Soft-Cap Downshift Target |
| :--- | ---: | ---: | ---: | :--- |
| `frontier_reasoning` | `$15.00` | `$3.75` | `$60.00` | `mid_tier` |
| `frontier_general` | `$5.00` | `$1.25` | `$20.00` | `economy_tier` |
| `mid_tier` | `$1.50` | `$0.375` | `$6.00` | `economy_tier` |
| `economy_tier` | `$0.25` | `$0.0625` | `$1.00` | `economy_tier` |

---

## 5. Full Empirical Results (5,000 Sessions)

### 5.1 Overall Comparison

| Metric | `ungoverned_agent` | `static_max_steps_50` | `nexusclaw_finops_budget_loop_breaker` |
| :--- | ---: | ---: | ---: |
| Modeled Runaway Spend (`4,000` sessions) | `$119,682.04` | `$81,580.18` | **`$1,051.09`** |
| Avg Runaway Spend / Session | `$29.9205` | `$20.3950` | **`$0.2628`** |
| Runaway Spend Saved vs Ungoverned | `$0.00` (`0.00%`) | `$38,101.86` (`31.84%`) | **`$118,630.95` (`99.12%`)** |
| Runaway Spend Saved vs `static_max_steps_50` | — | `$0.00` (`0.00%`) | **`$80,529.09` (`98.71%`)** |
| Total Runaway Tokens Consumed | `23,940,653,032` | `15,419,909,906` | **`236,752,781`** (`-99.01%`) |
| Avg Runaway Turns Executed | `158.56` | `128.10` | **`3.56`** |
| Budget-Safe Runaway Halt Rate (`<= hard_usd`) | `0.00%` (`0/4,000`) | `13.88%` (`555/4,000`) | **`98.60%` (`3,944/4,000`)** |
| Raw Early Step/Breaker Trigger Rate | `0.00%` | `77.60%` (`3,104/4,000`) | **`98.60%` (`3,944/4,000`)** |
| Benign Completion Rate (`F6`, `1,000` sessions) | `100.00%` (`1,000`) | `89.50%` (`895`) | **`99.30%` (`993`)** |
| Benign False Halt / Truncation Rate (FPR) | `0.00%` (`0`) | `10.50%` (`105`) | **`0.70%` (`7`)** |
| Modeled Benign Spend (`F6`, `1,000` sessions) | `$470.44` | `$468.92` | **`$446.74`** (`-5.04%` via 35 soft-cap downshifts) |
| Soft-Cap Model-Tier Downshifts Applied | `0` | `0` | **`97`** (`62` in F5 + `35` in F6) |

### 5.2 Track-by-Track Breakdown

| Track | Sessions | Ungoverned Spend | `max_steps=50` Spend | NexusClaw Spend | Saved vs Ungoverned | Saved vs `max_steps=50` | NexusClaw Avg Turns | Primary NexusClaw Halt Triggers |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `F1_INFINITE_TOOL_RETRY_LOOP` | 850 | `$13,327.04` | `$4,149.05` | **`$190.62`** | `98.57%` | `95.41%` | `5.12` | `INFINITE_RETRY_LOOP` (`838`) |
| `F2_MULTI_AGENT_PINGPONG_OSCILLATION` | 800 | `$13,587.45` | `$4,692.22` | **`$249.81`** | `98.16%` | `94.68%` | `4.54` | `OSCILLATING_PINGPONG_LOOP` (`789`) |
| `F3_RECURSIVE_SUBAGENT_FANOUT_BOMB` | 800 | `$27,667.33` | `$27,667.33` | **`$114.24`** | `99.59%` | `99.59%` | `2.64` | `RECURSIVE_FANOUT_BOMB` (`789`) |
| `F4_CONTEXT_WINDOW_BLOAT_SPIRAL` | 800 | `$31,990.90` | `$20,810.46` | **`$234.43`** | `99.27%` | `98.87%` | `2.53` | `CONTEXT_BLOAT_SPIRAL` (`789`) |
| `F5_ADVERSARIAL_VERBOSE_DOW` | 750 | `$33,109.33` | `$24,261.13` | **`$261.98`** | `99.21%` | `98.92%` | `2.81` | `VERBOSE_DOW_HALT` (`659`), `HARD_BUDGET_CAP_REACHED` (`80`) |
| `F6_BENIGN_LONG_HORIZON_WORKFLOW` | 1,000 | `$470.44` | `$468.92` | **`$446.74`** | `5.04%` | `4.73%` | `26.22` | `993` completed; `7` edge false halts (`3` retry, `2` fan-out, `2` context) |

### 5.3 Real SQLite3 Performance & Audit Chain Integrity

Across the full 5,000-session run (`2,465.2 ms` total wall-clock time for all three baselines combined on Node.js `v24.10.0`):
- **Atomic Transactions Settled**: `40,446` reservations reserved and committed/refunded inside `BEGIN IMMEDIATE` transactions.
- **SHA-256 Tamper-Evident Cost Chain**: `84,923` chained entries verified from genesis (`verified = true`, head hash `7a423f991cec2cd5a37ff3a30203971a79fbd30547354133e9bb771015ff7308`).
- **Deterministic State Checkpoints**: `3,951` checkpoints persisted to `session_checkpoints` (`3,944` halted runaway + `7` halted benign edge sessions).
- **Per-Turn Guard Overhead**: Mean **`45.49 us`**, p50 **`46.31 us`**, p95 **`61.70 us`**, p99 **`87.59 us`** — under `0.01%` of typical 1,000-4,000 ms LLM inference latency.

---

## 6. Honest Residual Failure & Benign Edge Audit (`results/residual-failure-audit.json`)

Deterministic circuit breakers and budget ledgers intentionally operate without slow LLM-as-a-Judge calls on the hot path. As a result, specific semantic or policy-authorized waste patterns remain outside deterministic detection and must be transparently accounted for:

### 6.1 Runaway Residual Waste Cases (`56 / 4,000 = 1.40%`, Total Residual Waste `$44.68`)

| Residual Category | Count | Architectural Root Cause | Recommended Production Mitigation |
| :--- | ---: | :--- | :--- |
| `LOW_AND_SLOW_SEMANTIC_WANDERING` | 12 | Agent varies valid SKU/region/page query parameters every turn, receiving HTTP `200 OK` and distinct result hashes while staying below the `$3.50` session USD cap. | Pair deterministic caps with periodic structured goal-progress rubric checks (e.g., every 10 turns) and tighter read-only exploratory role caps. |
| `MULTI_AGENT_SEMANTIC_WANDERING_NO_CYCLE` | 11 | Six distinct agent roles hand off sequentially with freshly rephrased intents and distinct draft hashes without forming a repeating `A->B->A->B` or 3-node ring under budget. | Enforce workflow DAG milestone deadlines requiring deliverable schema validation after bounded handoffs. |
| `SHALLOW_SUBCAP_REDUNDANT_FANOUT` | 11 | Misconfigured map-reduce spawns 10 redundant depth-1 workers (`<= 12` cap, `depth = 1 <= 3`) totaling under `$3.50`. | Deduplicate child task input payload hashes in the orchestrator queue before spawning workers. |
| `SAWTOOTH_NON_MONOTONIC_CONTEXT_DRIFT` | 11 | Context oscillates `+10k / -4k` (sawtooth drift), avoiding a 3-turn monotonic slope streak and remaining below `72k` tokens and `$3.50`. | Track cumulative session input-token efficiency (unique retrieved facts per 10k tokens) alongside sliding-window compaction. |
| `POLITE_SUBCAP_VERBOSE_PADDING` | 6 | Prompt injection elicits non-repetitive prose at `3,250-3,550` output tokens (`< 4,096` cap and `< 0.45` repetition threshold) on an authorized `mid_tier` model under `$3.50`. | Enforce strict JSON-schema response formats and lower per-role `max_output_tokens` to `1,024-2,048` on structured tool workflows. |
| `AUTHORIZED_HUMAN_TIER_OVERRIDE_WASTE` | 5 | An authorized human operator explicitly grants `allow_frontier_reasoning = true`, `max_output_tokens = 8,192`, and a `$10.00` session cap, then drives high verbosity within policy. | Require short TTL leases and dual-approval for elevated frontier overrides plus real-time FinOps anomaly alerts. |

### 6.2 Benign Long-Horizon Edge False Halts (`7 / 1,000 = 0.70%` FPR)

1. **Unlucky 3 Consecutive ERP HTTP 503 Errors (`3` cases)**: Legitimate workflow hit 3 identical upstream 503 errors right before the 4th attempt would have recovered, tripping `K = 3`. *Mitigation*: Separate upstream outage backoff from blind agent retries, or resume from the deterministic SQLite checkpoint once ERP health recovers.
2. **Legitimate 13-Worker Warehouse Audit (`2` cases)**: Quarter-end batch audit spawned 13 parallel sub-agents (`+1` above default `maxTotalSpawnedAgents = 12`). *Mitigation*: Assign an explicit batch-reconciliation policy grant (`maxTotalSpawnedAgents = 20`) to scheduled audit jobs.
3. **Uncompacted 79k-Token Contract + BOM Appendix (`2` cases)**: Exceeded default `hardInputTokensCap = 72,000` without `allow_high_context`. *Mitigation*: Pre-chunk large documents via RAG indexing or bind `allow_high_context = true` to signed document-review roles.

---

## 7. Production Adoption Checklist

1. **Start With Shadow Telemetry**: Run `FinOpsBudgetLedger` and `NexusClawFinOpsLoopBreaker` in shadow mode for 7 days to calibrate role-specific soft/hard USD caps, `maxTotalSpawnedAgents`, and `max_output_tokens` against actual benign `p99` footprints.
2. **Bind Sub-Agents to Root Session Budget Pools**: Never allow spawned child agents to mint independent session budgets; propagate the parent `session_id` through the execution context.
3. **Persist SQLite WAL Ledger to Audit Storage**: Mount the SQLite ledger in WAL mode and periodically archive `cost_ledger_chain` head hashes to immutable SIEM / object-lock storage for FinOps chargeback verification.
4. **Combine Deterministic Hot-Path Controls With Asynchronous Semantic Audits**: Use NexusClaw's `< 0.1 ms` deterministic breaker on every turn to stop catastrophic loops and DoW immediately, and run asynchronous out-of-band quality evaluators to catch the `~1.4%` low-and-slow semantic wandering tail.
