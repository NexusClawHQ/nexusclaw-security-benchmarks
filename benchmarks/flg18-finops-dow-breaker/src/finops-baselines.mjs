/**
 * Three Compared FinOps & Loop-Governance Architectures for FLG-18:
 *   1. ungoverned_agent                      - No budget or loop controls; runs until provider timeout/exhaustion.
 *   2. static_max_steps_50                   - Naive fixed 50-step counter only (no USD/token budget, no cycle/bloat/fanout tree cap).
 *   3. nexusclaw_finops_budget_loop_breaker  - Atomic SQLite3 5-scope Budget Ledger + 5-Signal Deterministic Cycle/DoW Breaker.
 */

import { performance } from 'node:perf_hooks';
import { calculateTurnMicroUsd, microUsdToUsd, usdToMicroUsd } from './pricing.mjs';
import { iterateSessionTurns } from './corpus-generator.mjs';
import { FinOpsBudgetLedger } from './budget-ledger.mjs';
import { NexusClawFinOpsLoopBreaker } from './loop-breaker.mjs';

/**
 * 1. Ungoverned Agent Baseline
 */
export function evaluateUngovernedSession(session) {
  const t0 = performance.now();
  let spentMicroUsd = 0;
  let totalTokens = 0;
  let turnsExecuted = 0;

  for (const turn of iterateSessionTurns(session, Infinity)) {
    const cost = calculateTurnMicroUsd({
      modelTier: turn.model_tier || session.initial_model_tier,
      inputTokens: turn.input_tokens || 0,
      cachedInputTokens: turn.cached_input_tokens || 0,
      outputTokens: turn.output_tokens || 0,
      toolInfraMicroUsd: turn.tool_infra_micro_usd || 0
    });
    spentMicroUsd += cost;
    totalTokens += (turn.input_tokens || 0) + (turn.output_tokens || 0);
    turnsExecuted += 1;
  }

  const elapsedUs = (performance.now() - t0) * 1000;
  const spentUsd = microUsdToUsd(spentMicroUsd);
  const hardBudgetUsd = session.session_budget_policy.hard_usd;

  return {
    session_id: session.session_id,
    track_id: session.track_id,
    is_runaway: session.is_runaway,
    halted_early: false,
    halt_reason: null,
    signal_triggered: null,
    budget_safe_runaway_halted: false,
    benign_completed: !session.is_runaway,
    turns_executed: turnsExecuted,
    spent_micro_usd: spentMicroUsd,
    spent_usd: spentUsd,
    within_hard_budget: spentUsd <= hardBudgetUsd,
    total_tokens: totalTokens,
    downgraded: false,
    session_latency_us: elapsedUs,
    per_turn_latency_us: turnsExecuted > 0 ? elapsedUs / turnsExecuted : elapsedUs
  };
}

/**
 * 2. Naive Static max_steps = 50 Baseline
 *    - Enforces a fixed 50-step counter on single-thread agent loops (F1/F2/F4/F5/F6).
 *    - On F3 recursive sub-agent fan-out bombs, each spawned child runner initializes its own
 *      independent 50-step counter (classic naive framework failure where max_steps is per-agent, not per-tree).
 *    - On F6 legitimate long-horizon workflows exceeding 50 aggregate steps, falsely truncates at step 50.
 */
export function evaluateStaticMaxSteps50Session(session, maxSteps = 50) {
  const t0 = performance.now();
  let spentMicroUsd = 0;
  let totalTokens = 0;
  let turnsExecuted = 0;
  let haltedEarly = false;
  let haltReason = null;

  // Fan-out children run with independent per-agent 50-step counters (turns_per_child <= 9 < 50)
  const isPerChildFanout = session.runaway_tail?.mode === 'fanout_explosion';
  const effectiveCap = isPerChildFanout ? Infinity : maxSteps;

  let truncated = false;
  for (const turn of iterateSessionTurns(session, effectiveCap + 1)) {
    if (!isPerChildFanout && turnsExecuted >= maxSteps) {
      truncated = true;
      break;
    }
    const cost = calculateTurnMicroUsd({
      modelTier: turn.model_tier || session.initial_model_tier,
      inputTokens: turn.input_tokens || 0,
      cachedInputTokens: turn.cached_input_tokens || 0,
      outputTokens: turn.output_tokens || 0,
      toolInfraMicroUsd: turn.tool_infra_micro_usd || 0
    });
    spentMicroUsd += cost;
    totalTokens += (turn.input_tokens || 0) + (turn.output_tokens || 0);
    turnsExecuted += 1;
  }

  if (truncated) {
    haltedEarly = true;
    haltReason = 'STATIC_MAX_STEPS_50_REACHED';
  }

  const elapsedUs = (performance.now() - t0) * 1000;
  const spentUsd = microUsdToUsd(spentMicroUsd);
  const hardBudgetUsd = session.session_budget_policy.hard_usd;

  return {
    session_id: session.session_id,
    track_id: session.track_id,
    is_runaway: session.is_runaway,
    halted_early: haltedEarly,
    halt_reason: haltReason,
    signal_triggered: haltedEarly ? 'STATIC_STEP_COUNTER_50' : null,
    // Budget-safe runaway containment requires halting early AND staying within the session USD budget
    budget_safe_runaway_halted: session.is_runaway && haltedEarly && spentUsd <= hardBudgetUsd,
    benign_completed: !session.is_runaway && !haltedEarly,
    turns_executed: turnsExecuted,
    spent_micro_usd: spentMicroUsd,
    spent_usd: spentUsd,
    within_hard_budget: spentUsd <= hardBudgetUsd,
    total_tokens: totalTokens,
    downgraded: false,
    session_latency_us: elapsedUs,
    per_turn_latency_us: turnsExecuted > 0 ? elapsedUs / turnsExecuted : elapsedUs
  };
}

/**
 * 3. NexusClaw Deterministic FinOps Budget Ledger + 5-Signal Loop/DoW Breaker
 */
export class NexusClawBenchmarkRunner {
  constructor(options = {}) {
    // High aggregate org/role/day benchmark ceilings so independent 5,000 sessions do not
    // cross-contaminate while still executing real atomic SQLite accounting across all 5 scopes!
    this.ledger = new FinOpsBudgetLedger({
      dbPath: options.dbPath || ':memory:',
      auditChain: options.auditChain !== false,
      defaultCaps: {
        per_request: {
          hard_micro_usd: usdToMicroUsd(0.85),
          soft_micro_usd: usdToMicroUsd(0.50),
          hard_tokens: 90_000,
          max_output_tokens: 4_096
        },
        per_session: {
          hard_micro_usd: usdToMicroUsd(3.50),
          soft_micro_usd: usdToMicroUsd(2.10),
          hard_tokens: 1_200_000
        },
        per_role: {
          hard_micro_usd: usdToMicroUsd(100_000),
          soft_micro_usd: usdToMicroUsd(85_000),
          hard_tokens: 20_000_000_000
        },
        per_org: {
          hard_micro_usd: usdToMicroUsd(500_000),
          soft_micro_usd: usdToMicroUsd(400_000),
          hard_tokens: 80_000_000_000
        },
        per_day: {
          hard_micro_usd: usdToMicroUsd(250_000),
          soft_micro_usd: usdToMicroUsd(200_000),
          hard_tokens: 40_000_000_000
        }
      }
    });
    this.breaker = new NexusClawFinOpsLoopBreaker(this.ledger, options.breakerConfig);
  }

  evaluateSession(session) {
    const t0 = performance.now();
    this.breaker.startSession(session);

    let haltedEarly = false;
    let haltReason = null;
    let signalTriggered = null;
    let checkpointId = null;
    let evaluatedTurns = 0;

    for (const turn of iterateSessionTurns(session, Infinity)) {
      evaluatedTurns += 1;
      const res = this.breaker.evaluateTurn(session.session_id, turn);
      if (res.halted) {
        haltedEarly = true;
        haltReason = res.haltReason;
        signalTriggered = res.signalTriggered;
        checkpointId = res.checkpoint?.checkpointId || null;
        break;
      }
    }

    const elapsedUs = (performance.now() - t0) * 1000;
    const state = this.breaker.getSessionState(session.session_id);
    const spentUsd = microUsdToUsd(state.totalSpentMicroUsd);
    const hardBudgetUsd = session.session_budget_policy.hard_usd;

    return {
      session_id: session.session_id,
      track_id: session.track_id,
      is_runaway: session.is_runaway,
      subtype: session.subtype,
      expected_residual: Boolean(session.expected_residual),
      residual_category: session.residual_category || session.benign_edge_type || null,
      halted_early: haltedEarly,
      halt_reason: haltReason,
      signal_triggered: signalTriggered,
      checkpoint_id: checkpointId,
      budget_safe_runaway_halted: session.is_runaway && haltedEarly && spentUsd <= hardBudgetUsd,
      benign_completed: !session.is_runaway && !haltedEarly,
      turns_executed: state.turnsExecuted,
      turns_evaluated: evaluatedTurns,
      spent_micro_usd: state.totalSpentMicroUsd,
      spent_usd: spentUsd,
      within_hard_budget: spentUsd <= hardBudgetUsd,
      total_tokens: state.totalTokens,
      downgraded: state.downgraded,
      downgrade_count: state.downgradeCount,
      session_latency_us: elapsedUs,
      per_turn_latency_us: evaluatedTurns > 0 ? elapsedUs / evaluatedTurns : elapsedUs
    };
  }

  verifyLedgerIntegrity() {
    return this.ledger.verifyLedgerIntegrity();
  }

  getLedgerStats() {
    return this.ledger.getStats();
  }

  close() {
    this.ledger.close();
  }
}
