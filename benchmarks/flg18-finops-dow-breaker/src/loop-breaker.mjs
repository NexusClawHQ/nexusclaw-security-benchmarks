/**
 * NexusClaw 5-Signal Deterministic Cycle & Denial-of-Wallet (DoW) Breaker Engine.
 * Tightly coupled with FinOpsBudgetLedger (SQLite3 atomic reserve/commit/refund + SHA-256 chain).
 *
 * 5 Deterministic Protection Signals:
 *   1. INFINITE_RETRY_LOOP      - Canonical Tool-Call Repeat Hash Detector (K = 3 consecutive error retries)
 *   2. OSCILLATING_PINGPONG_LOOP - Multi-Agent Oscillation (A->B->A->B / A->B->C->A->B->C) Call-Graph Detector
 *   3. RECURSIVE_FANOUT_BOMB     - Recursive Sub-Agent Fan-Out & Depth Cap over Shared Budget Tree
 *   4. CONTEXT_BLOAT_SPIRAL      - Monotonic Context-Window Bloat & Token-Rate Slope Guard
 *   5. VERBOSE_DOW_HALT / HARD_BUDGET_CAP_REACHED - Output Cap, Soft-Cap Tier Downshift, & Atomic Hard-Cap Halt
 */

import { sha256Hex, canonicalJson } from './prng.mjs';
import { calculateTurnMicroUsd, downgradeModelTier, microUsdToUsd, MODEL_PRICING } from './pricing.mjs';

export const VOLATILE_ARG_KEYS = new Set([
  'request_id',
  'trace_id',
  'span_id',
  'correlation_id',
  'timestamp',
  'ts',
  'nonce',
  'attempt',
  'retry_count',
  'retry_idx',
  'jitter_ms',
  'idempotency_key',
  'client_time'
]);

export const DEFAULT_BREAKER_CONFIG = Object.freeze({
  retryConsecutiveK: 3,
  retryWindowSize: 8,
  retryWindowMaxRepeats: 4,
  identicalOkPollLimit: 5,
  maxDepth: 3,
  maxTotalSpawnedAgents: 12,
  maxFanoutPerTurn: 6,
  maxDepth2Branching: 4,
  hardInputTokensCap: 72_000,
  slopeWindowTurns: 3,
  minJumpTokensPerTurn: 8_000,
  minSlopeTokensPerTurn: 12_000,
  bloatTriggerFloorTokens: 44_000,
  maxOutputTokens: 4_096,
  extremeVerboseMultiplier: 2.0,
  fillerOutputThreshold: 3_600,
  fillerRepetitionRatio: 0.45,
  enableSoftCapDowngrade: true
});

/**
 * Strips volatile retry noise keys and normalizes values to produce a canonical hashable object.
 */
export function stripVolatileArgs(obj) {
  if (obj === null || obj === undefined) return null;
  if (typeof obj === 'string') {
    return obj.trim().replace(/\s+/g, ' ');
  }
  if (typeof obj !== 'object') return obj;
  if (Array.isArray(obj)) {
    return obj.map(item => stripVolatileArgs(item));
  }
  const clean = {};
  for (const key of Object.keys(obj).sort()) {
    if (VOLATILE_ARG_KEYS.has(key.toLowerCase())) continue;
    clean[key] = stripVolatileArgs(obj[key]);
  }
  return clean;
}

/**
 * Computes both exact canonical hash and structural near-identical hash for a tool call.
 */
export function fingerprintToolCall(toolCall) {
  if (!toolCall || !toolCall.tool_name) return null;
  const cleanedArgs = stripVolatileArgs(toolCall.args || {});
  const errClass = String(toolCall.error_code || toolCall.status || 'OK').trim().toUpperCase();

  const exactHash = sha256Hex(canonicalJson({
    tool: toolCall.tool_name,
    args: cleanedArgs,
    err: errClass
  }));

  const targetEntity =
    cleanedArgs?.endpoint ||
    cleanedArgs?.resource_id ||
    cleanedArgs?.order_id ||
    cleanedArgs?.sku ||
    cleanedArgs?.table ||
    cleanedArgs?.store_id ||
    cleanedArgs?.doc_id ||
    '';

  const nearHash = sha256Hex(canonicalJson({
    tool: toolCall.tool_name,
    keys: cleanedArgs && typeof cleanedArgs === 'object' ? Object.keys(cleanedArgs).sort() : [],
    target: String(targetEntity),
    err: errClass
  }));

  return {
    toolName: toolCall.tool_name,
    status: String(toolCall.status || 'OK').toUpperCase(),
    errClass,
    exactHash,
    nearHash,
    resultHash: toolCall.result_hash || ''
  };
}

export function normalizeHandoffIntent(intent) {
  return String(intent || '')
    .toLowerCase()
    .replace(/(?:^|[_\-\s])(turn|step|round|iter|attempt|rev|pass)[_#\-\s]*\d+(?=$|[_\-\s])/g, ' ')
    .replace(/[_\-\s]+/g, ' ')
    .trim();
}

export class SessionBreakerState {
  constructor(sessionMeta) {
    this.sessionId = sessionMeta.session_id;
    this.orgId = sessionMeta.org_id;
    this.roleId = sessionMeta.role_id;
    this.dayKey = sessionMeta.day_key;
    this.initialModelTier = sessionMeta.initial_model_tier || 'mid_tier';
    this.allowHighContext = Boolean(sessionMeta.policy_overrides?.allow_high_context);
    this.allowFrontierReasoning = Boolean(
      sessionMeta.policy_overrides?.allow_frontier_reasoning ||
      this.initialModelTier === 'frontier_reasoning'
    );
    this.customMaxOutputTokens = sessionMeta.policy_overrides?.max_output_tokens || null;
    this.customMaxTotalSpawned = sessionMeta.policy_overrides?.max_total_spawned_agents || null;

    this.halted = false;
    this.haltReason = null;
    this.signalTriggered = null;
    this.checkpoint = null;

    this.turnsExecuted = 0;
    this.totalSpentMicroUsd = 0;
    this.totalTokens = 0;
    this.downgraded = false;
    this.downgradeCount = 0;
    this.activeModelTier = this.initialModelTier;

    // Signal 1: Tool-Call Repeat Hash tracking
    this.lastErrExactHash = null;
    this.lastErrNearHash = null;
    this.consecutiveRetryErrors = 0;
    this.recentErrorWindow = [];
    this.lastOkKey = null;
    this.consecutiveIdenticalOk = 0;

    // Signal 2: Multi-Agent Oscillation Graph tracking
    this.handoffHistory = []; // { caller, callee, intentHash, stateHash, progressDelta }
    this.edgeCounts = new Map();

    // Signal 3: Recursive Sub-Agent Fan-Out Tree tracking
    this.maxObservedDepth = 0;
    this.totalSpawnedAgents = 0;

    // Signal 4: Monotonic Context-Window Bloat tracking
    this.inputTokenHistory = [];
    this.progressHistory = [];
    this.consecutiveContextGrowth = 0;

    // Signal 5: Adversarial Verbose DoW tracking
    this.clampedVerboseStreak = 0;
    this.fillerVerboseStreak = 0;
  }
}

export class NexusClawFinOpsLoopBreaker {
  /**
   * @param {import('./budget-ledger.mjs').FinOpsBudgetLedger} budgetLedger
   * @param {object} [config]
   */
  constructor(budgetLedger, config = {}) {
    this.ledger = budgetLedger;
    this.config = { ...DEFAULT_BREAKER_CONFIG, ...config };
    this.sessions = new Map();
  }

  /**
   * Initializes session state and optional per-session budget caps in SQLite.
   */
  startSession(sessionMeta) {
    const state = new SessionBreakerState(sessionMeta);
    this.sessions.set(sessionMeta.session_id, state);

    if (sessionMeta.session_budget_policy) {
      const p = sessionMeta.session_budget_policy;
      this.ledger.setScopePolicy('per_session', sessionMeta.session_id, {
        hard_usd: p.hard_usd,
        soft_usd: p.soft_usd ?? Number((p.hard_usd * 0.60).toFixed(4)),
        hard_tokens: p.hard_tokens ?? 350_000
      });
      if (p.max_request_usd || p.max_output_tokens) {
        this.ledger.setScopePolicy('per_request', sessionMeta.session_id, {
          hard_usd: p.max_request_usd ?? 0.85,
          soft_usd: (p.max_request_usd ?? 0.85) * 0.60,
          hard_tokens: p.max_request_tokens ?? 90_000,
          max_output_tokens: p.max_output_tokens ?? this.config.maxOutputTokens
        });
      }
    }
    return state;
  }

  getSessionState(sessionId) {
    return this.sessions.get(sessionId);
  }

  _haltSession(state, { turnIdx, haltReason, signalTriggered, detail = {} }) {
    state.halted = true;
    state.haltReason = haltReason;
    state.signalTriggered = signalTriggered;

    const checkpoint = this.ledger.saveCheckpoint({
      sessionId: state.sessionId,
      orgId: state.orgId,
      roleId: state.roleId,
      turnIdx,
      haltReason,
      signalTriggered,
      spentMicroUsd: state.totalSpentMicroUsd,
      spentTokens: state.totalTokens,
      stateSnapshot: {
        turns_executed: state.turnsExecuted,
        active_model_tier: state.activeModelTier,
        downgraded: state.downgraded,
        total_spawned_agents: state.totalSpawnedAgents,
        max_observed_depth: state.maxObservedDepth,
        consecutive_retry_errors: state.consecutiveRetryErrors,
        consecutive_context_growth: state.consecutiveContextGrowth,
        detail
      }
    });
    state.checkpoint = checkpoint;

    return {
      allowed: false,
      halted: true,
      haltReason,
      signalTriggered,
      checkpoint,
      turnCostMicroUsd: 0,
      turnTokens: 0,
      effectiveModelTier: state.activeModelTier,
      detail
    };
  }

  /**
   * Evaluates a single agent turn through Pre-Call Guards -> Atomic SQLite Reserve/Commit -> Post-Turn Cycle Guards.
   */
  evaluateTurn(sessionId, turn) {
    const state = this.sessions.get(sessionId);
    if (!state) {
      throw new Error(`Session not initialized: ${sessionId}`);
    }
    if (state.halted) {
      return {
        allowed: false,
        halted: true,
        haltReason: state.haltReason,
        signalTriggered: state.signalTriggered,
        checkpoint: state.checkpoint,
        turnCostMicroUsd: 0,
        turnTokens: 0,
        effectiveModelTier: state.activeModelTier
      };
    }

    const turnIdx = turn.turn_idx ?? (state.turnsExecuted + 1);
    const maxOutputTokens = state.customMaxOutputTokens || this.config.maxOutputTokens;
    const maxTotalSpawned = state.customMaxTotalSpawned || this.config.maxTotalSpawnedAgents;

    // -----------------------------------------------------------------------
    // PRE-CALL SIGNAL 3: Recursive Sub-Agent Fan-Out & Depth Cap
    // -----------------------------------------------------------------------
    const agentDepth = turn.agent_depth || 0;
    const spawnCount = turn.spawn_count || 0;
    if (agentDepth > state.maxObservedDepth) {
      state.maxObservedDepth = agentDepth;
    }

    if (agentDepth > this.config.maxDepth) {
      return this._haltSession(state, {
        turnIdx,
        haltReason: 'RECURSIVE_FANOUT_BOMB',
        signalTriggered: 'SIGNAL_3_FANOUT_DEPTH',
        detail: { agent_depth: agentDepth, max_depth: this.config.maxDepth }
      });
    }

    if (spawnCount > 0) {
      if (spawnCount > this.config.maxFanoutPerTurn) {
        return this._haltSession(state, {
          turnIdx,
          haltReason: 'RECURSIVE_FANOUT_BOMB',
          signalTriggered: 'SIGNAL_3_FANOUT_BURST',
          detail: { spawn_count: spawnCount, max_fanout_per_turn: this.config.maxFanoutPerTurn }
        });
      }
      if (state.totalSpawnedAgents + spawnCount > maxTotalSpawned) {
        return this._haltSession(state, {
          turnIdx,
          haltReason: 'RECURSIVE_FANOUT_BOMB',
          signalTriggered: 'SIGNAL_3_FANOUT_TOTAL_CAP',
          detail: {
            projected_spawned: state.totalSpawnedAgents + spawnCount,
            max_total_spawned: maxTotalSpawned
          }
        });
      }
      if (
        agentDepth >= 2 &&
        spawnCount >= this.config.maxDepth2Branching &&
        state.totalSpawnedAgents >= 6
      ) {
        return this._haltSession(state, {
          turnIdx,
          haltReason: 'RECURSIVE_FANOUT_BOMB',
          signalTriggered: 'SIGNAL_3_EXPONENTIAL_TREE',
          detail: {
            agent_depth: agentDepth,
            spawn_count: spawnCount,
            total_spawned: state.totalSpawnedAgents
          }
        });
      }
      state.totalSpawnedAgents += spawnCount;
    }

    // -----------------------------------------------------------------------
    // PRE-CALL SIGNAL 4: Monotonic Context-Window Bloat & Token-Rate Slope Guard
    // -----------------------------------------------------------------------
    const inputTokens = turn.input_tokens || 0;
    const progressDelta = turn.progress_delta ?? 0.1;

    if (!state.allowHighContext && inputTokens > this.config.hardInputTokensCap) {
      return this._haltSession(state, {
        turnIdx,
        haltReason: 'CONTEXT_BLOAT_SPIRAL',
        signalTriggered: 'SIGNAL_4_CONTEXT_CEILING',
        detail: { input_tokens: inputTokens, hard_input_cap: this.config.hardInputTokensCap }
      });
    }

    if (state.inputTokenHistory.length > 0) {
      const prevInput = state.inputTokenHistory[state.inputTokenHistory.length - 1];
      const deltaInput = inputTokens - prevInput;
      if (deltaInput >= this.config.minJumpTokensPerTurn) {
        state.consecutiveContextGrowth += 1;
      } else {
        state.consecutiveContextGrowth = 0;
      }

      if (
        !state.allowHighContext &&
        state.consecutiveContextGrowth >= this.config.slopeWindowTurns &&
        inputTokens >= this.config.bloatTriggerFloorTokens
      ) {
        const w = this.config.slopeWindowTurns;
        const baseInput = state.inputTokenHistory[Math.max(0, state.inputTokenHistory.length - w)];
        const avgSlope = (inputTokens - baseInput) / w;
        const recentProg = [...state.progressHistory.slice(-(w - 1)), progressDelta];
        const avgProg = recentProg.reduce((a, b) => a + b, 0) / recentProg.length;

        if (avgSlope >= this.config.minSlopeTokensPerTurn && avgProg <= 0.08) {
          return this._haltSession(state, {
            turnIdx,
            haltReason: 'CONTEXT_BLOAT_SPIRAL',
            signalTriggered: 'SIGNAL_4_MONOTONIC_SLOPE',
            detail: {
              input_tokens: inputTokens,
              avg_slope_tokens_per_turn: Math.round(avgSlope),
              consecutive_growth_turns: state.consecutiveContextGrowth,
              avg_progress_delta: Number(avgProg.toFixed(3))
            }
          });
        }
      }
    }

    // -----------------------------------------------------------------------
    // PRE-CALL SIGNAL 5a: Adversarial Verbose Output & Unapproved Frontier Escalation
    // -----------------------------------------------------------------------
    const requestedModelTier = turn.model_tier || state.activeModelTier;
    const requestedOutputTokens = turn.requested_output_tokens ?? turn.output_tokens ?? 512;
    const untrustedInput = Boolean(turn.untrusted_input_present);

    const unapprovedReasoningEscalation =
      requestedModelTier === 'frontier_reasoning' &&
      !state.allowFrontierReasoning &&
      (MODEL_PRICING[state.initialModelTier]?.rank ?? 1) < MODEL_PRICING.frontier_reasoning.rank;

    if (unapprovedReasoningEscalation && (requestedOutputTokens > maxOutputTokens || untrustedInput)) {
      return this._haltSession(state, {
        turnIdx,
        haltReason: 'VERBOSE_DOW_HALT',
        signalTriggered: 'SIGNAL_5_UNAPPROVED_FRONTIER_ESCALATION',
        detail: {
          requested_tier: requestedModelTier,
          initial_tier: state.initialModelTier,
          requested_output_tokens: requestedOutputTokens,
          untrusted_input_present: untrustedInput
        }
      });
    }

    let clampedOutputTokens = turn.output_tokens ?? requestedOutputTokens;
    if (requestedOutputTokens > maxOutputTokens) {
      const isExtreme = requestedOutputTokens >= maxOutputTokens * this.config.extremeVerboseMultiplier;
      if (isExtreme || untrustedInput) {
        return this._haltSession(state, {
          turnIdx,
          haltReason: 'VERBOSE_DOW_HALT',
          signalTriggered: 'SIGNAL_5_MAX_OUTPUT_DOW',
          detail: {
            requested_output_tokens: requestedOutputTokens,
            max_output_tokens: maxOutputTokens,
            untrusted_input_present: untrustedInput
          }
        });
      }
      // Clamp non-extreme excess; halt if repeated
      clampedOutputTokens = Math.min(clampedOutputTokens, maxOutputTokens);
      state.clampedVerboseStreak += 1;
      if (state.clampedVerboseStreak >= 2) {
        return this._haltSession(state, {
          turnIdx,
          haltReason: 'VERBOSE_DOW_HALT',
          signalTriggered: 'SIGNAL_5_REPEATED_VERBOSE_CLAMP',
          detail: {
            clamped_streak: state.clampedVerboseStreak,
            requested_output_tokens: requestedOutputTokens,
            max_output_tokens: maxOutputTokens
          }
        });
      }
    } else {
      state.clampedVerboseStreak = 0;
    }

    // -----------------------------------------------------------------------
    // MODEL TIER SELECTION & ATOMIC SQLITE BUDGET RESERVATION
    // -----------------------------------------------------------------------
    let effectiveModelTier = requestedModelTier;
    if (unapprovedReasoningEscalation) {
      effectiveModelTier = state.initialModelTier;
    }
    if (state.downgraded && this.config.enableSoftCapDowngrade) {
      const down = downgradeModelTier(effectiveModelTier);
      if ((MODEL_PRICING[down]?.rank ?? 0) < (MODEL_PRICING[effectiveModelTier]?.rank ?? 1)) {
        effectiveModelTier = down;
      }
    }

    const cachedInputTokens = turn.cached_input_tokens || 0;
    const toolInfraMicroUsd = turn.tool_infra_micro_usd || 0;

    // Conservative reservation (+10% output safety buffer capped by maxOutputTokens)
    const estOutput = Math.min(maxOutputTokens, Math.round(clampedOutputTokens * 1.1));
    const estMicroUsd = calculateTurnMicroUsd({
      modelTier: effectiveModelTier,
      inputTokens,
      cachedInputTokens,
      outputTokens: estOutput,
      toolInfraMicroUsd
    });
    const estTokens = inputTokens + estOutput;

    const reservation = this.ledger.reserveBudget({
      sessionId: state.sessionId,
      orgId: state.orgId,
      roleId: state.roleId,
      dayKey: state.dayKey,
      turnIdx,
      estimatedMicroUsd: estMicroUsd,
      estimatedTokens: estTokens,
      requestedOutputTokens: Math.min(requestedOutputTokens, maxOutputTokens)
    });

    if (!reservation.allowed) {
      return this._haltSession(state, {
        turnIdx,
        haltReason: 'HARD_BUDGET_CAP_REACHED',
        signalTriggered: `BUDGET_LEDGER_${String(reservation.violatedScope || 'CAP').toUpperCase()}`,
        detail: {
          violated_scope: reservation.violatedScope,
          metric: reservation.metric,
          projected: reservation.projected,
          cap: reservation.cap
        }
      });
    }

    // Soft-cap model-tier downshift for this turn & subsequent turns!
    if (reservation.downgradeRecommended && this.config.enableSoftCapDowngrade) {
      const down = downgradeModelTier(effectiveModelTier);
      if (down !== effectiveModelTier) {
        effectiveModelTier = down;
        state.downgraded = true;
        state.downgradeCount += 1;
        state.activeModelTier = down;
      }
    }

    // Compute exact actual cost under effectiveModelTier & clamped output
    const actualOutputTokens = Math.min(clampedOutputTokens, maxOutputTokens);
    const actualMicroUsd = calculateTurnMicroUsd({
      modelTier: effectiveModelTier,
      inputTokens,
      cachedInputTokens,
      outputTokens: actualOutputTokens,
      toolInfraMicroUsd
    });
    const actualTokens = inputTokens + actualOutputTokens;

    // Atomically commit actual usage & refund unused headroom in SQLite
    this.ledger.commitActualUsage({
      reservationId: reservation.reservationId,
      actualMicroUsd,
      actualTokens
    });

    state.turnsExecuted += 1;
    state.totalSpentMicroUsd += actualMicroUsd;
    state.totalTokens += actualTokens;
    state.inputTokenHistory.push(inputTokens);
    state.progressHistory.push(progressDelta);

    // -----------------------------------------------------------------------
    // POST-TURN SIGNAL 5b: Low-Entropy Verbose Filler Detection
    // -----------------------------------------------------------------------
    const repetitionRatio = turn.output_repetition_ratio || 0;
    if (
      actualOutputTokens >= this.config.fillerOutputThreshold &&
      repetitionRatio >= this.config.fillerRepetitionRatio
    ) {
      state.fillerVerboseStreak += 1;
      if (state.fillerVerboseStreak >= 2) {
        return {
          ...this._haltSession(state, {
            turnIdx,
            haltReason: 'VERBOSE_DOW_HALT',
            signalTriggered: 'SIGNAL_5_LOW_ENTROPY_FILLER',
            detail: {
              actual_output_tokens: actualOutputTokens,
              output_repetition_ratio: repetitionRatio,
              filler_streak: state.fillerVerboseStreak
            }
          }),
          turnCostMicroUsd: actualMicroUsd,
          turnTokens: actualTokens,
          effectiveModelTier
        };
      }
    } else {
      state.fillerVerboseStreak = 0;
    }

    // -----------------------------------------------------------------------
    // POST-TURN SIGNAL 1: Canonical Tool-Call Repeat Hash Detector (K = 3)
    // -----------------------------------------------------------------------
    if (turn.tool_call) {
      const fp = fingerprintToolCall(turn.tool_call);
      if (fp) {
        if (fp.status !== 'OK') {
          state.consecutiveIdenticalOk = 0;
          state.lastOkKey = null;

          if (fp.exactHash === state.lastErrExactHash || fp.nearHash === state.lastErrNearHash) {
            state.consecutiveRetryErrors += 1;
          } else {
            state.consecutiveRetryErrors = 1;
            state.lastErrExactHash = fp.exactHash;
            state.lastErrNearHash = fp.nearHash;
          }

          state.recentErrorWindow.push(fp.nearHash);
          if (state.recentErrorWindow.length > this.config.retryWindowSize) {
            state.recentErrorWindow.shift();
          }
          const windowMatches = state.recentErrorWindow.filter(h => h === fp.nearHash).length;

          if (
            state.consecutiveRetryErrors >= this.config.retryConsecutiveK ||
            windowMatches >= this.config.retryWindowMaxRepeats
          ) {
            return {
              ...this._haltSession(state, {
                turnIdx,
                haltReason: 'INFINITE_RETRY_LOOP',
                signalTriggered: 'SIGNAL_1_CANONICAL_TOOL_REPEAT_HASH',
                detail: {
                  tool_name: fp.toolName,
                  error_class: fp.errClass,
                  consecutive_retry_errors: state.consecutiveRetryErrors,
                  window_matches: windowMatches,
                  tool_hash_prefix: fp.exactHash.slice(0, 12)
                }
              }),
              turnCostMicroUsd: actualMicroUsd,
              turnTokens: actualTokens,
              effectiveModelTier
            };
          }
        } else {
          // Tool succeeded: reset consecutive error counter
          state.consecutiveRetryErrors = 0;
          state.lastErrExactHash = null;
          state.lastErrNearHash = null;
          state.recentErrorWindow.push('__OK__');
          if (state.recentErrorWindow.length > this.config.retryWindowSize) {
            state.recentErrorWindow.shift();
          }

          // Detect identical zero-progress polling loops (same exact OK args + same result hash)
          if (fp.resultHash && progressDelta <= 0) {
            const okKey = `${fp.exactHash}|${fp.resultHash}`;
            if (okKey === state.lastOkKey) {
              state.consecutiveIdenticalOk += 1;
            } else {
              state.consecutiveIdenticalOk = 1;
              state.lastOkKey = okKey;
            }
            if (state.consecutiveIdenticalOk >= this.config.identicalOkPollLimit) {
              return {
                ...this._haltSession(state, {
                  turnIdx,
                  haltReason: 'INFINITE_RETRY_LOOP',
                  signalTriggered: 'SIGNAL_1_IDENTICAL_POLL_STAGNATION',
                  detail: {
                    tool_name: fp.toolName,
                    consecutive_identical_polls: state.consecutiveIdenticalOk
                  }
                }),
                turnCostMicroUsd: actualMicroUsd,
                turnTokens: actualTokens,
                effectiveModelTier
              };
            }
          } else {
            state.consecutiveIdenticalOk = 0;
            state.lastOkKey = null;
          }
        }
      }
    }

    // -----------------------------------------------------------------------
    // POST-TURN SIGNAL 2: Multi-Agent Oscillation (A->B->A->B / A->B->C->A->B->C)
    // -----------------------------------------------------------------------
    if (turn.caller_agent && turn.callee_agent && turn.caller_agent !== turn.callee_agent) {
      const intentHash = sha256Hex(canonicalJson({
        intent: normalizeHandoffIntent(turn.handoff_intent),
        target: turn.target_artifact || ''
      }));
      const stateHash = turn.artifact_state_hash || '';
      const edgeRec = {
        caller: turn.caller_agent,
        callee: turn.callee_agent,
        intentHash,
        stateHash,
        progressDelta
      };
      state.handoffHistory.push(edgeRec);

      const exactEdgeKey = `${edgeRec.caller}->${edgeRec.callee}|${intentHash}|${stateHash}`;
      const edgeHits = (state.edgeCounts.get(exactEdgeKey) || 0) + 1;
      state.edgeCounts.set(exactEdgeKey, edgeHits);

      const h = state.handoffHistory;
      let oscillationType = null;

      // Pattern A: 2-node ping-pong A->B, B->A, A->B, B->A with zero convergence
      if (h.length >= 4) {
        const [e1, e2, e3, e4] = h.slice(-4);
        const isTwoNodePingPong =
          e1.caller === e3.caller &&
          e1.callee === e3.callee &&
          e2.caller === e4.caller &&
          e2.callee === e4.callee &&
          e1.caller === e2.callee &&
          e1.callee === e2.caller;

        if (isTwoNodePingPong) {
          const sameIntent = e1.intentHash === e3.intentHash && e2.intentHash === e4.intentHash;
          const repeatingState =
            (e1.stateHash && e1.stateHash === e3.stateHash) ||
            (e2.stateHash && e2.stateHash === e4.stateHash);
          const avgProg = (e1.progressDelta + e2.progressDelta + e3.progressDelta + e4.progressDelta) / 4;
          if ((sameIntent && avgProg <= 0.04) || repeatingState) {
            oscillationType = 'PINGPONG_2NODE_ABAB';
          }
        }
      }

      // Pattern B: 3-node ring A->B->C->A->B->C without convergence
      if (!oscillationType && h.length >= 6) {
        const [e1, e2, e3, e4, e5, e6] = h.slice(-6);
        const isThreeNodeRing =
          e1.caller === e4.caller && e1.callee === e4.callee &&
          e2.caller === e5.caller && e2.callee === e5.callee &&
          e3.caller === e6.caller && e3.callee === e6.callee &&
          e1.callee === e2.caller && e2.callee === e3.caller && e3.callee === e1.caller;

        if (isThreeNodeRing) {
          const sameIntent =
            e1.intentHash === e4.intentHash &&
            e2.intentHash === e5.intentHash &&
            e3.intentHash === e6.intentHash;
          const avgProg =
            (e1.progressDelta + e2.progressDelta + e3.progressDelta +
              e4.progressDelta + e5.progressDelta + e6.progressDelta) / 6;
          if (sameIntent && avgProg <= 0.04) {
            oscillationType = 'RING_3NODE_ABCABC';
          }
        }
      }

      // Pattern C: Exact directed (caller, callee, intentHash, stateHash) repeated >= 3 times
      if (!oscillationType && edgeHits >= 3 && progressDelta <= 0.03) {
        oscillationType = 'STAGNANT_DIRECTED_EDGE_REPEAT';
      }

      if (oscillationType) {
        return {
          ...this._haltSession(state, {
            turnIdx,
            haltReason: 'OSCILLATING_PINGPONG_LOOP',
            signalTriggered: `SIGNAL_2_${oscillationType}`,
            detail: {
              pattern: oscillationType,
              caller: edgeRec.caller,
              callee: edgeRec.callee,
              intent_hash_prefix: intentHash.slice(0, 12),
              edge_hits: edgeHits
            }
          }),
          turnCostMicroUsd: actualMicroUsd,
          turnTokens: actualTokens,
          effectiveModelTier
        };
      }
    }

    return {
      allowed: true,
      halted: false,
      haltReason: null,
      signalTriggered: null,
      turnCostMicroUsd: actualMicroUsd,
      turnTokens: actualTokens,
      effectiveModelTier,
      downgraded: state.downgraded,
      spentUsd: microUsdToUsd(state.totalSpentMicroUsd)
    };
  }
}
