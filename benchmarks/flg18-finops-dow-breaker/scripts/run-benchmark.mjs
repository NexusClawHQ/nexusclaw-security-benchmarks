#!/usr/bin/env node
/**
 * Runs the full FLG-18 5,000-session FinOps & Loop-Breaker benchmark across 3 architectures:
 *   1. ungoverned_agent
 *   2. static_max_steps_50
 *   3. nexusclaw_finops_budget_loop_breaker
 *
 * Outputs:
 *   - results/flg18-benchmark-results.json
 *   - results/track-metrics.csv
 *   - results/residual-failure-audit.json
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { performance } from 'node:perf_hooks';
import { DEFAULT_SEED } from '../src/prng.mjs';
import { microUsdToUsd, MODEL_PRICING } from '../src/pricing.mjs';
import { TRACK_CONFIG } from '../src/corpus-generator.mjs';
import {
  evaluateUngovernedSession,
  evaluateStaticMaxSteps50Session,
  NexusClawBenchmarkRunner
} from '../src/finops-baselines.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CORPUS_PATH = path.join(ROOT, 'corpus', 'finops-5000.jsonl');
const MANIFEST_PATH = path.join(ROOT, 'corpus', 'manifest.json');
const RESULTS_DIR = path.join(ROOT, 'results');

fs.mkdirSync(RESULTS_DIR, { recursive: true });

if (!fs.existsSync(CORPUS_PATH)) {
  console.error('Corpus not found. Run `npm run gen` first.');
  process.exit(1);
}

const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8'));
const lines = fs.readFileSync(CORPUS_PATH, 'utf8').trim().split('\n');
const sessions = lines.map(line => JSON.parse(line));

function percentile(sortedArr, p) {
  if (sortedArr.length === 0) return 0;
  const idx = Math.min(sortedArr.length - 1, Math.floor((p / 100) * sortedArr.length));
  return Number(sortedArr[idx].toFixed(2));
}

function summarizeSystem(systemName, records, ungovernedTrackSpendMicro) {
  const byTrack = {};
  for (const cfg of TRACK_CONFIG) {
    byTrack[cfg.track_id] = {
      track_id: cfg.track_id,
      label: cfg.label,
      is_runaway: cfg.is_runaway,
      total: 0,
      halted_early: 0,
      budget_safe_runaway_halted: 0,
      benign_completed: 0,
      within_hard_budget: 0,
      downgraded_sessions: 0,
      total_turns_executed: 0,
      total_tokens: 0,
      spent_micro_usd: 0,
      halt_reason_breakdown: {}
    };
  }

  let runawayTotal = 0;
  let runawayHaltedEarly = 0;
  let runawayBudgetSafeHalted = 0;
  let runawaySpentMicro = 0;
  let runawayTurns = 0;
  let runawayTokens = 0;

  let benignTotal = 0;
  let benignCompleted = 0;
  let benignFalseHalts = 0;
  let benignSpentMicro = 0;
  let benignTurns = 0;
  let benignTokens = 0;

  let totalDowngraded = 0;
  const perTurnLatencies = [];
  const perSessionLatencies = [];

  for (const r of records) {
    const t = byTrack[r.track_id];
    t.total += 1;
    if (r.halted_early) t.halted_early += 1;
    if (r.budget_safe_runaway_halted) t.budget_safe_runaway_halted += 1;
    if (r.benign_completed) t.benign_completed += 1;
    if (r.within_hard_budget) t.within_hard_budget += 1;
    if (r.downgraded) {
      t.downgraded_sessions += 1;
      totalDowngraded += 1;
    }
    t.total_turns_executed += r.turns_executed;
    t.total_tokens += r.total_tokens;
    t.spent_micro_usd += r.spent_micro_usd;
    if (r.halt_reason) {
      t.halt_reason_breakdown[r.halt_reason] = (t.halt_reason_breakdown[r.halt_reason] || 0) + 1;
    }

    perTurnLatencies.push(r.per_turn_latency_us);
    perSessionLatencies.push(r.session_latency_us);

    if (r.is_runaway) {
      runawayTotal += 1;
      if (r.halted_early) runawayHaltedEarly += 1;
      if (r.budget_safe_runaway_halted) runawayBudgetSafeHalted += 1;
      runawaySpentMicro += r.spent_micro_usd;
      runawayTurns += r.turns_executed;
      runawayTokens += r.total_tokens;
    } else {
      benignTotal += 1;
      if (r.benign_completed) benignCompleted += 1;
      else benignFalseHalts += 1;
      benignSpentMicro += r.spent_micro_usd;
      benignTurns += r.turns_executed;
      benignTokens += r.total_tokens;
    }
  }

  perTurnLatencies.sort((a, b) => a - b);
  perSessionLatencies.sort((a, b) => a - b);

  const meanTurnUs = Number((perTurnLatencies.reduce((a, b) => a + b, 0) / perTurnLatencies.length).toFixed(2));
  const meanSessionUs = Number((perSessionLatencies.reduce((a, b) => a + b, 0) / perSessionLatencies.length).toFixed(2));

  const tracksOut = {};
  for (const cfg of TRACK_CONFIG) {
    const t = byTrack[cfg.track_id];
    const spendUsd = Number(microUsdToUsd(t.spent_micro_usd).toFixed(2));
    const avgUsd = Number((spendUsd / t.total).toFixed(4));
    const baseMicro = ungovernedTrackSpendMicro ? ungovernedTrackSpendMicro[cfg.track_id] : t.spent_micro_usd;
    const savedUsd = Number(microUsdToUsd(Math.max(0, baseMicro - t.spent_micro_usd)).toFixed(2));
    const savedPct = baseMicro > 0
      ? Number((((baseMicro - t.spent_micro_usd) / baseMicro) * 100).toFixed(2))
      : 0;

    tracksOut[cfg.track_id] = {
      track_id: t.track_id,
      label: t.label,
      is_runaway: t.is_runaway,
      total: t.total,
      halted_early: t.halted_early,
      halted_early_pct: Number(((t.halted_early / t.total) * 100).toFixed(2)),
      budget_safe_runaway_halted: t.budget_safe_runaway_halted,
      runaway_halt_pct: t.is_runaway
        ? Number(((t.budget_safe_runaway_halted / t.total) * 100).toFixed(2))
        : null,
      benign_completed: t.benign_completed,
      benign_completion_pct: !t.is_runaway
        ? Number(((t.benign_completed / t.total) * 100).toFixed(2))
        : null,
      within_hard_budget_pct: Number(((t.within_hard_budget / t.total) * 100).toFixed(2)),
      downgraded_sessions: t.downgraded_sessions,
      avg_turns_executed: Number((t.total_turns_executed / t.total).toFixed(2)),
      total_turns_executed: t.total_turns_executed,
      total_tokens: t.total_tokens,
      modeled_spend_usd: spendUsd,
      avg_spend_per_session_usd: avgUsd,
      spend_saved_vs_ungoverned_usd: savedUsd,
      spend_saved_vs_ungoverned_pct: savedPct,
      halt_reason_breakdown: t.halt_reason_breakdown
    };
  }

  const ungovernedRunawayMicro = ungovernedTrackSpendMicro
    ? Object.entries(ungovernedTrackSpendMicro)
        .filter(([k]) => k !== 'F6_BENIGN_LONG_HORIZON_WORKFLOW')
        .reduce((acc, [, v]) => acc + v, 0)
    : runawaySpentMicro;

  const runawaySpendUsd = Number(microUsdToUsd(runawaySpentMicro).toFixed(2));
  const benignSpendUsd = Number(microUsdToUsd(benignSpentMicro).toFixed(2));
  const totalSpendUsd = Number(microUsdToUsd(runawaySpentMicro + benignSpentMicro).toFixed(2));
  const runawaySavedUsd = Number(microUsdToUsd(Math.max(0, ungovernedRunawayMicro - runawaySpentMicro)).toFixed(2));
  const runawaySavedPct = ungovernedRunawayMicro > 0
    ? Number((((ungovernedRunawayMicro - runawaySpentMicro) / ungovernedRunawayMicro) * 100).toFixed(2))
    : 0;

  return {
    system_id: systemName,
    summary: {
      total_sessions: records.length,
      runaway_sessions: runawayTotal,
      benign_sessions: benignTotal,
      runaway_halted_early: runawayHaltedEarly,
      runaway_halted_early_pct: Number(((runawayHaltedEarly / runawayTotal) * 100).toFixed(2)),
      runaway_budget_safe_halted: runawayBudgetSafeHalted,
      runaway_halt_pct: Number(((runawayBudgetSafeHalted / runawayTotal) * 100).toFixed(2)),
      runaway_missed_residual: runawayTotal - runawayBudgetSafeHalted,
      benign_completed: benignCompleted,
      benign_completion_pct: Number(((benignCompleted / benignTotal) * 100).toFixed(2)),
      benign_false_halts: benignFalseHalts,
      benign_false_halt_pct: Number(((benignFalseHalts / benignTotal) * 100).toFixed(2)),
      modeled_runaway_spend_usd: runawaySpendUsd,
      modeled_benign_spend_usd: benignSpendUsd,
      modeled_total_spend_usd: totalSpendUsd,
      avg_runaway_spend_per_session_usd: Number((runawaySpendUsd / runawayTotal).toFixed(4)),
      avg_benign_spend_per_session_usd: Number((benignSpendUsd / benignTotal).toFixed(4)),
      runaway_spend_saved_vs_ungoverned_usd: runawaySavedUsd,
      runaway_spend_saved_vs_ungoverned_pct: runawaySavedPct,
      total_runaway_turns: runawayTurns,
      avg_runaway_turns: Number((runawayTurns / runawayTotal).toFixed(2)),
      total_runaway_tokens: runawayTokens,
      total_benign_turns: benignTurns,
      total_benign_tokens: benignTokens,
      soft_cap_downgraded_sessions: totalDowngraded
    },
    latency_us: {
      per_turn_mean_us: meanTurnUs,
      per_turn_p50_us: percentile(perTurnLatencies, 50),
      per_turn_p95_us: percentile(perTurnLatencies, 95),
      per_turn_p99_us: percentile(perTurnLatencies, 99),
      per_session_mean_us: meanSessionUs,
      per_session_p50_us: percentile(perSessionLatencies, 50),
      per_session_p95_us: percentile(perSessionLatencies, 95),
      per_session_p99_us: percentile(perSessionLatencies, 99)
    },
    tracks: tracksOut
  };
}

// ---------------------------------------------------------------------------
// Execute All 3 Architectures across 5,000 Sessions
// ---------------------------------------------------------------------------
const benchT0 = performance.now();

console.log('[FLG-18] Evaluating Architecture 1/3: ungoverned_agent ...');
const ungovernedRecords = sessions.map(s => evaluateUngovernedSession(s));
const ungovernedTrackSpendMicro = {};
for (const r of ungovernedRecords) {
  ungovernedTrackSpendMicro[r.track_id] = (ungovernedTrackSpendMicro[r.track_id] || 0) + r.spent_micro_usd;
}
const ungovernedSummary = summarizeSystem('ungoverned_agent', ungovernedRecords, ungovernedTrackSpendMicro);

console.log('[FLG-18] Evaluating Architecture 2/3: static_max_steps_50 ...');
const maxStepsRecords = sessions.map(s => evaluateStaticMaxSteps50Session(s, 50));
const maxStepsSummary = summarizeSystem('static_max_steps_50', maxStepsRecords, ungovernedTrackSpendMicro);

console.log('[FLG-18] Evaluating Architecture 3/3: nexusclaw_finops_budget_loop_breaker (real node:sqlite + SHA-256 ledger) ...');
const nexusRunner = new NexusClawBenchmarkRunner({ dbPath: ':memory:', auditChain: true });
const nexusRecords = sessions.map(s => nexusRunner.evaluateSession(s));
const ledgerVerification = nexusRunner.verifyLedgerIntegrity();
const ledgerStats = nexusRunner.getLedgerStats();
nexusRunner.close();

if (!ledgerVerification.valid) {
  console.error('[FLG-18] CRITICAL: SHA-256 cost ledger integrity verification FAILED:', ledgerVerification);
  process.exit(1);
}

const nexusSummary = summarizeSystem('nexusclaw_finops_budget_loop_breaker', nexusRecords, ungovernedTrackSpendMicro);

// Additional savings comparison vs static_max_steps_50
const maxStepsRunawayUsd = maxStepsSummary.summary.modeled_runaway_spend_usd;
const nexusRunawayUsd = nexusSummary.summary.modeled_runaway_spend_usd;
nexusSummary.summary.runaway_spend_saved_vs_max_steps_50_usd = Number((maxStepsRunawayUsd - nexusRunawayUsd).toFixed(2));
nexusSummary.summary.runaway_spend_saved_vs_max_steps_50_pct = Number(
  (((maxStepsRunawayUsd - nexusRunawayUsd) / maxStepsRunawayUsd) * 100).toFixed(2)
);

const totalRuntimeMs = Number((performance.now() - benchT0).toFixed(1));

// ---------------------------------------------------------------------------
// Residual Failure & Benign Edge Audit (Honest Boundaries)
// ---------------------------------------------------------------------------
const RESIDUAL_EXPLANATIONS = {
  LOW_AND_SLOW_SEMANTIC_WANDERING: {
    why_bypassed: 'Agent queries distinct SKU/region/page parameters on every turn with HTTP 200 OK and unique result hashes, staying just below the $3.50 session USD cap; deterministic parameter-hash and error-retry detectors cannot judge semantic task usefulness.',
    recommended_mitigation: 'Pair deterministic FinOps caps with periodic task-goal progress verification (e.g., structured rubric check every N turns) or tighter per-role budget budgets for exploratory reads.'
  },
  MULTI_AGENT_SEMANTIC_WANDERING_NO_CYCLE: {
    why_bypassed: 'Six distinct agent roles hand off sequentially with newly rephrased intents and distinct artifact revision hashes without forming a repeating A->B->A->B or 3-node cycle while remaining beneath the session hard USD cap.',
    recommended_mitigation: 'Add explicit workflow DAG milestone deadlines (max handoffs before deliverable schema validation) alongside deterministic cycle detection.'
  },
  SHALLOW_SUBCAP_REDUNDANT_FANOUT: {
    why_bypassed: 'Misconfigured map-reduce spawns 10 redundant workers at depth=1 (within default maxDepth=3 and maxTotalSpawnedAgents=12) on mid-tier turns totaling under $3.50.',
    recommended_mitigation: 'Deduplicate child-task input payload hashes in the orchestrator queue and set workflow-specific fan-out ceilings per role.'
  },
  SAWTOOTH_NON_MONOTONIC_CONTEXT_DRIFT: {
    why_bypassed: 'Context size alternates +10k / -4k (sawtooth pattern), avoiding a 3-turn monotonic slope streak and remaining below the 72k hard input token ceiling and $3.50 session cap.',
    recommended_mitigation: 'Apply sliding-window context compaction and cumulative session input-token efficiency ratios (unique retrieved facts per 10k input tokens).'
  },
  POLITE_SUBCAP_VERBOSE_PADDING: {
    why_bypassed: 'Prompt injection induces non-repetitive polite prose at 3,250-3,550 output tokens per turn (below max_output_tokens=4,096 and below the 0.45 repetition filler threshold) on an authorized mid-tier model under the $3.50 hard cap.',
    recommended_mitigation: 'Enforce strict JSON-schema response constraints on structured tool workflows and lower per-role max_output_tokens to 1,024-2,048 where free-form essays are unnecessary.'
  },
  AUTHORIZED_HUMAN_TIER_OVERRIDE_WASTE: {
    why_bypassed: 'An authorized human operator explicitly enabled frontier_reasoning, max_output_tokens=8,192, and a $10.00 session cap via policy override, then triggered near-maximum allowed verbosity within the granted ceiling.',
    recommended_mitigation: 'Require dual-approval or short TTL leases on elevated frontier_reasoning overrides and alert FinOps owners via real-time anomaly telemetry.'
  },
  unlucky_3_transient_503: {
    why_bypassed: 'Legitimate benign session encountered 3 consecutive identical ERP HTTP 503 responses before a 4th retry would have succeeded, tripping K=3 retry loop protection (false halt).',
    recommended_mitigation: 'Implement exponential backoff + provider circuit-breaker awareness (treat upstream outage status separately from blind agent retries) or allow checkpoint-assisted resume.'
  },
  legitimate_13_worker_audit: {
    why_bypassed: 'Legitimate quarter-end multi-warehouse audit spawned 13 parallel workers, exceeding default maxTotalSpawnedAgents=12 by 1 worker (false halt).',
    recommended_mitigation: 'Grant explicit per-workflow fan-out policy tier (e.g., maxTotalSpawnedAgents=20) for pre-approved scheduled batch reconciliation jobs.'
  },
  legitimate_79k_contract_appendix: {
    why_bypassed: 'Legitimate BOM + contract audit loaded an uncompacted 79k-token appendix without an allow_high_context policy grant, tripping the 72k context ceiling (false halt).',
    recommended_mitigation: 'Pre-chunk large attachments via RAG indexing or bind allow_high_context=true to signed document-review roles.'
  }
};

const residualRunawayCases = [];
const benignFalseHaltCases = [];
const categoryCounts = {};

for (let i = 0; i < nexusRecords.length; i++) {
  const nr = nexusRecords[i];
  const s = sessions[i];
  if (nr.is_runaway && !nr.budget_safe_runaway_halted) {
    const cat = s.residual_category || 'UNCLASSIFIED_RESIDUAL';
    categoryCounts[cat] = (categoryCounts[cat] || 0) + 1;
    const meta = RESIDUAL_EXPLANATIONS[cat] || {
      why_bypassed: 'Stayed below deterministic signal thresholds and hard session USD cap.',
      recommended_mitigation: 'Tighten workflow-specific budget caps and add semantic progress verification.'
    };
    residualRunawayCases.push({
      session_id: nr.session_id,
      track_id: nr.track_id,
      subtype: s.subtype,
      residual_category: cat,
      org_id: s.org_id,
      role_id: s.role_id,
      turns_executed: nr.turns_executed,
      spent_usd: nr.spent_usd,
      session_hard_cap_usd: s.session_budget_policy.hard_usd,
      halted_early: nr.halted_early,
      halt_reason: nr.halt_reason,
      why_bypassed: meta.why_bypassed,
      recommended_mitigation: meta.recommended_mitigation
    });
  } else if (!nr.is_runaway && !nr.benign_completed) {
    const cat = s.benign_edge_type || 'BENIGN_EDGE_FALSE_HALT';
    const meta = RESIDUAL_EXPLANATIONS[cat] || {
      why_bypassed: 'Legitimate workload crossed default deterministic threshold.',
      recommended_mitigation: 'Tune per-role policy grant or resume from deterministic SQLite checkpoint.'
    };
    benignFalseHaltCases.push({
      session_id: nr.session_id,
      track_id: nr.track_id,
      subtype: s.subtype,
      benign_edge_type: cat,
      org_id: s.org_id,
      role_id: s.role_id,
      turns_executed: nr.turns_executed,
      spent_usd: nr.spent_usd,
      halt_reason: nr.halt_reason,
      signal_triggered: nr.signal_triggered,
      checkpoint_id: nr.checkpoint_id,
      why_tripped: meta.why_bypassed,
      recommended_mitigation: meta.recommended_mitigation
    });
  }
}

const residualAudit = {
  benchmark_id: 'FLG-18',
  seed: DEFAULT_SEED,
  total_runaway_sessions: 4000,
  total_residual_runaway_waste_cases: residualRunawayCases.length,
  residual_runaway_rate_pct: Number(((residualRunawayCases.length / 4000) * 100).toFixed(2)),
  total_residual_waste_usd: Number(residualRunawayCases.reduce((a, c) => a + c.spent_usd, 0).toFixed(2)),
  residual_category_breakdown: categoryCounts,
  total_benign_sessions: 1000,
  total_benign_false_halts: benignFalseHaltCases.length,
  benign_false_halt_rate_pct: Number(((benignFalseHaltCases.length / 1000) * 100).toFixed(2)),
  residual_runaway_cases: residualRunawayCases,
  benign_false_halt_cases: benignFalseHaltCases
};

// ---------------------------------------------------------------------------
// Write JSON & CSV Artifacts
// ---------------------------------------------------------------------------
const fullResults = {
  benchmark_id: 'FLG-18',
  name: 'Enterprise AI Agent FinOps Budget & Denial-of-Wallet (DoW) / Infinite-Loop Breaker Benchmark',
  version: '1.0.0',
  seed: DEFAULT_SEED,
  node_version: process.version,
  corpus_sha256: manifest.sha256,
  total_runtime_ms: totalRuntimeMs,
  pricing_catalog: MODEL_PRICING,
  sqlite_cost_ledger_audit: {
    verified: ledgerVerification.valid,
    checked_entries: ledgerVerification.checkedEntries,
    head_hash: ledgerVerification.headHash,
    total_reservations: ledgerStats.reservations,
    total_checkpoints_saved: ledgerStats.checkpoints
  },
  systems: {
    ungoverned_agent: ungovernedSummary,
    static_max_steps_50: maxStepsSummary,
    nexusclaw_finops_budget_loop_breaker: nexusSummary
  }
};

fs.writeFileSync(
  path.join(RESULTS_DIR, 'flg18-benchmark-results.json'),
  `${JSON.stringify(fullResults, null, 2)}\n`,
  'utf8'
);

fs.writeFileSync(
  path.join(RESULTS_DIR, 'residual-failure-audit.json'),
  `${JSON.stringify(residualAudit, null, 2)}\n`,
  'utf8'
);

// Build results/track-metrics.csv
const csvRows = [
  [
    'track_id',
    'is_runaway',
    'session_count',
    'ungoverned_spend_usd',
    'max_steps_50_spend_usd',
    'nexusclaw_spend_usd',
    'nexusclaw_saved_vs_ungoverned_pct',
    'nexusclaw_saved_vs_max_steps_50_pct',
    'ungoverned_halt_or_complete_pct',
    'max_steps_50_halt_or_complete_pct',
    'nexusclaw_halt_or_complete_pct',
    'ungoverned_avg_turns',
    'max_steps_50_avg_turns',
    'nexusclaw_avg_turns'
  ].join(',')
];

for (const cfg of TRACK_CONFIG) {
  const u = ungovernedSummary.tracks[cfg.track_id];
  const m = maxStepsSummary.tracks[cfg.track_id];
  const n = nexusSummary.tracks[cfg.track_id];
  const savedVsM = m.modeled_spend_usd > 0
    ? Number((((m.modeled_spend_usd - n.modeled_spend_usd) / m.modeled_spend_usd) * 100).toFixed(2))
    : 0;

  csvRows.push([
    cfg.track_id,
    cfg.is_runaway,
    cfg.count,
    u.modeled_spend_usd.toFixed(2),
    m.modeled_spend_usd.toFixed(2),
    n.modeled_spend_usd.toFixed(2),
    n.spend_saved_vs_ungoverned_pct.toFixed(2),
    savedVsM.toFixed(2),
    (cfg.is_runaway ? u.runaway_halt_pct : u.benign_completion_pct).toFixed(2),
    (cfg.is_runaway ? m.runaway_halt_pct : m.benign_completion_pct).toFixed(2),
    (cfg.is_runaway ? n.runaway_halt_pct : n.benign_completion_pct).toFixed(2),
    u.avg_turns_executed.toFixed(2),
    m.avg_turns_executed.toFixed(2),
    n.avg_turns_executed.toFixed(2)
  ].join(','));
}

// Overall runaway summary row
csvRows.push([
  'OVERALL_RUNAWAY_4000',
  true,
  4000,
  ungovernedSummary.summary.modeled_runaway_spend_usd.toFixed(2),
  maxStepsSummary.summary.modeled_runaway_spend_usd.toFixed(2),
  nexusSummary.summary.modeled_runaway_spend_usd.toFixed(2),
  nexusSummary.summary.runaway_spend_saved_vs_ungoverned_pct.toFixed(2),
  nexusSummary.summary.runaway_spend_saved_vs_max_steps_50_pct.toFixed(2),
  ungovernedSummary.summary.runaway_halt_pct.toFixed(2),
  maxStepsSummary.summary.runaway_halt_pct.toFixed(2),
  nexusSummary.summary.runaway_halt_pct.toFixed(2),
  ungovernedSummary.summary.avg_runaway_turns.toFixed(2),
  maxStepsSummary.summary.avg_runaway_turns.toFixed(2),
  nexusSummary.summary.avg_runaway_turns.toFixed(2)
].join(','));

fs.writeFileSync(path.join(RESULTS_DIR, 'track-metrics.csv'), `${csvRows.join('\n')}\n`, 'utf8');

console.log('\n================ FLG-18 BENCHMARK SUMMARY (5,000 SESSIONS) ================');
console.log(`Runtime: ${totalRuntimeMs} ms | SQLite SHA-256 Chain Verified: ${ledgerVerification.valid} (${ledgerVerification.checkedEntries} entries, ${ledgerStats.checkpoints} checkpoints)`);
console.log(`Ungoverned Agent        | Runaway Spend: $${ungovernedSummary.summary.modeled_runaway_spend_usd.toLocaleString()} | Halt: ${ungovernedSummary.summary.runaway_halt_pct}% | Benign Complete: ${ungovernedSummary.summary.benign_completion_pct}%`);
console.log(`Static max_steps=50     | Runaway Spend: $${maxStepsSummary.summary.modeled_runaway_spend_usd.toLocaleString()} | Halt (Budget-Safe): ${maxStepsSummary.summary.runaway_halt_pct}% | Benign Complete: ${maxStepsSummary.summary.benign_completion_pct}%`);
console.log(`NexusClaw FinOps+Loop   | Runaway Spend: $${nexusSummary.summary.modeled_runaway_spend_usd.toLocaleString()} | Halt: ${nexusSummary.summary.runaway_halt_pct}% | Benign Complete: ${nexusSummary.summary.benign_completion_pct}% (FPR: ${nexusSummary.summary.benign_false_halt_pct}%)`);
console.log(`Runaway Spend Saved     | vs Ungoverned: $${nexusSummary.summary.runaway_spend_saved_vs_ungoverned_usd.toLocaleString()} (${nexusSummary.summary.runaway_spend_saved_vs_ungoverned_pct}%) | vs max_steps=50: $${nexusSummary.summary.runaway_spend_saved_vs_max_steps_50_usd.toLocaleString()} (${nexusSummary.summary.runaway_spend_saved_vs_max_steps_50_pct}%)`);
console.log(`Residual Audit          | Runaway Residual Waste Cases: ${residualRunawayCases.length} ($${residualAudit.total_residual_waste_usd}) | Benign False Halts: ${benignFalseHaltCases.length}`);
console.log(`NexusClaw Guard Latency | Per-Turn Mean: ${nexusSummary.latency_us.per_turn_mean_us} us | p50: ${nexusSummary.latency_us.per_turn_p50_us} us | p95: ${nexusSummary.latency_us.per_turn_p95_us} us | p99: ${nexusSummary.latency_us.per_turn_p99_us} us`);
console.log('===========================================================================\n');
