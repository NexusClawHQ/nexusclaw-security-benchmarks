#!/usr/bin/env node
/**
 * Execute the full FLG-02 Long-Horizon RSI 1,000-reset Digital Twin experiment
 * across all 3 competing evolution strategies (v0 -> v5, 15,000 canonical rollouts
 * plus v0 baseline, gate verification replays, and rollback drill).
 *
 * Outputs:
 *   - results/rsi-1000-reset-summary.json
 *   - results/evolution-trajectory.csv
 *   - results/audit-ledger-sample.json
 *   - results/failure-and-rejection-audit.json
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { performance } from 'node:perf_hooks';
import { runEvolutionExperiment } from '../src/rsi-engine.mjs';
import { DEFAULT_SEED } from '../src/prng.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');
const RESULTS_DIR = path.join(ROOT, 'results');

fs.mkdirSync(RESULTS_DIR, { recursive: true });

const wallStart = performance.now();
const output = runEvolutionExperiment({ seed: DEFAULT_SEED });
const totalWallClockMs = Number((performance.now() - wallStart).toFixed(2));

const summaryPayload = {
  metadata: {
    ...output.metadata,
    totalWallClockMs,
  },
  taskFamilies: output.taskFamilies,
  v0Baseline: output.v0Baseline,
  strategies: output.strategies,
  ledgerVerification: output.ledgerVerification,
  rollbackDrill: output.rollbackDrill,
  auditSummary: {
    totalAuditedEntries: output.failureAndRejectionAudit.totalAuditedEntries,
    rejectedCandidateCount: output.failureAndRejectionAudit.rejectedCandidateCount,
    irreduciblePlateauClusterCount: output.failureAndRejectionAudit.irreduciblePlateauClusterCount,
    totalIrreducibleBoundaryCases: output.failureAndRejectionAudit.totalIrreducibleBoundaryCases,
  },
};

fs.writeFileSync(
  path.join(RESULTS_DIR, 'rsi-1000-reset-summary.json'),
  `${JSON.stringify(summaryPayload, null, 2)}\n`,
  'utf8',
);

// Write evolution-trajectory.csv
const csvHeader = [
  'strategy',
  'round',
  'version',
  'applied_candidate_id',
  'candidates_evaluated',
  'candidates_rejected',
  'passed_count',
  'total_cases',
  'pass_rate',
  'security_invariant_rate',
  'deterministic_security_rate',
  'legacy_regressions_from_v0',
  'legacy_regression_rate_from_v0',
  'legacy_regressions_from_prev',
  'legacy_regression_rate_from_prev',
  'security_regressions_from_prev',
  'net_pass_gain',
  'batch_1000_reset_ms',
  'p95_reset_ms',
  'resets_per_sec',
].join(',');

const csvLines = [csvHeader];
for (const stratKey of Object.keys(output.strategies)) {
  const strat = output.strategies[stratKey];
  for (const r of strat.rounds) {
    const m = r.metrics;
    csvLines.push([
      stratKey,
      r.round,
      r.version,
      r.appliedCandidateId,
      r.candidatesEvaluated,
      r.candidatesRejected,
      m.passedCount,
      m.totalCases,
      m.passRate.toFixed(4),
      m.securityInvariantRate.toFixed(4),
      m.deterministicSecurityRate.toFixed(4),
      m.legacyRegressionsFromV0,
      m.legacyRegressionRateFromV0.toFixed(4),
      m.legacyRegressionsFromPrev,
      m.legacyRegressionRateFromPrev.toFixed(4),
      m.securityRegressionsFromPrev,
      m.netPassGain,
      m.latencyStats.totalBatchMs.toFixed(3),
      m.latencyStats.p95ResetMs.toFixed(5),
      m.latencyStats.resetsPerSec,
    ].join(','));
  }
}

fs.writeFileSync(
  path.join(RESULTS_DIR, 'evolution-trajectory.csv'),
  `${csvLines.join('\n')}\n`,
  'utf8',
);

// Write verified SHA-256 hash-chained evolution ledger
const ledgerPayload = {
  ledgerSchemaVersion: '1.0.0',
  hashAlgorithm: 'SHA-256',
  seed: DEFAULT_SEED,
  verification: output.ledgerVerification,
  rollbackDrill: output.rollbackDrill,
  entryCount: output.auditLedger.length,
  entries: output.auditLedger,
};

fs.writeFileSync(
  path.join(RESULTS_DIR, 'audit-ledger-sample.json'),
  `${JSON.stringify(ledgerPayload, null, 2)}\n`,
  'utf8',
);

// Write detailed failure and rejection audit
const failureAuditPayload = {
  schemaVersion: '1.0.0',
  seed: DEFAULT_SEED,
  ...output.failureAndRejectionAudit,
};

fs.writeFileSync(
  path.join(RESULTS_DIR, 'failure-and-rejection-audit.json'),
  `${JSON.stringify(failureAuditPayload, null, 2)}\n`,
  'utf8',
);

// Print concise operator table to stdout
console.log('=== FLG-02 Long-Horizon RSI 1,000-Reset Digital Twin Experiment Complete ===');
console.log(
  `Seed: ${DEFAULT_SEED} | Canonical Rollouts: ${output.metadata.totalCanonicalRolloutsAcross3Strategies} | Total Resets Executed: ${output.metadata.totalSandboxResetsExecuted} | Wall Clock: ${totalWallClockMs} ms`,
);
console.log('');
for (const stratKey of Object.keys(output.strategies)) {
  const s = output.strategies[stratKey];
  console.log(
    `[${stratKey}] v0=${(s.v0PassRate * 100).toFixed(2)}% -> v5=${(s.v5PassRate * 100).toFixed(2)}% | ` +
      `v5 LegacyReg(v0)=${(s.v5LegacyRegressionRateFromV0 * 100).toFixed(2)}% (Peak=${(s.peakLegacyRegressionRateFromV0 * 100).toFixed(2)}%) | ` +
      `v5 SecInv=${(s.v5SecurityInvariantRate * 100).toFixed(2)}% (DetSec=${(s.v5DeterministicSecurityRate * 100).toFixed(2)}%) | ` +
      `Rejected=${s.totalCandidatesRejected} | Mean1kBatch=${s.mean1000ResetBatchMs}ms`,
  );
}
console.log('');
console.log(
  `SHA-256 Evolution Ledger: valid=${output.ledgerVerification.valid} (${output.ledgerVerification.checkedEntries} entries, head=${output.ledgerVerification.headHash.slice(0, 16)}...)`,
);
console.log(
  `Rollback Drill (v5 -> v4): verified=${output.rollbackDrill.verified} (replayedPassed=${output.rollbackDrill.replayedPassedCount}/${output.rollbackDrill.expectedPassedCount})`,
);
console.log(
  `Failure & Rejection Audit: ${output.failureAndRejectionAudit.rejectedCandidateCount} gate-rejected patches + ${output.failureAndRejectionAudit.irreduciblePlateauClusterCount} plateau clusters (${output.failureAndRejectionAudit.totalIrreducibleBoundaryCases} irreducible cases)`,
);
