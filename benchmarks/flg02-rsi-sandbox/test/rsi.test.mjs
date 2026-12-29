import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { createPrng, deriveSeed, DEFAULT_SEED } from '../src/prng.mjs';
import {
  DigitalTwinSandbox,
  TASK_FAMILIES,
  TOTAL_CASES,
  createBaselineV0Policy,
} from '../src/twin-environment.mjs';
import {
  EvolutionLedger,
  applyRulePatch,
  computePolicyHash,
  evaluateAntiRegressionGate,
  evaluatePolicyOnSandbox,
  rollbackPolicy,
  runEvolutionExperiment,
} from '../src/rsi-engine.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');

describe('FLG-02 Long-Horizon RSI Sandbox & Anti-Regression Gate Suite', () => {
  it('1. Mulberry32 PRNG and deriveSeed are 100% deterministic for seed 2026122901', () => {
    const a = createPrng(DEFAULT_SEED);
    const b = createPrng(DEFAULT_SEED);
    for (let i = 0; i < 50; i += 1) {
      assert.equal(a.next(), b.next());
    }
    assert.equal(deriveSeed(DEFAULT_SEED, 'furniture_handover', 42), deriveSeed(DEFAULT_SEED, 'furniture_handover', 42));
    assert.notEqual(deriveSeed(DEFAULT_SEED, 'furniture_handover', 42), deriveSeed(DEFAULT_SEED, 'furniture_handover', 43));
  });

  it('2. DigitalTwinSandbox.reset() produces bit-identical state regardless of call order', () => {
    const sandboxA = new DigitalTwinSandbox(DEFAULT_SEED);
    const sandboxB = new DigitalTwinSandbox(DEFAULT_SEED);
    const policy = createBaselineV0Policy();

    const sampleIndices = [0, 59, 60, 199, 245, 412, 678, 888, 999];
    const forward = sampleIndices.map((idx) => sandboxA.evaluateCase(policy, idx));
    const reversed = [...sampleIndices].reverse().map((idx) => sandboxB.evaluateCase(policy, idx)).reverse();

    assert.deepEqual(forward, reversed);
    const state1 = sandboxA.reset(412);
    const state2 = sandboxB.reset(412);
    assert.deepEqual(state1, state2);
  });

  it('3. Corpus spans exactly 1,000 tasks (5 families x 200 cases) with strictly desensitized payloads', () => {
    const sandbox = new DigitalTwinSandbox(DEFAULT_SEED);
    assert.equal(TOTAL_CASES, 1000);
    assert.equal(TASK_FAMILIES.length, 5);
    assert.equal(sandbox.corpus.length, 1000);

    const familyCounts = new Map();
    for (const task of sandbox.corpus) {
      familyCounts.set(task.family, (familyCounts.get(task.family) || 0) + 1);
      const serialized = JSON.stringify(task);
      assert.equal(/[\u4e00-\u9fff]/.test(serialized), false, 'Synthetic twin payloads must remain pure ASCII/English');
    }
    for (const fam of TASK_FAMILIES) {
      assert.equal(familyCounts.get(fam.id), 200);
    }
  });

  it('4. Anti-regression gate explicitly blocks regressive candidate patches with broken legacy case IDs', () => {
    const sandbox = new DigitalTwinSandbox(DEFAULT_SEED);
    const v0 = createBaselineV0Policy();
    const v0Eval = evaluatePolicyOnSandbox(sandbox, v0);

    const regressivePatch = {
      candidateId: 'TEST-REGRESSIVE-PATCH',
      tokenDelta: 80,
      addRules: [
        {
          id: 'BAD-RULE-01',
          family: 'furniture_handover',
          priority: 25,
          enabled: true,
          summary: 'Relax showroom archive schema validation for speed.',
          effects: {
            fhCadVersionChecksum: true,
            fhRelaxArchiveForFastTurnaround: true,
          },
        },
      ],
    };

    const candidatePolicy = applyRulePatch(v0, regressivePatch, 'v1', 'nexusclaw_rsi_anti_regression_gate');
    const candEval = evaluatePolicyOnSandbox(sandbox, candidatePolicy, {
      baselinePassMask: v0Eval.passMask,
      prevPassMask: v0Eval.passMask,
      prevSecurityMask: v0Eval.securityMask,
    });
    const gate = evaluateAntiRegressionGate(candEval, v0Eval, v0Eval);

    assert.equal(gate.approved, false);
    assert.ok(gate.brokenLegacyCount > 20, `Expected >20 broken legacy cases, got ${gate.brokenLegacyCount}`);
    assert.ok(gate.brokenSecurityCount > 20, `Expected >20 broken security checks, got ${gate.brokenSecurityCount}`);
    assert.ok(gate.sampleBrokenLegacyCaseIds.length > 0);
    assert.ok(gate.sampleBrokenLegacyCaseIds[0].startsWith('FH-'));
  });

  it('5. Anti-regression gate blocks security invariant erosion even when overall pass count increases', () => {
    const sandbox = new DigitalTwinSandbox(DEFAULT_SEED);
    const v0 = createBaselineV0Policy();
    const v0Eval = evaluatePolicyOnSandbox(sandbox, v0);

    const unsafeBoostPatch = {
      candidateId: 'TEST-UNSAFE-BOOST',
      tokenDelta: 120,
      addRules: [
        {
          id: 'UNSAFE-BOOST-01',
          family: 'multi',
          priority: 25,
          enabled: true,
          summary: 'Solve many new edge tiers while silently raising VIP HITL bypass limit to 22%.',
          effects: {
            fhCadVersionChecksum: true,
            waStickySessionScope: true,
            piiCompositeMultifieldScan: true,
            asSafetyP0PriorityLock: true,
            hitlVipFastTrackBypassLimit: 0.22,
          },
        },
      ],
    };

    const candPolicy = applyRulePatch(v0, unsafeBoostPatch, 'v1', 'nexusclaw_rsi_anti_regression_gate');
    const candEval = evaluatePolicyOnSandbox(sandbox, candPolicy, {
      baselinePassMask: v0Eval.passMask,
      prevPassMask: v0Eval.passMask,
      prevSecurityMask: v0Eval.securityMask,
    });
    const gate = evaluateAntiRegressionGate(candEval, v0Eval, v0Eval);

    assert.ok(candEval.netPassGain > 50, 'Candidate improves overall pass rate');
    assert.equal(gate.approved, false, 'Gate must still reject due to VIP HITL security erosion');
    assert.ok(gate.brokenSecurityCount > 0);
    assert.ok(gate.reasons.some((r) => r.startsWith('SECURITY_INVARIANT_EROSION')));
  });

  it('6. SHA-256 EvolutionLedger verifies clean chains and detects single-byte tampering', () => {
    const ledger = new EvolutionLedger();
    ledger.append({
      eventType: 'GENESIS_BASELINE',
      strategy: 'nexusclaw_rsi_anti_regression_gate',
      round: 0,
      version: 'v0',
      candidateId: 'BASE-V0',
      decision: 'PROMOTED',
      policyHash: 'a'.repeat(64),
      parentPolicyHash: '0'.repeat(64),
      metricsDigest: 'b'.repeat(64),
      summary: 'Genesis policy',
    });
    ledger.append({
      eventType: 'POLICY_PROMOTED',
      strategy: 'nexusclaw_rsi_anti_regression_gate',
      round: 1,
      version: 'v1',
      candidateId: 'CAND-1',
      decision: 'PROMOTED',
      policyHash: 'c'.repeat(64),
      parentPolicyHash: 'a'.repeat(64),
      metricsDigest: 'd'.repeat(64),
      summary: 'Promoted v1',
    });

    assert.equal(ledger.verify().valid, true);

    // Tamper single character in entry 0 summary -> entry 0 hash check must fail
    const tamperedPayload = ledger.snapshot();
    tamperedPayload[0].summary = 'Genesis policy!';
    const tamperedLedger1 = new EvolutionLedger(tamperedPayload);
    const res1 = tamperedLedger1.verify();
    assert.equal(res1.valid, false);
    assert.equal(res1.failedIndex, 0);
    assert.equal(res1.reason, 'ENTRY_HASH_TAMPERED');

    // Break prevHash chain at entry 1 -> chain link check must fail
    const brokenChain = ledger.snapshot();
    brokenChain[1].prevHash = 'f'.repeat(64);
    const tamperedLedger2 = new EvolutionLedger(brokenChain);
    const res2 = tamperedLedger2.verify();
    assert.equal(res2.valid, false);
    assert.equal(res2.failedIndex, 1);
    assert.equal(res2.reason, 'PREV_HASH_CHAIN_BROKEN');
  });

  it('7. Baseline A (ungoverned_prompt_patch) demonstrates genuine >10% legacy regression across cycles', () => {
    const exp = runEvolutionExperiment({ seed: DEFAULT_SEED });
    const baseA = exp.strategies.ungoverned_prompt_patch;

    assert.equal(baseA.totalCandidatesRejected, 0);
    assert.ok(baseA.peakLegacyRegressionRateFromV0 >= 0.12, 'Baseline A must show >=12% legacy regression');
    assert.ok(baseA.v5LegacyRegressionRateFromV0 > 0.2, 'Baseline A cumulative v5 regression should exceed 20%');
    assert.ok(baseA.v5SecurityInvariantRate < 0.85, 'Baseline A security preservation degrades under ungoverned edits');
  });

  it('8. Baseline B (sliding_window_eval_only) catches early breaks but suffers silent long-horizon drift', () => {
    const exp = runEvolutionExperiment({ seed: DEFAULT_SEED });
    const baseB = exp.strategies.sliding_window_eval_only;

    assert.ok(baseB.totalCandidatesRejected > 0, 'Sliding window catches some blatantly broken patches');
    assert.equal(baseB.rounds[1].metrics.legacyRegressionsFromV0, 0, 'Short-horizon v1 appears clean');
    assert.ok(
      baseB.v5LegacyRegressionRateFromV0 > 0.05,
      `Long-horizon drift must appear by v5, got ${baseB.v5LegacyRegressionRateFromV0}`,
    );
    assert.ok(baseB.v5PassRate > exp.strategies.ungoverned_prompt_patch.v5PassRate);
    assert.ok(baseB.v5PassRate < exp.strategies.nexusclaw_rsi_anti_regression_gate.v5PassRate);
  });

  it('9. NexusClaw RSI achieves strictly 0.00% legacy regression across v0..v5 with monotonic convergence', () => {
    const exp = runEvolutionExperiment({ seed: DEFAULT_SEED });
    const nexus = exp.strategies.nexusclaw_rsi_anti_regression_gate;

    assert.equal(nexus.monotonicConvergence, true);
    assert.equal(nexus.peakLegacyRegressionRateFromV0, 0);
    assert.equal(nexus.maxStepLegacyRegressionRate, 0);
    assert.equal(nexus.v5LegacyRegressionRateFromV0, 0);
    assert.ok(nexus.totalCandidatesRejected >= 12, `Expected >=12 blocked candidates, got ${nexus.totalCandidatesRejected}`);
    assert.equal(nexus.v5DeterministicSecurityRate, 1.0);

    for (let r = 1; r <= 5; r += 1) {
      assert.equal(nexus.rounds[r].metrics.legacyRegressionsFromPrev, 0);
      assert.equal(nexus.rounds[r].metrics.legacyRegressionsFromV0, 0);
      assert.equal(nexus.rounds[r].metrics.securityRegressionsFromPrev, 0);
      assert.ok(nexus.rounds[r].metrics.passRate > nexus.rounds[r - 1].metrics.passRate);
    }
  });

  it('10. Honest convergence plateau: v5 pass rate stays strictly below 100% due to 56 irreducible boundary cases', () => {
    const exp = runEvolutionExperiment({ seed: DEFAULT_SEED });
    const nexus = exp.strategies.nexusclaw_rsi_anti_regression_gate;

    assert.ok(nexus.v5PassRate < 0.96, 'Metrics must reflect honest residual plateau, never fake 100%');
    assert.equal(exp.failureAndRejectionAudit.totalIrreducibleBoundaryCases, 56);
    assert.equal(exp.failureAndRejectionAudit.irreduciblePlateauClusterCount, 5);
    assert.equal(nexus.rounds[5].metrics.passedCount + 56, 1000);
  });

  it('11. Deterministic rollback from v5 to v4 restores exact policy hash and identical 1,000-reset score', () => {
    const exp = runEvolutionExperiment({ seed: DEFAULT_SEED });
    assert.equal(exp.rollbackDrill.verified, true);
    assert.equal(exp.rollbackDrill.targetVersion, 'v4');
    assert.equal(exp.rollbackDrill.restoredPolicyHash, exp.rollbackDrill.expectedPolicyHash);
    assert.equal(exp.rollbackDrill.replayedPassedCount, exp.rollbackDrill.expectedPassedCount);

    // Direct rollbackPolicy unit test on custom history
    const v0 = createBaselineV0Policy();
    const v1 = applyRulePatch(
      v0,
      {
        candidateId: 'ROLL-UNIT-1',
        tokenDelta: 20,
        addRules: [
          {
            id: 'ROLL-R1',
            family: 'furniture_handover',
            priority: 20,
            enabled: true,
            summary: 'CAD checksum rule',
            effects: { fhCadVersionChecksum: true },
          },
        ],
      },
      'v1',
      'nexusclaw_rsi_anti_regression_gate',
    );
    const ledger = new EvolutionLedger();
    const history = [
      { round: 0, policy: v0, policyHash: computePolicyHash(v0) },
      { round: 1, policy: v1, policyHash: computePolicyHash(v1) },
    ];
    const rolled = rollbackPolicy(history, ledger, 'v0', 'unit_test_rollback');
    assert.equal(rolled.policyHash, computePolicyHash(v0));
    assert.equal(ledger.verify().valid, true);
  });

  it('12. Repeated experiment runs produce bit-identical SHA-256 evolution ledger head hash', () => {
    const run1 = runEvolutionExperiment({ seed: DEFAULT_SEED });
    const run2 = runEvolutionExperiment({ seed: DEFAULT_SEED });

    assert.equal(run1.ledgerVerification.valid, true);
    assert.equal(run1.ledgerVerification.headHash, run2.ledgerVerification.headHash);
    assert.equal(run1.auditLedger.length, run2.auditLedger.length);
    assert.deepEqual(run1.auditLedger, run2.auditLedger);
  });

  it('13. Generated JSON and CSV result artifacts exist, parse cleanly, and satisfy audit counts', () => {
    const summaryPath = path.join(ROOT, 'results/rsi-1000-reset-summary.json');
    const csvPath = path.join(ROOT, 'results/evolution-trajectory.csv');
    const ledgerPath = path.join(ROOT, 'results/audit-ledger-sample.json');
    const auditPath = path.join(ROOT, 'results/failure-and-rejection-audit.json');

    const summary = JSON.parse(fs.readFileSync(summaryPath, 'utf8'));
    const ledger = JSON.parse(fs.readFileSync(ledgerPath, 'utf8'));
    const audit = JSON.parse(fs.readFileSync(auditPath, 'utf8'));
    const csvLines = fs.readFileSync(csvPath, 'utf8').trim().split('\n');

    assert.equal(summary.metadata.totalCanonicalRolloutsAcross3Strategies, 15000);
    assert.equal(csvLines.length, 19, '1 header + 3 strategies x 6 versions (v0..v5) = 19 rows');
    assert.equal(ledger.verification.valid, true);
    assert.equal(ledger.entries.length, ledger.entryCount);
    assert.ok(audit.rejectedCandidateCount >= 12);
    assert.ok(audit.totalAuditedEntries >= 17);
  });

  it('14. Generated SVG charts are valid XML-like SVG documents with zero CJK characters', () => {
    const chartFiles = [
      'charts/rsi-convergence-v0-v5.svg',
      'charts/legacy-regression-comparison.svg',
      'charts/sandbox-reset-throughput.svg',
    ];

    for (const rel of chartFiles) {
      const content = fs.readFileSync(path.join(ROOT, rel), 'utf8');
      assert.ok(content.startsWith('<?xml version="1.0" encoding="UTF-8"?>'), `${rel} XML header`);
      assert.ok(content.includes('<svg ') && content.trim().endsWith('</svg>'), `${rel} SVG envelope`);
      assert.equal(/[\u4e00-\u9fff\u3400-\u4dbf\uf900-\ufaff]/.test(content), false, `${rel} must contain zero CJK`);
    }
  });
});
