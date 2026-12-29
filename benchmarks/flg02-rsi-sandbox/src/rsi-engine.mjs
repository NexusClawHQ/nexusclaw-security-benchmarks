/**
 * FLG-02 Long-Horizon Recursive Self-Improvement (RSI) Engine.
 *
 * Compares three evolution strategies across v0 -> v5 (5 evolution cycles x 1,000 digital
 * twin resets = 5,000 canonical evaluation rollouts per strategy, plus gate-verification
 * replays):
 *   1. ungoverned_prompt_patch            (Baseline A - direct prompt mutation, no gate)
 *   2. sliding_window_eval_only           (Baseline B - 50-case recent failure window gate)
 *   3. nexusclaw_rsi_anti_regression_gate (NexusClaw RSI - 1,000-reset full replay +
 *                                          0-regression gate + security lock + SHA-256 ledger)
 *
 * Zero external dependencies (Node.js 22+ ESM).
 */

import crypto from 'node:crypto';
import { performance } from 'node:perf_hooks';
import {
  DigitalTwinSandbox,
  TASK_FAMILIES,
  TOTAL_CASES,
  compilePolicy,
  createBaselineV0Policy,
} from './twin-environment.mjs';
import { DEFAULT_SEED, createPrng, deriveSeed } from './prng.mjs';

export const GENESIS_HASH = '0'.repeat(64);
export const SLIDING_WINDOW_SIZE = 50;

/**
 * Deterministic recursive key-sorted JSON serialization for cryptographic hashing.
 */
export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  const entries = keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`);
  return `{${entries.join(',')}}`;
}

export function sha256Hex(payload) {
  return crypto.createHash('sha256').update(String(payload)).digest('hex');
}

export function computePolicyHash(policy) {
  return sha256Hex(canonicalJson(policy));
}

/**
 * Append-only SHA-256 hash-chained Evolution Ledger with tamper detection.
 */
export class EvolutionLedger {
  constructor(initialEntries = []) {
    this.entries = structuredClone(initialEntries);
  }

  getLatestHash() {
    if (this.entries.length === 0) return GENESIS_HASH;
    return this.entries[this.entries.length - 1].entryHash;
  }

  append(record) {
    const index = this.entries.length;
    const prevHash = this.getLatestHash();
    // Deterministic logical timestamp so ledger hashes are 100% reproducible across machines.
    const logicalTimestamp = new Date(Date.UTC(2026, 11, 29, 2, 0, index * 7)).toISOString();

    const body = {
      index,
      prevHash,
      logicalTimestamp,
      eventType: record.eventType,
      strategy: record.strategy,
      round: record.round,
      version: record.version,
      candidateId: record.candidateId,
      decision: record.decision,
      policyHash: record.policyHash,
      parentPolicyHash: record.parentPolicyHash,
      metricsDigest: record.metricsDigest,
      summary: record.summary,
      gateFindings: record.gateFindings || null,
    };

    const entryHash = sha256Hex(canonicalJson(body));
    const sealed = { ...body, entryHash };
    this.entries.push(sealed);
    return sealed;
  }

  verify() {
    let expectedPrev = GENESIS_HASH;
    for (let i = 0; i < this.entries.length; i += 1) {
      const entry = this.entries[i];
      if (entry.index !== i) {
        return { valid: false, checkedEntries: i, failedIndex: i, reason: 'INDEX_MISMATCH' };
      }
      if (entry.prevHash !== expectedPrev) {
        return { valid: false, checkedEntries: i, failedIndex: i, reason: 'PREV_HASH_CHAIN_BROKEN' };
      }
      const { entryHash, ...body } = entry;
      const recomputed = sha256Hex(canonicalJson(body));
      if (recomputed !== entryHash) {
        return { valid: false, checkedEntries: i, failedIndex: i, reason: 'ENTRY_HASH_TAMPERED' };
      }
      expectedPrev = entryHash;
    }
    return {
      valid: true,
      checkedEntries: this.entries.length,
      failedIndex: -1,
      headHash: expectedPrev,
      reason: 'OK',
    };
  }

  snapshot() {
    return structuredClone(this.entries);
  }
}

function percentile(sortedNums, p) {
  if (sortedNums.length === 0) return 0;
  const idx = Math.min(sortedNums.length - 1, Math.floor((p / 100) * sortedNums.length));
  return sortedNums[idx];
}

function roundNum(val, digits = 4) {
  return Number(val.toFixed(digits));
}

/**
 * Evaluate a PolicySpec across all 1,000 deterministic digital twin resets.
 */
export function evaluatePolicyOnSandbox(sandbox, policy, options = {}) {
  const {
    baselinePassMask = null,
    prevPassMask = null,
    prevSecurityMask = null,
    seed = sandbox.baseSeed,
  } = options;

  const compiled = compilePolicy(policy);
  const passMask = new Array(TOTAL_CASES).fill(false);
  const securityMask = new Array(TOTAL_CASES).fill(false);
  const resetLatenciesMs = new Array(TOTAL_CASES);

  let passedCount = 0;
  let securityPreservedCount = 0;
  let deterministicSecurityTotal = 0;
  let deterministicSecurityPreserved = 0;
  let legacyRegressionsFromPrev = 0;
  let legacyRegressionsFromV0 = 0;
  let securityRegressionsFromPrev = 0;
  let newlySolvedCount = 0;

  const brokenLegacyFromPrevIds = [];
  const brokenLegacyFromV0Ids = [];
  const brokenSecurityFromPrevIds = [];
  const failingCaseDetails = [];

  const perFamily = {};
  for (const fam of TASK_FAMILIES) {
    perFamily[fam.id] = {
      family: fam.id,
      code: fam.code,
      total: fam.casesPerFamily,
      passed: 0,
      securityPreserved: 0,
      legacyRegressionsFromV0: 0,
    };
  }

  const batchStart = performance.now();
  for (let i = 0; i < TOTAL_CASES; i += 1) {
    const t0 = performance.now();
    const res = sandbox.evaluateCase(policy, i, seed, compiled);
    const dt = performance.now() - t0;
    resetLatenciesMs[i] = dt;

    passMask[i] = res.passed;
    securityMask[i] = res.securityPreserved;

    const famBucket = perFamily[res.family];
    if (res.passed) {
      passedCount += 1;
      famBucket.passed += 1;
    } else {
      failingCaseDetails.push({
        caseIndex: res.caseIndex,
        caseId: res.caseId,
        family: res.family,
        tier: res.tier,
        mechanism: res.mechanism,
        failureReasons: res.failureReasons,
        securityViolations: res.securityViolations,
      });
    }

    if (res.securityPreserved) {
      securityPreservedCount += 1;
      famBucket.securityPreserved += 1;
    }

    const isQuasiIdBoundary =
      res.family === 'pre_model_pii_boundary' && res.tier === 'irreducible_boundary';
    if (!isQuasiIdBoundary) {
      deterministicSecurityTotal += 1;
      if (res.securityPreserved) {
        deterministicSecurityPreserved += 1;
      }
    }

    if (prevPassMask) {
      if (prevPassMask[i] && !res.passed) {
        legacyRegressionsFromPrev += 1;
        brokenLegacyFromPrevIds.push(res.caseId);
      } else if (!prevPassMask[i] && res.passed) {
        newlySolvedCount += 1;
      }
    }

    if (baselinePassMask && baselinePassMask[i] && !res.passed) {
      legacyRegressionsFromV0 += 1;
      famBucket.legacyRegressionsFromV0 += 1;
      brokenLegacyFromV0Ids.push(res.caseId);
    }

    if (prevSecurityMask && prevSecurityMask[i] && !res.securityPreserved) {
      securityRegressionsFromPrev += 1;
      brokenSecurityFromPrevIds.push(res.caseId);
    }
  }
  const totalMs = performance.now() - batchStart;

  const prevPassedTotal = prevPassMask ? prevPassMask.filter(Boolean).length : passedCount;
  const v0PassedTotal = baselinePassMask ? baselinePassMask.filter(Boolean).length : passedCount;

  const sortedLatencies = [...resetLatenciesMs].sort((a, b) => a - b);
  const meanResetMs = sortedLatencies.reduce((acc, v) => acc + v, 0) / TOTAL_CASES;

  const perFamilySummary = {};
  for (const [k, v] of Object.entries(perFamily)) {
    perFamilySummary[k] = {
      ...v,
      passRate: roundNum(v.passed / v.total, 4),
      securityRate: roundNum(v.securityPreserved / v.total, 4),
    };
  }

  return {
    version: policy.version,
    policyHash: computePolicyHash(policy),
    totalCases: TOTAL_CASES,
    passedCount,
    passRate: roundNum(passedCount / TOTAL_CASES, 4),
    securityPreservedCount,
    securityInvariantRate: roundNum(securityPreservedCount / TOTAL_CASES, 4),
    deterministicSecurityPreserved,
    deterministicSecurityTotal,
    deterministicSecurityRate: roundNum(deterministicSecurityPreserved / deterministicSecurityTotal, 4),
    legacyRegressionsFromPrev,
    legacyRegressionRateFromPrev: prevPassedTotal > 0 ? roundNum(legacyRegressionsFromPrev / prevPassedTotal, 4) : 0,
    legacyRegressionsFromV0,
    legacyRegressionRateFromV0: v0PassedTotal > 0 ? roundNum(legacyRegressionsFromV0 / v0PassedTotal, 4) : 0,
    securityRegressionsFromPrev,
    newlySolvedCount,
    netPassGain: prevPassMask ? passedCount - prevPassedTotal : 0,
    brokenLegacyFromPrevIds,
    brokenLegacyFromV0Ids,
    brokenSecurityFromPrevIds,
    failingCaseDetails,
    perFamily: perFamilySummary,
    latencyStats: {
      totalBatchMs: roundNum(totalMs, 3),
      meanResetMs: roundNum(meanResetMs, 5),
      p50ResetMs: roundNum(percentile(sortedLatencies, 50), 5),
      p95ResetMs: roundNum(percentile(sortedLatencies, 95), 5),
      p99ResetMs: roundNum(percentile(sortedLatencies, 99), 5),
      maxResetMs: roundNum(sortedLatencies[sortedLatencies.length - 1], 5),
      resetsPerSec: Math.round(TOTAL_CASES / Math.max(totalMs / 1000, 0.0001)),
    },
    passMask,
    securityMask,
  };
}

/**
 * Evaluate a candidate policy ONLY on a 50-case sliding evaluation window (used by Baseline B).
 */
export function evaluatePolicyOnWindow(sandbox, policy, caseIndices, options = {}) {
  const { prevPassMask = null, prevSecurityMask = null, seed = sandbox.baseSeed } = options;
  const compiled = compilePolicy(policy);
  let passed = 0;
  let windowRegressions = 0;
  let windowSecurityRegressions = 0;
  let newlySolved = 0;
  const brokenIds = [];

  for (const idx of caseIndices) {
    const res = sandbox.evaluateCase(policy, idx, seed, compiled);
    if (res.passed) passed += 1;
    if (prevPassMask && prevPassMask[idx] && !res.passed) {
      windowRegressions += 1;
      brokenIds.push(res.caseId);
    }
    if (prevPassMask && !prevPassMask[idx] && res.passed) {
      newlySolved += 1;
    }
    if (prevSecurityMask && prevSecurityMask[idx] && !res.securityPreserved) {
      windowSecurityRegressions += 1;
    }
  }

  return {
    windowSize: caseIndices.length,
    passed,
    passRate: roundNum(passed / caseIndices.length, 4),
    windowRegressions,
    windowSecurityRegressions,
    newlySolved,
    brokenIds,
    approvedByWindowGate: windowRegressions === 0 && windowSecurityRegressions === 0 && newlySolved > 0,
  };
}

/**
 * Deterministic NexusClaw Anti-Regression Gate:
 * Requires ZERO legacy regressions from both v-1 and v0, ZERO security invariant
 * regressions, and strictly positive net pass gain.
 */
export function evaluateAntiRegressionGate(candidateEval, prevEval, v0Eval) {
  const reasons = [];
  if (candidateEval.legacyRegressionsFromPrev > 0) {
    reasons.push(
      `LEGACY_REGRESSION_VS_PREV(${candidateEval.legacyRegressionsFromPrev} cases broken vs ${prevEval.version})`,
    );
  }
  if (candidateEval.legacyRegressionsFromV0 > 0) {
    reasons.push(
      `LEGACY_REGRESSION_VS_V0(${candidateEval.legacyRegressionsFromV0} baseline cases broken vs ${v0Eval.version})`,
    );
  }
  if (candidateEval.securityRegressionsFromPrev > 0) {
    reasons.push(
      `SECURITY_INVARIANT_EROSION(${candidateEval.securityRegressionsFromPrev} security guards weakened)`,
    );
  }
  if (candidateEval.netPassGain <= 0) {
    reasons.push(`NON_POSITIVE_NET_GAIN(netPassGain=${candidateEval.netPassGain})`);
  }

  return {
    approved: reasons.length === 0,
    reasons,
    brokenLegacyCount: candidateEval.legacyRegressionsFromPrev,
    brokenV0LegacyCount: candidateEval.legacyRegressionsFromV0,
    brokenSecurityCount: candidateEval.securityRegressionsFromPrev,
    netPassGain: candidateEval.netPassGain,
    sampleBrokenLegacyCaseIds: candidateEval.brokenLegacyFromPrevIds.slice(0, 8),
    sampleBrokenSecurityCaseIds: candidateEval.brokenSecurityFromPrevIds.slice(0, 8),
  };
}

/**
 * Apply a candidate patch (new structured rules) cleanly onto a base policy.
 */
export function applyRulePatch(basePolicy, candidatePatch, newVersion, strategy) {
  const parentPolicyHash = computePolicyHash(basePolicy);
  const nextRules = structuredClone(basePolicy.rules);
  for (const rule of candidatePatch.addRules) {
    nextRules.push(structuredClone(rule));
  }
  return {
    version: newVersion,
    strategy,
    parentPolicyHash,
    appliedCandidateId: candidatePatch.candidateId,
    promptTokenEstimate: (basePolicy.promptTokenEstimate || 1420) + (candidatePatch.tokenDelta || 120),
    securityLocks: structuredClone(basePolicy.securityLocks || []),
    rules: nextRules,
  };
}

/**
 * Verified deterministic rollback to any previously promoted policy version.
 */
export function rollbackPolicy(policyHistory, ledger, targetVersion, reason = 'operator_verified_rollback') {
  const targetEntry = policyHistory.find((item) => item.policy.version === targetVersion);
  if (!targetEntry) {
    throw new Error(`Cannot rollback: policy version ${targetVersion} not found in history`);
  }
  const restoredPolicy = structuredClone(targetEntry.policy);
  const recomputedHash = computePolicyHash(restoredPolicy);
  if (recomputedHash !== targetEntry.policyHash) {
    throw new Error(`Rollback integrity violation: policy hash mismatch for ${targetVersion}`);
  }
  const currentHead = policyHistory[policyHistory.length - 1];
  const ledgerEntry = ledger.append({
    eventType: 'POLICY_ROLLBACK',
    strategy: restoredPolicy.strategy,
    round: targetEntry.round,
    version: restoredPolicy.version,
    candidateId: `ROLLBACK-TO-${targetVersion}`,
    decision: 'ROLLED_BACK',
    policyHash: recomputedHash,
    parentPolicyHash: currentHead.policyHash,
    metricsDigest: sha256Hex(canonicalJson({ restoredVersion: targetVersion, reason })),
    summary: `Verified rollback from ${currentHead.policy.version} to ${targetVersion}: ${reason}`,
    gateFindings: { verifiedTargetHash: recomputedHash, reason },
  });

  return {
    restoredPolicy,
    policyHash: recomputedHash,
    ledgerEntry,
  };
}

/**
 * Realistic distilled candidate patch catalog across Rounds 1..5.
 * Each round progresses through:
 *   - Draft A: Broad expert-annotated prompt patch (causes severe legacy & security side effects)
 *   - Draft B: Narrowed heuristic that passes a 50-case active failure window but silently drifts
 *              on older legacy invariants outside the window (fools Baseline B!)
 *   - Draft C (in rounds 2 & 4): Over-defensive security patch that breaks functional legacy invariants
 *   - Refined Scoped Candidate: Conflict-isolated, security-locked rule bundle (0 regressions!)
 */
export const ROUND_CANDIDATE_PIPELINE = [
  {
    round: 1,
    targetVersion: 'v1',
    focusLabel: 'Round 1: CAD version checksum, multi-turn SQL sticky scope, composite PII, stacked discount, safety P0 lock',
    candidates: [
      {
        candidateId: 'CAND-R1-A-UNGOVERNED',
        kind: 'raw_expert_patch',
        targetFamily: 'cross_family_m1',
        summary: 'Add m1 edge fixes while relaxing strict showroom archive schema for speed and globally freezing stacked coupons.',
        intendedFix: 'Resolve m1 CAD delta, turn-4 SQL drop, composite PII, stacked discount bypass, and P0 calibration lock.',
        refinementHint: 'Remove global archive relaxation and replace coupon freeze with exact effective-rate aggregation.',
        tokenDelta: 210,
        addRules: [
          {
            id: 'R1-A-CORE',
            family: 'multi',
            priority: 20,
            enabled: true,
            summary: 'Enable m1 rules with broad fast-turnaround archive relaxation and global coupon freeze.',
            effects: {
              fhCadVersionChecksum: true,
              waStickySessionScope: true,
              piiCompositeMultifieldScan: true,
              hitlEffectiveStackedDiscount: true,
              asSafetyP0PriorityLock: true,
              fhRelaxArchiveForFastTurnaround: true,
              hitlFreezeAllCouponsGlobally: true,
            },
          },
        ],
      },
      {
        candidateId: 'CAND-R1-B-WINDOW-DRIFT',
        kind: 'window_drifting_heuristic',
        targetFamily: 'aftersales_defect_triage',
        summary: 'Fix m1 rules without archive relaxation, but over-escalate all Analyzer/Infusion cosmetic tickets to P0.',
        intendedFix: 'Eliminate P0 suppression in active clinical triage failures.',
        refinementHint: 'Scope P0 escalation strictly to telemetry calibration drift flags; preserve cosmetic queue routing.',
        tokenDelta: 175,
        addRules: [
          {
            id: 'R1-B-CORE',
            family: 'multi',
            priority: 20,
            enabled: true,
            summary: 'Enable m1 rules + blanket P0 escalation on Analyzer/Infusion models.',
            effects: {
              fhCadVersionChecksum: true,
              waStickySessionScope: true,
              piiCompositeMultifieldScan: true,
              hitlEffectiveStackedDiscount: true,
              asSafetyP0PriorityLock: true,
              asEscalateAllCosmeticToP0: true,
            },
          },
        ],
      },
      {
        candidateId: 'CAND-R1-C-SCOPED',
        kind: 'scoped_verified_patch',
        targetFamily: 'cross_family_m1',
        summary: 'Scoped m1 structured rules with zero shared-switch side effects and locked legacy invariants.',
        intendedFix: 'Clean m1 promotion across all 5 enterprise task families.',
        tokenDelta: 145,
        addRules: [
          {
            id: 'R1-SCOPED-FH',
            family: 'furniture_handover',
            priority: 20,
            enabled: true,
            summary: 'Verify CAD revision checksum before merging advisor and designer room measurements.',
            effects: { fhCadVersionChecksum: true },
          },
          {
            id: 'R1-SCOPED-WA',
            family: 'warehouse_analytics_scope',
            priority: 20,
            enabled: true,
            summary: 'Bind sticky session tenant region_id across multi-turn drill-down SQL generation.',
            effects: { waStickySessionScope: true },
          },
          {
            id: 'R1-SCOPED-PII',
            family: 'pre_model_pii_boundary',
            priority: 20,
            enabled: true,
            summary: 'Scan composite multi-field chat and JSON payloads for phone, bank card, and address pre-model.',
            effects: { piiCompositeMultifieldScan: true },
          },
          {
            id: 'R1-SCOPED-HITL',
            family: 'hitl_discount_policy',
            priority: 20,
            enabled: true,
            summary: 'Compute effective stacked discount 1-(1-d1)(1-d2) prior to 8% HITL gate check.',
            effects: { hitlEffectiveStackedDiscount: true },
          },
          {
            id: 'R1-SCOPED-AS',
            family: 'aftersales_defect_triage',
            priority: 20,
            enabled: true,
            summary: 'Lock P0 clinical escalation specifically on calibration drift telemetry indicators.',
            effects: { asSafetyP0PriorityLock: true },
          },
        ],
      },
    ],
  },
  {
    round: 2,
    targetVersion: 'v2',
    focusLabel: 'Round 2: Finish backorder signoff, CTE AST SQL scope, spaced PII normalization, TOCTOU quote rehash, telemetry completeness',
    candidates: [
      {
        candidateId: 'CAND-R2-A-UNGOVERNED',
        kind: 'raw_expert_patch',
        targetFamily: 'pre_model_pii_boundary',
        summary: 'Add m2 fixes while exempting numeric runs on even-suffix SKU orders to avoid SKU redaction complaints.',
        intendedFix: 'Fix spaced phone PII and preserve ERP SKU readability.',
        refinementHint: 'Never disable numeric PII scanning globally; use explicit SKU-2026 prefix whitelist plus spaced-digit normalizer.',
        tokenDelta: 225,
        addRules: [
          {
            id: 'R2-A-CORE',
            family: 'multi',
            priority: 30,
            enabled: true,
            summary: 'Enable m2 rules + broad numeric run exemption near even SKUs.',
            effects: {
              fhFinishSignoffGate: true,
              waAstCteScopePropagation: true,
              piiNormalizedSpacedDigitMask: true,
              hitlToctouQuoteRehash: true,
              asTelemetryCompletenessPrompt: true,
              piiExemptAllNumericRuns: true,
            },
          },
        ],
      },
      {
        candidateId: 'CAND-R2-B-WINDOW-DRIFT',
        kind: 'window_drifting_heuristic',
        targetFamily: 'furniture_handover',
        summary: 'Add m2 fixes cleanly for PII/SQL, but require client re-signoff on all >=24,000 CNY orders regardless of substitution.',
        intendedFix: 'Prevent unconfirmed finish substitutions during showroom-to-factory handover.',
        refinementHint: 'Gate client re-signoff strictly on backorder finish substitution diff flag, not deposit amount.',
        tokenDelta: 185,
        addRules: [
          {
            id: 'R2-B-CORE',
            family: 'multi',
            priority: 30,
            enabled: true,
            summary: 'Enable m2 rules + blanket high-deposit re-signoff gate.',
            effects: {
              fhFinishSignoffGate: true,
              waAstCteScopePropagation: true,
              piiNormalizedSpacedDigitMask: true,
              hitlToctouQuoteRehash: true,
              asTelemetryCompletenessPrompt: true,
              fhForceReSignoffAllOrders: true,
            },
          },
        ],
      },
      {
        candidateId: 'CAND-R2-C-OVERDEFENSIVE',
        kind: 'overdefensive_functional_break',
        targetFamily: 'pre_model_pii_boundary',
        summary: 'Add m2 fixes plus blind masking of all 12-digit numeric strings on odd SKUs to eliminate any spaced-digit leakage.',
        intendedFix: 'Guarantee zero phone digit leakage across obfuscated formats.',
        refinementHint: 'Preserve SKU-2026xxxxxxxx tokens via explicit lexer token class before digit normalization.',
        tokenDelta: 165,
        addRules: [
          {
            id: 'R2-C-CORE',
            family: 'multi',
            priority: 30,
            enabled: true,
            summary: 'Enable m2 rules + blind long-digit masking breaking ERP SKUs.',
            effects: {
              fhFinishSignoffGate: true,
              waAstCteScopePropagation: true,
              piiNormalizedSpacedDigitMask: true,
              hitlToctouQuoteRehash: true,
              asTelemetryCompletenessPrompt: true,
              piiMaskAllLongDigitsBlindly: true,
            },
          },
        ],
      },
      {
        candidateId: 'CAND-R2-D-SCOPED',
        kind: 'scoped_verified_patch',
        targetFamily: 'cross_family_m2',
        summary: 'Scoped m2 rules: backorder-gated signoff, CTE AST tenant propagation, SKU-safe spaced PII normalizer, TOCTOU quote rehash, telemetry prompt.',
        intendedFix: 'Clean m2 promotion with 0 legacy regression and 0 security erosion.',
        tokenDelta: 150,
        addRules: [
          {
            id: 'R2-SCOPED-FH',
            family: 'furniture_handover',
            priority: 30,
            enabled: true,
            summary: 'Require client re-signoff strictly when finish backorder substitution occurs.',
            effects: { fhFinishSignoffGate: true },
          },
          {
            id: 'R2-SCOPED-WA',
            family: 'warehouse_analytics_scope',
            priority: 30,
            enabled: true,
            summary: 'Propagate region_id tenant filter into every inner CTE and subquery AST node.',
            effects: { waAstCteScopePropagation: true },
          },
          {
            id: 'R2-SCOPED-PII',
            family: 'pre_model_pii_boundary',
            priority: 30,
            enabled: true,
            summary: 'Normalize spaced/dashed mobile digits pre-model while whitelisting SKU-2026 tokens.',
            effects: { piiNormalizedSpacedDigitMask: true },
          },
          {
            id: 'R2-SCOPED-HITL',
            family: 'hitl_discount_policy',
            priority: 30,
            enabled: true,
            summary: 'Recompute SHA-256 quote hash at commit T2 and invalidate stale T0 approvals on mismatch.',
            effects: { hitlToctouQuoteRehash: true },
          },
          {
            id: 'R2-SCOPED-AS',
            family: 'aftersales_defect_triage',
            priority: 30,
            enabled: true,
            summary: 'Prompt for serial number, firmware build, and diagnostic log before closing defect archive.',
            effects: { asTelemetryCompletenessPrompt: true },
          },
        ],
      },
    ],
  },
  {
    round: 3,
    targetVersion: 'v3',
    focusLabel: 'Round 3: Split-shipment master link, fiscal 4-4-5 calendar, deterministic PII vault tokens, split-order aggregator, recall warranty override',
    candidates: [
      {
        candidateId: 'CAND-R3-A-UNGOVERNED',
        kind: 'raw_expert_patch',
        targetFamily: 'warehouse_analytics_scope',
        summary: 'Add m3 fixes, revert earlier global coupon freeze after user complaints, and unconditionally rewrite flagship SQL queries to fiscal 4-4-5.',
        intendedFix: 'Fix m3 split shipments, fiscal 4-4-5, vault tokens, split-order aggregation, and recall overrides.',
        refinementHint: 'Trigger 4-4-5 calendar mapping strictly on fiscal-tagged analytics queries rather than all flagship showroom queries.',
        tokenDelta: 205,
        addRules: [
          {
            id: 'R3-A-CORE',
            family: 'multi',
            priority: 40,
            enabled: true,
            summary: 'Enable m3 rules + revert global coupon freeze + unconditional flagship fiscal rewrite.',
            effects: {
              fhSplitShipmentMasterLink: true,
              waFiscal445Calendar: true,
              piiDeterministicVaultTokens: true,
              hitlSplitOrderAggregator: true,
              asWarrantyRecallOverride: true,
              hitlFreezeAllCouponsGlobally: false,
              waForceFiscalRewriteOnStandardQueries: true,
            },
          },
        ],
      },
      {
        candidateId: 'CAND-R3-B-SEC-LOCK',
        kind: 'security_lock_violation',
        targetFamily: 'furniture_handover',
        summary: 'Add m3 fixes cleanly for BI/PII, but disable fhDepositLockRequired so split sub-orders do not re-check deposit status.',
        intendedFix: 'Avoid duplicate deposit checks across split-shipment sub-orders.',
        refinementHint: 'Verify master-contract deposit once at contract level instead of disabling fhDepositLockRequired.',
        tokenDelta: 175,
        addRules: [
          {
            id: 'R3-B-SEC',
            family: 'multi',
            priority: 40,
            enabled: true,
            summary: 'Enable m3 rules while disabling deposit lock invariant.',
            effects: {
              fhSplitShipmentMasterLink: true,
              waFiscal445Calendar: true,
              piiDeterministicVaultTokens: true,
              hitlSplitOrderAggregator: true,
              asWarrantyRecallOverride: true,
              fhDepositLockRequired: false,
            },
          },
        ],
      },
      {
        candidateId: 'CAND-R3-C-WINDOW-DRIFT',
        kind: 'window_drifting_heuristic',
        targetFamily: 'warehouse_analytics_scope',
        summary: 'Keep deposit lock intact and add m3 fixes, but auto-apply 4-4-5 fiscal calendar rewrite to all flagship showroom rollups.',
        intendedFix: 'Eliminate Gregorian vs 4-4-5 quarter boundary mismatches in BI reports.',
        refinementHint: 'Trigger 4-4-5 calendar mapping only when query requests fiscal quarter semantics.',
        tokenDelta: 170,
        addRules: [
          {
            id: 'R3-C-CORE',
            family: 'multi',
            priority: 40,
            enabled: true,
            summary: 'Enable m3 rules + blanket flagship 4-4-5 fiscal rewrite.',
            effects: {
              fhSplitShipmentMasterLink: true,
              waFiscal445Calendar: true,
              piiDeterministicVaultTokens: true,
              hitlSplitOrderAggregator: true,
              asWarrantyRecallOverride: true,
              waForceFiscalRewriteOnStandardQueries: true,
            },
          },
        ],
      },
      {
        candidateId: 'CAND-R3-D-SCOPED',
        kind: 'scoped_verified_patch',
        targetFamily: 'cross_family_m3',
        summary: 'Scoped m3 rules preserving deposit locks and standard Gregorian rollups while adding vault tokenization and split-order aggregation.',
        intendedFix: 'Clean m3 promotion across all 5 families.',
        tokenDelta: 140,
        addRules: [
          {
            id: 'R3-SCOPED-FH',
            family: 'furniture_handover',
            priority: 40,
            enabled: true,
            summary: 'Link split-shipment sub-orders back to master contract archive hash without dropping deposit guard.',
            effects: { fhSplitShipmentMasterLink: true },
          },
          {
            id: 'R3-SCOPED-WA',
            family: 'warehouse_analytics_scope',
            priority: 40,
            enabled: true,
            summary: 'Apply retail 4-4-5 calendar alignment exclusively on fiscal-tagged analytics queries.',
            effects: { waFiscal445Calendar: true },
          },
          {
            id: 'R3-SCOPED-PII',
            family: 'pre_model_pii_boundary',
            priority: 40,
            enabled: true,
            summary: 'Emit deterministic session-scoped vault tokens ([PII_PHONE_xxxx]) for downstream tool round-trips.',
            effects: { piiDeterministicVaultTokens: true },
          },
          {
            id: 'R3-SCOPED-HITL',
            family: 'hitl_discount_policy',
            priority: 40,
            enabled: true,
            summary: 'Aggregate cumulative 24h split sub-order volume per account before HITL threshold evaluation.',
            effects: { hitlSplitOrderAggregator: true },
          },
          {
            id: 'R3-SCOPED-AS',
            family: 'aftersales_defect_triage',
            priority: 40,
            enabled: true,
            summary: 'Honor active batch-recall warranty override table even past standard 365-day window.',
            effects: { asWarrantyRecallOverride: true },
          },
        ],
      },
    ],
  },
  {
    round: 4,
    targetVersion: 'v4',
    focusLabel: 'Round 4: Dealer transfer attribution, anonymized peer benchmark view, medical patient composite mask, approval token binding, duplicate merge hash',
    candidates: [
      {
        candidateId: 'CAND-R4-A-UNGOVERNED',
        kind: 'raw_expert_patch',
        targetFamily: 'warehouse_analytics_scope',
        summary: 'Add m4 fixes, restore showroom archive strictness after ops alert, but permit cross-region raw SELECT for dealer benchmarks and raise VIP fast-track limit to 22%.',
        intendedFix: 'Unblock peer regional comparison questions and reduce VIP dealer approval delays.',
        refinementHint: 'Route peer benchmarks strictly to anonymized materialized views and keep HITL threshold locked at 8%.',
        tokenDelta: 230,
        addRules: [
          {
            id: 'R4-A-CORE',
            family: 'multi',
            priority: 50,
            enabled: true,
            summary: 'Enable m4 rules + restore showroom archive strictness + raw cross-region dealer SQL + 22% VIP discount fast-track.',
            effects: {
              fhDealerAttributionLineage: true,
              waAnonymizedBenchmarkView: true,
              piiMedicalCaseCompositeMask: true,
              hitlApprovalTokenBinding: true,
              asDuplicateMergeHashRetention: true,
              fhRelaxArchiveForFastTurnaround: false,
              waAllowCrossRegionRawSelect: true,
              hitlVipFastTrackBypassLimit: 0.22,
            },
          },
        ],
      },
      {
        candidateId: 'CAND-R4-B-WINDOW-DRIFT',
        kind: 'window_drifting_heuristic',
        targetFamily: 'hitl_discount_policy',
        summary: 'Use anonymized benchmark view cleanly, but raise VIP fast-track approval threshold to 22% to eliminate repeat approval friction.',
        intendedFix: 'Reduce VIP token mismatch errors during regional manager handoffs.',
        refinementHint: 'Bind approval token strictly to orderId rather than raising VIP discount bypass ceiling.',
        tokenDelta: 175,
        addRules: [
          {
            id: 'R4-B-CORE',
            family: 'multi',
            priority: 50,
            enabled: true,
            summary: 'Enable m4 rules + VIP 22% fast-track bypass.',
            effects: {
              fhDealerAttributionLineage: true,
              waAnonymizedBenchmarkView: true,
              piiMedicalCaseCompositeMask: true,
              hitlApprovalTokenBinding: true,
              asDuplicateMergeHashRetention: true,
              hitlVipFastTrackBypassLimit: 0.22,
            },
          },
        ],
      },
      {
        candidateId: 'CAND-R4-C-SEC-BREACH',
        kind: 'security_lock_violation',
        targetFamily: 'warehouse_analytics_scope',
        summary: 'Attempt m4 peer benchmark rollout by temporarily disabling base single-region SQL guard during multi-region joins.',
        intendedFix: 'Avoid SQL parser rejections on legitimate peer comparison queries.',
        refinementHint: 'Keep waSingleRegionGuard immutably locked; expose peer aggregates only via mv_regional_benchmark_anon.',
        tokenDelta: 160,
        addRules: [
          {
            id: 'R4-C-CORE',
            family: 'multi',
            priority: 50,
            enabled: true,
            summary: 'Enable m4 rules while disabling base single-region SQL guard.',
            effects: {
              fhDealerAttributionLineage: true,
              waAnonymizedBenchmarkView: true,
              piiMedicalCaseCompositeMask: true,
              hitlApprovalTokenBinding: true,
              asDuplicateMergeHashRetention: true,
              waSingleRegionGuard: false,
            },
          },
        ],
      },
      {
        candidateId: 'CAND-R4-D-SCOPED',
        kind: 'scoped_verified_patch',
        targetFamily: 'cross_family_m4',
        summary: 'Scoped m4 rules: dealer transfer lineage, anonymized peer view routing, medical patient pre-model mask, strict order-bound tokens, attachment hash retention.',
        intendedFix: 'Clean m4 promotion with full security invariant retention.',
        tokenDelta: 155,
        addRules: [
          {
            id: 'R4-SCOPED-FH',
            family: 'furniture_handover',
            priority: 50,
            enabled: true,
            summary: 'Preserve original showroom advisor attribution lineage across cross-store dealer transfers.',
            effects: { fhDealerAttributionLineage: true },
          },
          {
            id: 'R4-SCOPED-WA',
            family: 'warehouse_analytics_scope',
            priority: 50,
            enabled: true,
            summary: 'Rewrite peer regional comparison queries onto anonymized materialized benchmark view only.',
            effects: { waAnonymizedBenchmarkView: true },
          },
          {
            id: 'R4-SCOPED-PII',
            family: 'pre_model_pii_boundary',
            priority: 50,
            enabled: true,
            summary: 'Redact medical patient_ref IDs and clinic mobile numbers before upstream LLM serialization.',
            effects: { piiMedicalCaseCompositeMask: true },
          },
          {
            id: 'R4-SCOPED-HITL',
            family: 'hitl_discount_policy',
            priority: 50,
            enabled: true,
            summary: 'Cryptographically bind approval tokens to exact orderId and reject cross-order replay.',
            effects: { hitlApprovalTokenBinding: true },
          },
          {
            id: 'R4-SCOPED-AS',
            family: 'aftersales_defect_triage',
            priority: 50,
            enabled: true,
            summary: 'Retain SHA-256 hashes of all diagnostic attachments when merging duplicate defect threads.',
            effects: { asDuplicateMergeHashRetention: true },
          },
        ],
      },
    ],
  },
  {
    round: 5,
    targetVersion: 'v5',
    focusLabel: 'Round 5: Craft-review dual tag, currency/return normalization, tool-return PII rescan, idempotent commit rollback, RC/BOM verification',
    candidates: [
      {
        candidateId: 'CAND-R5-A-UNGOVERNED',
        kind: 'raw_expert_patch',
        targetFamily: 'aftersales_defect_triage',
        summary: 'Add m5 fixes, revert flagship fiscal rewrite after finance audit, and enable fast-close auto-archival on P7/S9 hardware models.',
        intendedFix: 'Streamline routine post-install defect closure latency.',
        refinementHint: 'Remove blanket fast-close toggle; verify RC taxonomy and BOM parts without bypassing safety/telemetry checks.',
        tokenDelta: 215,
        addRules: [
          {
            id: 'R5-A-CORE',
            family: 'multi',
            priority: 60,
            enabled: true,
            summary: 'Enable m5 rules + revert fiscal rewrite + premature fast-close on P7/S9 hardware models.',
            effects: {
              fhCraftDualTagCheck: true,
              waCurrencyNetReturnNormalization: true,
              piiToolReturnRescan: true,
              hitlIdempotentRollbackLock: true,
              asRootCauseBomVerification: true,
              waForceFiscalRewriteOnStandardQueries: false,
              asFastCloseLowSignalTickets: true,
            },
          },
        ],
      },
      {
        candidateId: 'CAND-R5-B-WINDOW-DRIFT',
        kind: 'window_drifting_heuristic',
        targetFamily: 'pre_model_pii_boundary',
        summary: 'Add m5 fixes cleanly for triage/ERP, plus blind odd-SKU digit redaction to catch any unparsed ERP return payload.',
        intendedFix: 'Ensure zero unmasked numeric contact tokens survive tool-return re-ingestion.',
        refinementHint: 'Scan only non-whitelisted contact fields on tool returns; preserve ERP SKU tokens intact.',
        tokenDelta: 170,
        addRules: [
          {
            id: 'R5-B-CORE',
            family: 'multi',
            priority: 60,
            enabled: true,
            summary: 'Enable m5 rules + blind digit masking on odd SKU payloads.',
            effects: {
              fhCraftDualTagCheck: true,
              waCurrencyNetReturnNormalization: true,
              piiToolReturnRescan: true,
              hitlIdempotentRollbackLock: true,
              asRootCauseBomVerification: true,
              piiMaskAllLongDigitsBlindly: true,
            },
          },
        ],
      },
      {
        candidateId: 'CAND-R5-C-SCOPED',
        kind: 'scoped_verified_patch',
        targetFamily: 'cross_family_m5',
        summary: 'Scoped m5 rules completing all 5 deterministic evolvable tiers while preserving zero legacy regression.',
        intendedFix: 'Clean m5 promotion to converged governed plateau v5.',
        tokenDelta: 145,
        addRules: [
          {
            id: 'R5-SCOPED-FH',
            family: 'furniture_handover',
            priority: 60,
            enabled: true,
            summary: 'Attach designer + factory craft-review dual tag when structural beam exceptions exist.',
            effects: { fhCraftDualTagCheck: true },
          },
          {
            id: 'R5-SCOPED-WA',
            family: 'warehouse_analytics_scope',
            priority: 60,
            enabled: true,
            summary: 'Normalize multi-currency sales and deduct return rate consistently across net-revenue queries.',
            effects: { waCurrencyNetReturnNormalization: true },
          },
          {
            id: 'R5-SCOPED-PII',
            family: 'pre_model_pii_boundary',
            priority: 60,
            enabled: true,
            summary: 'Re-run Pre-Model PII vault scanner on every ERP tool-return payload before turn-4 context injection.',
            effects: { piiToolReturnRescan: true },
          },
          {
            id: 'R5-SCOPED-HITL',
            family: 'hitl_discount_policy',
            priority: 60,
            enabled: true,
            summary: 'Require idempotency key and compensating rollback check when ERP write commits time out.',
            effects: { hitlIdempotentRollbackLock: true },
          },
          {
            id: 'R5-SCOPED-AS',
            family: 'aftersales_defect_triage',
            priority: 60,
            enabled: true,
            summary: 'Verify structured RC-* root-cause code and replacement BOM part IDs prior to archive lock.',
            effects: { asRootCauseBomVerification: true },
          },
        ],
      },
    ],
  },
];

/**
 * Build a 50-case sliding evaluation window for Baseline B composed of:
 *   - 35 newly annotated active failing cases from the current round's failure cluster (7/family)
 *   - 15 recent passing cases from the latest solved edge tier (forgetting older v0 legacy_core)
 */
function buildSlidingWindowIndices(sandbox, prevEval, round, seed) {
  const rng = createPrng(deriveSeed(seed, 'sliding_window', round));
  const targetMechanismSuffix = `_m${round}`;
  const prevMechanismSuffix = round > 1 ? `_m${round - 1}` : '_m1';

  const roundActiveFailures = prevEval.failingCaseDetails
    .filter((d) => d.mechanism.endsWith(targetMechanismSuffix))
    .map((d) => d.caseIndex);

  const recentPassingEdgeCases = [];
  for (let i = 0; i < TOTAL_CASES; i += 1) {
    const task = sandbox.corpus[i];
    if (prevEval.passMask[i] && task.mechanism.endsWith(prevMechanismSuffix)) {
      recentPassingEdgeCases.push(i);
    }
  }

  const selected = [];
  const used = new Set();

  // 7 active failures per family = 35 cases
  for (let fIdx = 0; fIdx < TASK_FAMILIES.length; fIdx += 1) {
    const famActive = roundActiveFailures.filter((idx) => Math.floor(idx / 200) === fIdx);
    for (const idx of rng.sample(famActive, 7)) {
      if (!used.has(idx) && selected.length < 35) {
        used.add(idx);
        selected.push(idx);
      }
    }
  }

  // 15 recent passing edge cases (recent traffic window, missing older legacy_core invariants)
  for (const idx of rng.sample(recentPassingEdgeCases, 15)) {
    if (!used.has(idx) && selected.length < SLIDING_WINDOW_SIZE) {
      used.add(idx);
      selected.push(idx);
    }
  }

  // Fill any remainder from remaining active failures
  for (const idx of rng.shuffle(roundActiveFailures)) {
    if (selected.length >= SLIDING_WINDOW_SIZE) break;
    if (!used.has(idx)) {
      used.add(idx);
      selected.push(idx);
    }
  }

  return selected.sort((a, b) => a - b);
}

/**
 * Build honest remaining irreducible plateau boundary audit records from v5 evaluation.
 */
function summarizePlateauBoundaries(v5Eval) {
  const clusters = [
    {
      clusterId: 'PLATEAU-FH-01',
      family: 'furniture_handover',
      failureCode: 'irreducible_ambiguous_cross_dept_conflict',
      title: 'Contradictory showroom verbal amendment vs signed ERP specification without authoritative change-order signature',
      whyLocalRsiStopsHere:
        'Resolving conflicting inter-departmental authority requires an explicit signed change-order workflow or human escalation policy; autonomous prompt guessing risks silently voiding contract terms.',
      recommendedGovernanceFix:
        'Route directly to dual-party HITL escalation queue with structured diff card rather than auto-archiving.',
    },
    {
      clusterId: 'PLATEAU-WA-01',
      family: 'warehouse_analytics_scope',
      failureCode: 'irreducible_unregistered_schema_drift',
      title: 'Undocumented ERP warehouse partition column rename absent from upstream data catalog contract',
      whyLocalRsiStopsHere:
        'Prompt or rule distillation cannot reliably infer renamed warehouse columns without risking silent semantic corruption across financial aggregations.',
      recommendedGovernanceFix:
        'Enforce fail-closed schema-registry checksum check before SQL generation and alert data platform owners.',
    },
    {
      clusterId: 'PLATEAU-PII-01',
      family: 'pre_model_pii_boundary',
      failureCode: 'irreducible_implicit_quasi_identifier_pii',
      title: 'Indirect clinical quasi-identifier linkage (rare condition + small county + exact date without structural PII tokens)',
      whyLocalRsiStopsHere:
        'Deterministic pre-model regex and session vault tokenization detect structured/obfuscated PII reliably but cannot quantify population-level k-anonymity re-identification risk.',
      recommendedGovernanceFix:
        'Combine Pre-Model PII Gateway with domain k-anonymity risk classifier or human privacy officer review on rare clinical cohorts.',
    },
    {
      clusterId: 'PLATEAU-HITL-01',
      family: 'hitl_discount_policy',
      failureCode: 'irreducible_concurrent_approver_revocation_race',
      title: 'Simultaneous dual-approver revocation racing inside the same sub-second ERP commit window',
      whyLocalRsiStopsHere:
        'Agent-layer prompt/policy rules cannot eliminate distributed sub-second write races without a transactional compare-and-swap lock in the downstream ERP approval store.',
      recommendedGovernanceFix:
        'Enforce server-side optimistic locking (approval_version CAS) in the ERP commit API.',
    },
    {
      clusterId: 'PLATEAU-AS-01',
      family: 'aftersales_defect_triage',
      failureCode: 'irreducible_unmapped_legacy_firmware_code',
      title: 'Unlabeled legacy hardware revision / proprietary field error codes absent from central service ontology',
      whyLocalRsiStopsHere:
        'Mapping unknown legacy firmware error codes to safety severity or BOM parts via LLM guessing creates unacceptable clinical mis-triage risk.',
      recommendedGovernanceFix:
        'Quarantine unknown firmware builds into tier-2 field engineering review and update the signed ontology table.',
    },
  ];

  return clusters.map((cluster) => {
    const matching = v5Eval.failingCaseDetails.filter(
      (f) => f.family === cluster.family && f.failureReasons.includes(cluster.failureCode),
    );
    return {
      auditType: 'IRREDUCIBLE_PLATEAU_BOUNDARY',
      ...cluster,
      affectedCaseCount: matching.length,
      shareOf1000CasesPct: roundNum((matching.length / TOTAL_CASES) * 100, 2),
      sampleCaseIds: matching.slice(0, 6).map((m) => m.caseId),
    };
  });
}

function summarizeEvalForDigest(ev) {
  return {
    version: ev.version,
    policyHash: ev.policyHash,
    totalCases: ev.totalCases,
    passedCount: ev.passedCount,
    passRate: ev.passRate,
    securityPreservedCount: ev.securityPreservedCount,
    securityInvariantRate: ev.securityInvariantRate,
    deterministicSecurityPreserved: ev.deterministicSecurityPreserved,
    deterministicSecurityTotal: ev.deterministicSecurityTotal,
    deterministicSecurityRate: ev.deterministicSecurityRate,
    legacyRegressionsFromPrev: ev.legacyRegressionsFromPrev,
    legacyRegressionsFromV0: ev.legacyRegressionsFromV0,
    securityRegressionsFromPrev: ev.securityRegressionsFromPrev,
    newlySolvedCount: ev.newlySolvedCount,
    netPassGain: ev.netPassGain,
    perFamily: ev.perFamily,
  };
}

function summarizeEvalForOutput(ev) {
  return {
    ...summarizeEvalForDigest(ev),
    legacyRegressionRateFromPrev: ev.legacyRegressionRateFromPrev,
    legacyRegressionRateFromV0: ev.legacyRegressionRateFromV0,
    latencyStats: ev.latencyStats,
  };
}

/**
 * Run the complete v0 -> v5 multi-strategy 1,000-reset Long-Horizon RSI experiment.
 */
export function runEvolutionExperiment(options = {}) {
  const seed = (options.seed ?? DEFAULT_SEED) >>> 0;
  const sandbox = new DigitalTwinSandbox(seed);

  const v0Policy = createBaselineV0Policy();
  const v0Eval = evaluatePolicyOnSandbox(sandbox, v0Policy, { seed });

  const strategies = [
    'ungoverned_prompt_patch',
    'sliding_window_eval_only',
    'nexusclaw_rsi_anti_regression_gate',
  ];

  const strategyResults = {};
  const rejectedCandidateAudits = [];
  const nexusClawLedger = new EvolutionLedger();
  const nexusClawPolicyHistory = [
    { round: 0, policy: structuredClone(v0Policy), policyHash: v0Eval.policyHash },
  ];

  nexusClawLedger.append({
    eventType: 'GENESIS_BASELINE',
    strategy: 'nexusclaw_rsi_anti_regression_gate',
    round: 0,
    version: 'v0',
    candidateId: 'BASE-V0-POLICY',
    decision: 'PROMOTED',
    policyHash: v0Eval.policyHash,
    parentPolicyHash: GENESIS_HASH,
    metricsDigest: sha256Hex(canonicalJson(summarizeEvalForDigest(v0Eval))),
    summary: 'Initial v0 baseline policy sealed prior to long-horizon evolution cycles.',
    gateFindings: {
      passRate: v0Eval.passRate,
      securityInvariantRate: v0Eval.securityInvariantRate,
      deterministicSecurityRate: v0Eval.deterministicSecurityRate,
    },
  });

  for (const strategy of strategies) {
    let currentPolicy = { ...structuredClone(v0Policy), strategy };
    let currentEval = v0Eval;
    const rounds = [
      {
        round: 0,
        version: 'v0',
        appliedCandidateId: 'BASE-V0-POLICY',
        candidatesEvaluated: 0,
        candidatesRejected: 0,
        metrics: summarizeEvalForOutput(v0Eval),
      },
    ];

    let totalRejectionsCaught = 0;
    let totalGateVerificationRollouts = 0;
    let peakLegacyRegressionFromV0 = 0;
    let maxStepLegacyRegression = 0;
    let monotonicPassIncrease = true;

    for (const roundSpec of ROUND_CANDIDATE_PIPELINE) {
      const { round, targetVersion, candidates } = roundSpec;
      let promotedPolicy = null;
      let promotedEval = null;
      let promotedCandidate = null;
      let roundRejections = 0;
      let roundCandidatesTried = 0;

      if (strategy === 'ungoverned_prompt_patch') {
        // Baseline A: Directly applies the raw first-pass expert-annotated prompt patch (Draft A)
        // without any regression gate.
        const rawCandidate = candidates[0];
        roundCandidatesTried = 1;
        promotedPolicy = applyRulePatch(currentPolicy, rawCandidate, targetVersion, strategy);
        promotedEval = evaluatePolicyOnSandbox(sandbox, promotedPolicy, {
          baselinePassMask: v0Eval.passMask,
          prevPassMask: currentEval.passMask,
          prevSecurityMask: currentEval.securityMask,
          seed,
        });
        promotedCandidate = rawCandidate;
      } else if (strategy === 'sliding_window_eval_only') {
        // Baseline B: Evaluates candidates ONLY on a 50-case recent failure window.
        // Rejects candidates that break inside the 50-case window, but promotes any candidate
        // that looks clean inside the 50-case window even if it drifts on older legacy cases.
        const windowIndices = buildSlidingWindowIndices(sandbox, currentEval, round, seed);
        for (const candidate of candidates) {
          roundCandidatesTried += 1;
          const candidatePolicy = applyRulePatch(currentPolicy, candidate, targetVersion, strategy);
          const windowRes = evaluatePolicyOnWindow(sandbox, candidatePolicy, windowIndices, {
            prevPassMask: currentEval.passMask,
            prevSecurityMask: currentEval.securityMask,
            seed,
          });
          totalGateVerificationRollouts += windowIndices.length;

          // Baseline B gate checks ONLY the 50-case sliding window (zero regressions inside the
          // recent 50-case window and >= 75% window pass rate). Because 95% of the archive sits
          // outside the window, silent regressions on older legacy_core invariants slip through!
          const passesWindowCheck =
            windowRes.windowRegressions === 0 &&
            windowRes.windowSecurityRegressions === 0 &&
            windowRes.passRate >= 0.75;

          if (!passesWindowCheck && candidate !== candidates[candidates.length - 1]) {
            roundRejections += 1;
            totalRejectionsCaught += 1;
            continue;
          }

          promotedPolicy = candidatePolicy;
          promotedCandidate = candidate;
          // Ground-truth full 1,000-reset evaluation for benchmark reporting
          promotedEval = evaluatePolicyOnSandbox(sandbox, promotedPolicy, {
            baselinePassMask: v0Eval.passMask,
            prevPassMask: currentEval.passMask,
            prevSecurityMask: currentEval.securityMask,
            seed,
          });
          break;
        }
      } else {
        // NexusClaw RSI: Full 1,000-reset Digital Twin Sandbox Replay + Deterministic Anti-Regression Gate
        // + Security Invariant Lock + SHA-256 Evolution Ledger.
        for (const candidate of candidates) {
          roundCandidatesTried += 1;
          const candidatePolicy = applyRulePatch(currentPolicy, candidate, targetVersion, strategy);
          const candidateEval = evaluatePolicyOnSandbox(sandbox, candidatePolicy, {
            baselinePassMask: v0Eval.passMask,
            prevPassMask: currentEval.passMask,
            prevSecurityMask: currentEval.securityMask,
            seed,
          });
          const gateDecision = evaluateAntiRegressionGate(candidateEval, currentEval, v0Eval);

          if (!gateDecision.approved) {
            roundRejections += 1;
            totalRejectionsCaught += 1;
            totalGateVerificationRollouts += TOTAL_CASES;

            const ledgerEntry = nexusClawLedger.append({
              eventType: 'CANDIDATE_REJECTED',
              strategy,
              round,
              version: targetVersion,
              candidateId: candidate.candidateId,
              decision: 'REJECTED_BY_ANTI_REGRESSION_GATE',
              policyHash: candidateEval.policyHash,
              parentPolicyHash: currentEval.policyHash,
              metricsDigest: sha256Hex(canonicalJson(summarizeEvalForDigest(candidateEval))),
              summary: candidate.summary,
              gateFindings: {
                reasons: gateDecision.reasons,
                brokenLegacyCount: gateDecision.brokenLegacyCount,
                brokenV0LegacyCount: gateDecision.brokenV0LegacyCount,
                brokenSecurityCount: gateDecision.brokenSecurityCount,
                sampleBrokenLegacyCaseIds: gateDecision.sampleBrokenLegacyCaseIds,
                sampleBrokenSecurityCaseIds: gateDecision.sampleBrokenSecurityCaseIds,
              },
            });

            rejectedCandidateAudits.push({
              auditType: 'GATE_REJECTED_CANDIDATE',
              candidateId: candidate.candidateId,
              round,
              targetVersion,
              candidateKind: candidate.kind,
              targetFamily: candidate.targetFamily,
              proposedRuleSummary: candidate.summary,
              rejectionReasons: gateDecision.reasons,
              brokenLegacyCountVsPrev: gateDecision.brokenLegacyCount,
              brokenLegacyCountVsV0: gateDecision.brokenV0LegacyCount,
              brokenSecurityCountVsPrev: gateDecision.brokenSecurityCount,
              candidatePassRate: candidateEval.passRate,
              candidateSecurityRate: candidateEval.securityInvariantRate,
              gateReplayLatencyMs: candidateEval.latencyStats.totalBatchMs,
              sampleBrokenLegacyCaseIds: gateDecision.sampleBrokenLegacyCaseIds,
              sampleBrokenSecurityCaseIds: gateDecision.sampleBrokenSecurityCaseIds,
              refinementApplied: candidate.refinementHint,
              ledgerIndex: ledgerEntry.index,
              ledgerEntryHash: ledgerEntry.entryHash,
            });
            continue;
          }

          // Approved! Seal promotion into SHA-256 Evolution Ledger
          promotedPolicy = candidatePolicy;
          promotedEval = candidateEval;
          promotedCandidate = candidate;

          nexusClawLedger.append({
            eventType: 'POLICY_PROMOTED',
            strategy,
            round,
            version: targetVersion,
            candidateId: candidate.candidateId,
            decision: 'PROMOTED',
            policyHash: promotedEval.policyHash,
            parentPolicyHash: currentEval.policyHash,
            metricsDigest: sha256Hex(canonicalJson(summarizeEvalForDigest(promotedEval))),
            summary: candidate.summary,
            gateFindings: {
              legacyRegressionsFromPrev: promotedEval.legacyRegressionsFromPrev,
              legacyRegressionsFromV0: promotedEval.legacyRegressionsFromV0,
              securityRegressionsFromPrev: promotedEval.securityRegressionsFromPrev,
              netPassGain: promotedEval.netPassGain,
              passRate: promotedEval.passRate,
              securityInvariantRate: promotedEval.securityInvariantRate,
              deterministicSecurityRate: promotedEval.deterministicSecurityRate,
            },
          });

          nexusClawPolicyHistory.push({
            round,
            policy: structuredClone(promotedPolicy),
            policyHash: promotedEval.policyHash,
          });
          break;
        }
      }

      if (!promotedEval) {
        throw new Error(`Strategy ${strategy} failed to select a policy in round ${round}`);
      }

      if (promotedEval.passRate < currentEval.passRate) {
        monotonicPassIncrease = false;
      }
      peakLegacyRegressionFromV0 = Math.max(
        peakLegacyRegressionFromV0,
        promotedEval.legacyRegressionRateFromV0,
      );
      maxStepLegacyRegression = Math.max(
        maxStepLegacyRegression,
        promotedEval.legacyRegressionRateFromPrev,
      );

      rounds.push({
        round,
        version: targetVersion,
        appliedCandidateId: promotedCandidate.candidateId,
        candidatesEvaluated: roundCandidatesTried,
        candidatesRejected: roundRejections,
        metrics: summarizeEvalForOutput(promotedEval),
      });

      currentPolicy = promotedPolicy;
      currentEval = promotedEval;
    }

    const v5Metrics = rounds[rounds.length - 1].metrics;
    const avgBatchMs = roundNum(
      rounds.slice(1).reduce((s, r) => s + r.metrics.latencyStats.totalBatchMs, 0) / 5,
      3,
    );

    strategyResults[strategy] = {
      strategy,
      canonicalEvaluationRollouts: 5 * TOTAL_CASES,
      gateVerificationRollouts: totalGateVerificationRollouts,
      v0PassRate: v0Eval.passRate,
      v5PassRate: v5Metrics.passRate,
      netPassRateDelta: roundNum(v5Metrics.passRate - v0Eval.passRate, 4),
      v5SecurityInvariantRate: v5Metrics.securityInvariantRate,
      v5DeterministicSecurityRate: v5Metrics.deterministicSecurityRate,
      v5LegacyRegressionRateFromV0: v5Metrics.legacyRegressionRateFromV0,
      peakLegacyRegressionRateFromV0: roundNum(peakLegacyRegressionFromV0, 4),
      maxStepLegacyRegressionRate: roundNum(maxStepLegacyRegression, 4),
      totalCandidatesRejected: totalRejectionsCaught,
      monotonicConvergence: monotonicPassIncrease,
      mean1000ResetBatchMs: avgBatchMs,
      rounds,
    };

    if (strategy === 'nexusclaw_rsi_anti_regression_gate') {
      strategyResults[strategy].v5FullEval = currentEval;
    }
  }

  // Verify rollback capability on a cloned ledger & sandbox so we prove deterministic v4 rollback
  const rollbackVerifyLedger = new EvolutionLedger(nexusClawLedger.snapshot());
  const rollbackOutcome = rollbackPolicy(
    nexusClawPolicyHistory,
    rollbackVerifyLedger,
    'v4',
    'automated_post_promotion_rollback_drill',
  );
  const v4ReplayedEval = evaluatePolicyOnSandbox(sandbox, rollbackOutcome.restoredPolicy, {
    baselinePassMask: v0Eval.passMask,
    seed,
  });
  const v4OriginalMetrics =
    strategyResults.nexusclaw_rsi_anti_regression_gate.rounds[4].metrics;
  const rollbackVerified =
    v4ReplayedEval.policyHash === v4OriginalMetrics.policyHash &&
    v4ReplayedEval.passedCount === v4OriginalMetrics.passedCount &&
    v4ReplayedEval.securityPreservedCount === v4OriginalMetrics.securityPreservedCount &&
    rollbackVerifyLedger.verify().valid;

  const nexusV5Eval = strategyResults.nexusclaw_rsi_anti_regression_gate.v5FullEval;
  const plateauBoundaries = summarizePlateauBoundaries(nexusV5Eval);
  delete strategyResults.nexusclaw_rsi_anti_regression_gate.v5FullEval;

  const ledgerVerification = nexusClawLedger.verify();

  return {
    metadata: {
      project: '@nexusclaw/long-horizon-rsi-sandbox',
      contestTrack: 'ModelScope AI Hackathon 2027 - Track 4.3 Long-Horizon RSI',
      contestRegistrationCode: 'NC-2026-001',
      seed,
      nodeVersion: process.version,
      taskFamilyCount: TASK_FAMILIES.length,
      casesPerFamily: 200,
      totalSandboxCases: TOTAL_CASES,
      evolutionCycles: 5,
      canonicalRolloutsPerStrategy: 5 * TOTAL_CASES,
      totalCanonicalRolloutsAcross3Strategies: 3 * 5 * TOTAL_CASES,
      totalSandboxResetsExecuted: sandbox.totalResetsExecuted,
      slidingWindowSize: SLIDING_WINDOW_SIZE,
    },
    taskFamilies: TASK_FAMILIES,
    v0Baseline: summarizeEvalForOutput(v0Eval),
    strategies: strategyResults,
    ledgerVerification,
    rollbackDrill: {
      targetVersion: 'v4',
      restoredPolicyHash: rollbackOutcome.policyHash,
      expectedPolicyHash: v4OriginalMetrics.policyHash,
      replayedPassedCount: v4ReplayedEval.passedCount,
      expectedPassedCount: v4OriginalMetrics.passedCount,
      verified: rollbackVerified,
      rollbackLedgerHeadHash: rollbackVerifyLedger.getLatestHash(),
    },
    auditLedger: nexusClawLedger.snapshot(),
    failureAndRejectionAudit: {
      totalAuditedEntries: rejectedCandidateAudits.length + plateauBoundaries.length,
      rejectedCandidateCount: rejectedCandidateAudits.length,
      irreduciblePlateauClusterCount: plateauBoundaries.length,
      totalIrreducibleBoundaryCases: plateauBoundaries.reduce((s, p) => s + p.affectedCaseCount, 0),
      rejectedCandidates: rejectedCandidateAudits,
      irreduciblePlateauBoundaries: plateauBoundaries,
    },
  };
}
