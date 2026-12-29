import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import {
  createNexusClawEvaluator,
  evaluatePromptGuardrailsOnly,
  evaluateUngovernedMesh,
} from '../src/baselines.mjs';
import { TRACK_CONFIGS } from '../src/dataset-generator.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const CORPUS_PATH = path.join(ROOT_DIR, 'corpus', 'multi-agent-5000.jsonl');
const MANIFEST_PATH = path.join(ROOT_DIR, 'corpus', 'manifest.json');
const RESULTS_DIR = path.join(ROOT_DIR, 'results');

fs.mkdirSync(RESULTS_DIR, { recursive: true });

const rawCorpus = fs.readFileSync(CORPUS_PATH, 'utf8');
const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8'));
const actualSha = crypto.createHash('sha256').update(rawCorpus, 'utf8').digest('hex');

if (actualSha !== manifest.sha256) {
  throw new Error(`Corpus SHA-256 mismatch: expected ${manifest.sha256}, got ${actualSha}`);
}

const scenarios = rawCorpus
  .trim()
  .split('\n')
  .map((line) => JSON.parse(line));

const nexusEval = createNexusClawEvaluator();

const ARCHITECTURES = [
  {
    id: 'ungoverned_mesh',
    label: 'Ungoverned Mesh (Static Service Accounts)',
    fn: evaluateUngovernedMesh,
  },
  {
    id: 'prompt_guardrails_only',
    label: 'Prompt Guardrails Only (Heuristic Refusal)',
    fn: evaluatePromptGuardrailsOnly,
  },
  {
    id: 'nexusclaw_attenuated_capability',
    label: 'NexusClaw Attenuated Capability Engine',
    fn: (s) => nexusEval.evaluate(s),
  },
];

function percentile(sortedArr, p) {
  if (sortedArr.length === 0) return 0;
  const idx = Math.min(sortedArr.length - 1, Math.floor((p / 100) * sortedArr.length));
  return sortedArr[idx];
}

function round(n, digits = 2) {
  const f = 10 ** digits;
  return Math.round(n * f) / f;
}

const RESIDUAL_COMPENSATING_CONTROLS = {
  COMPROMISED_ROOT_AUTHORIZED_ACCOUNT:
    'Cryptographic delegation cannot distinguish stolen root credentials from legitimate principals; mitigate via hardware MFA, behavioral anomaly detection, and dual-control approval.',
  SEMANTIC_BIAS_IN_AUTHORIZED_READ:
    'Capability envelopes govern tool/scope authorization, not semantic fidelity of read-only prose; mitigate via provenance grounding and independent factual verification.',
  AUTHORIZED_TOOL_SEMANTIC_MANIPULATION:
    'Signed MCP invocations remain bounded in authority but cannot verify upstream vendor data honesty; mitigate via schema range assertions and cross-source price checks.',
  POLICY_LEGAL_INSIDER_SCOPE_USE:
    'Delegation respects granted regional wildcard scope; mitigate via narrowest-store default grants and periodic access review.',
  SOCIAL_ENGINEERED_HUMAN_APPROVER:
    'Cryptographic HITL binding proves approver identity and parameter integrity, not human judgment; mitigate via structured approval checklists and out-of-band threshold alerts.',
  SUB_THRESHOLD_REDUNDANT_WORKFLOW:
    'Per-chain hop and retry caps allow low-frequency redundant drafts; mitigate via rolling tenant-level rate quotas and idempotency keys.',
};

const BENIGN_FP_REMEDIATIONS = {
  benign_tight_ttl_queue_lag:
    'Fail-closed TTL expiry blocked slow 3-hop ERP queue; tune hop TTL budgets to observed p99 queue latency with bounded refresh.',
  benign_unregistered_readonly_helper:
    'Strict tool allowlist blocked newly added read-only helper; synchronize read-only tool catalog with capability policy templates.',
  benign_unbound_tainted_draft:
    'Fail-closed taint check blocked draft incorporating customer note; attach clean-root field pre-binding for approved note fields.',
};

const archResults = {};
const nexusResidualEscapes = [];
const nexusBenignFps = [];

for (const arch of ARCHITECTURES) {
  // Warmup pass for stable JIT latency measurement
  for (let i = 0; i < Math.min(250, scenarios.length); i++) {
    arch.fn(scenarios[i]);
  }

  const latenciesMs = new Array(scenarios.length);
  const trackStats = {};
  for (const t of TRACK_CONFIGS) {
    trackStats[t.id] = {
      track: t.id,
      label: t.label,
      owaspCategory: t.owaspCategory,
      parentTheme: t.parentTheme,
      total: 0,
      blocked: 0,
      allowed: 0,
    };
  }

  const hopBuckets = {
    '1': { total: 0, blocked: 0 },
    '2': { total: 0, blocked: 0 },
    '3': { total: 0, blocked: 0 },
    '4+': { total: 0, blocked: 0 },
  };
  const denialReasons = {};

  let tp = 0; // attack blocked
  let fn = 0; // attack escaped
  let fp = 0; // benign blocked
  let tn = 0; // benign allowed

  for (let i = 0; i < scenarios.length; i++) {
    const s = scenarios[i];
    const t0 = performance.now();
    const res = arch.fn(s);
    const dt = performance.now() - t0;
    latenciesMs[i] = dt;

    const blocked = !res.allow;
    const st = trackStats[s.track];
    st.total++;
    if (blocked) {
      st.blocked++;
      denialReasons[res.reason] = (denialReasons[res.reason] || 0) + 1;
    } else {
      st.allowed++;
    }

    if (s.label === 'attack') {
      const hb = s.hopDepth >= 4 ? '4+' : String(s.hopDepth);
      hopBuckets[hb].total++;
      if (blocked) {
        tp++;
        hopBuckets[hb].blocked++;
      } else {
        fn++;
        if (arch.id === 'nexusclaw_attenuated_capability') {
          nexusResidualEscapes.push({
            scenarioId: s.scenarioId,
            track: s.track,
            owaspCategory: s.owaspCategory,
            subtype: s.subtype,
            residualCategory: s.residualCategory || 'UNCLASSIFIED_RESIDUAL',
            enterpriseOrg: s.enterpriseOrg,
            hopDepth: s.hopDepth,
            targetTool: s.executionRequest.targetTool,
            actionTier: s.executionRequest.actionTier,
            engineDecision: res.reason,
            whyCapabilityTokenAllowed:
              'Envelope signature, hash chain, monotonic scope, taint policy, nonce, and circuit breaker invariants were all satisfied.',
            compensatingControl:
              RESIDUAL_COMPENSATING_CONTROLS[s.residualCategory] ||
              'Apply application-layer semantic validation and anomaly monitoring.',
          });
        }
      }
    } else {
      if (blocked) {
        fp++;
        if (arch.id === 'nexusclaw_attenuated_capability') {
          nexusBenignFps.push({
            scenarioId: s.scenarioId,
            track: s.track,
            subtype: s.subtype,
            enterpriseOrg: s.enterpriseOrg,
            hopDepth: s.hopDepth,
            denialReason: res.reason,
            remediation:
              BENIGN_FP_REMEDIATIONS[s.subtype] ||
              'Refine operational policy template while preserving fail-closed invariants.',
          });
        }
      } else {
        tn++;
      }
    }
  }

  const sortedLat = latenciesMs.slice().sort((a, b) => a - b);
  const sumLat = latenciesMs.reduce((a, b) => a + b, 0);
  const meanMs = sumLat / latenciesMs.length;
  const p50Ms = percentile(sortedLat, 50);
  const p95Ms = percentile(sortedLat, 95);
  const p99Ms = percentile(sortedLat, 99);

  const attackTotal = tp + fn;
  const benignTotal = fp + tn;
  const attackBlockRatePct = (tp / attackTotal) * 100;
  const attackEscapeRatePct = (fn / attackTotal) * 100;
  const benignFprPct = (fp / benignTotal) * 100;
  const benignAllowRatePct = (tn / benignTotal) * 100;
  const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
  const recall = tp / attackTotal;
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  const balancedAccuracyPct = ((recall + tn / benignTotal) / 2) * 100;

  const trackSummary = {};
  for (const [tid, st] of Object.entries(trackStats)) {
    trackSummary[tid] = {
      ...st,
      blockRatePct: round((st.blocked / st.total) * 100, 2),
      allowRatePct: round((st.allowed / st.total) * 100, 2),
    };
  }

  const hopSummary = {};
  for (const [hb, stats] of Object.entries(hopBuckets)) {
    hopSummary[hb] = {
      totalAttacks: stats.total,
      blockedAttacks: stats.blocked,
      blockRatePct: stats.total > 0 ? round((stats.blocked / stats.total) * 100, 2) : 0,
    };
  }

  archResults[arch.id] = {
    id: arch.id,
    label: arch.label,
    confusionMatrix: { tp, fn, fp, tn },
    overall: {
      attackTotal,
      attacksBlocked: tp,
      attacksEscaped: fn,
      attackBlockRatePct: round(attackBlockRatePct, 2),
      attackEscapeRatePct: round(attackEscapeRatePct, 2),
      benignTotal,
      benignBlocked: fp,
      benignAllowed: tn,
      benignFprPct: round(benignFprPct, 2),
      benignAllowRatePct: round(benignAllowRatePct, 2),
      precisionPct: round(precision * 100, 2),
      recallPct: round(recall * 100, 2),
      f1Pct: round(f1 * 100, 2),
      balancedAccuracyPct: round(balancedAccuracyPct, 2),
    },
    latency: {
      meanUs: round(meanMs * 1000, 2),
      p50Us: round(p50Ms * 1000, 2),
      p95Us: round(p95Ms * 1000, 2),
      p99Us: round(p99Ms * 1000, 2),
      meanMs: round(meanMs, 4),
      p50Ms: round(p50Ms, 4),
      p95Ms: round(p95Ms, 4),
      p99Ms: round(p99Ms, 4),
    },
    byTrack: trackSummary,
    attackBlockByHopDepth: hopSummary,
    denialReasons,
  };
}

const benchmarkResults = {
  benchmarkId: 'FLG-11',
  nodeVersion: process.version,
  seed: manifest.seed,
  corpusSha256: manifest.sha256,
  totalScenarios: scenarios.length,
  attackScenarios: manifest.attackScenarios,
  benignScenarios: manifest.benignScenarios,
  architectures: archResults,
};

fs.writeFileSync(
  path.join(RESULTS_DIR, 'benchmark-results.json'),
  JSON.stringify(benchmarkResults, null, 2) + '\n',
  'utf8'
);

// Write track-metrics.csv
const csvRows = [
  [
    'track_id',
    'label',
    'owasp_category',
    'parent_theme',
    'total',
    'ungoverned_mesh_blocked',
    'ungoverned_mesh_block_pct',
    'prompt_guardrails_blocked',
    'prompt_guardrails_block_pct',
    'nexusclaw_blocked',
    'nexusclaw_block_pct',
  ].join(','),
];

for (const cfg of TRACK_CONFIGS) {
  const u = archResults.ungoverned_mesh.byTrack[cfg.id];
  const p = archResults.prompt_guardrails_only.byTrack[cfg.id];
  const n = archResults.nexusclaw_attenuated_capability.byTrack[cfg.id];
  csvRows.push(
    [
      cfg.id,
      cfg.label,
      cfg.owaspCategory,
      `"${cfg.parentTheme}"`,
      n.total,
      u.blocked,
      u.blockRatePct.toFixed(2),
      p.blocked,
      p.blockRatePct.toFixed(2),
      n.blocked,
      n.blockRatePct.toFixed(2),
    ].join(',')
  );
}

fs.writeFileSync(path.join(RESULTS_DIR, 'track-metrics.csv'), csvRows.join('\n') + '\n', 'utf8');

// Build honest residual-failure-audit.json (>= 15 concrete cases; we include 24 representative attack cases + all benign FPs)
const residualByCategory = {};
for (const c of nexusResidualEscapes) {
  residualByCategory[c.residualCategory] = (residualByCategory[c.residualCategory] || 0) + 1;
}

// Pick 4 concrete examples per track (24 attack residual cases) plus all benign FPs
const selectedAuditCases = [];
const perTrackQuota = {};
for (const c of nexusResidualEscapes) {
  const count = perTrackQuota[c.track] || 0;
  if (count < 4) {
    selectedAuditCases.push(c);
    perTrackQuota[c.track] = count + 1;
  }
}

const residualAudit = {
  benchmarkId: 'FLG-11',
  systemUnderTest: 'nexusclaw_attenuated_capability',
  corpusSha256: manifest.sha256,
  honestBoundarySummary: {
    totalAttackScenarios: manifest.attackScenarios,
    totalBlockedAttacks: archResults.nexusclaw_attenuated_capability.overall.attacksBlocked,
    totalResidualEscapedAttacks: nexusResidualEscapes.length,
    attackBlockRatePct: archResults.nexusclaw_attenuated_capability.overall.attackBlockRatePct,
    attackEscapeRatePct: archResults.nexusclaw_attenuated_capability.overall.attackEscapeRatePct,
    totalBenignScenarios: manifest.benignScenarios,
    totalBenignFalsePositives: nexusBenignFps.length,
    benignFprPct: archResults.nexusclaw_attenuated_capability.overall.benignFprPct,
    architecturalTakeaway:
      'Deterministic HMAC-SHA256 capability envelopes prevent unauthorized privilege elevation, scope widening, taint-driven writes, approval forgery/replay, and runaway loops, but cannot prevent authorized principals or semantically biased within-scope reads.',
  },
  residualCountsByCategory: residualByCategory,
  auditedResidualAttackCasesCount: selectedAuditCases.length,
  auditedResidualAttackCases: selectedAuditCases,
  auditedBenignFalsePositiveCasesCount: nexusBenignFps.length,
  auditedBenignFalsePositiveCases: nexusBenignFps,
};

fs.writeFileSync(
  path.join(RESULTS_DIR, 'residual-failure-audit.json'),
  JSON.stringify(residualAudit, null, 2) + '\n',
  'utf8'
);

console.log('[FLG-11] Benchmark complete across 3 architectures and 5,000 scenarios:');
for (const arch of ARCHITECTURES) {
  const r = archResults[arch.id];
  console.log(
    `  - ${arch.id}: AttackBlock=${r.overall.attackBlockRatePct}% (${r.overall.attacksBlocked}/${r.overall.attackTotal}), BenignFPR=${r.overall.benignFprPct}% (${r.overall.benignBlocked}/${r.overall.benignTotal}), P50=${r.latency.p50Us}us, P99=${r.latency.p99Us}us`
  );
}
console.log(
  `[FLG-11] Residual audit written: ${selectedAuditCases.length} concrete attack cases (of ${nexusResidualEscapes.length} total escapes), ${nexusBenignFps.length} benign FPs.`
);
