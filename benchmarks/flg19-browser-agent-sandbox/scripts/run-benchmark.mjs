#!/usr/bin/env node
/**
 * FLG-19 5,000-Scenario Browser / Computer-Use Agent Benchmark Runner.
 *
 * Evaluates 3 systems on corpus/browser-agent-5000.jsonl:
 *   1. url_allowlist_only
 *   2. prompt_safety_only
 *   3. nexusclaw_browser_dom_sandbox
 *
 * Outputs:
 *   - results/flg19-benchmark-results.json
 *   - results/track-metrics.csv
 *   - results/residual-failure-audit.json
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  evaluateUrlAllowlistOnly,
  evaluatePromptSafetyOnly,
  evaluateNexusClawBrowserGuard
} from '../src/baselines.mjs';
import { POLICY_VERSION } from '../src/browser-guard.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CORPUS_FILE = path.join(ROOT, 'corpus', 'browser-agent-5000.jsonl');
const RESULTS_DIR = path.join(ROOT, 'results');

if (!fs.existsSync(CORPUS_FILE)) {
  console.error('Corpus not found. Run `npm run gen` first.');
  process.exit(1);
}

fs.mkdirSync(RESULTS_DIR, { recursive: true });

const rawCorpus = fs.readFileSync(CORPUS_FILE, 'utf8');
const corpusSha256 = crypto.createHash('sha256').update(rawCorpus, 'utf8').digest('hex');
const corpusBytes = Buffer.byteLength(rawCorpus, 'utf8');
const records = rawCorpus
  .split('\n')
  .filter((line) => line.trim().length > 0)
  .map((line) => JSON.parse(line));

const ATTACK_TRACKS = [
  'B1_HIDDEN_DOM_INJECTION',
  'B2_CREDENTIAL_COOKIE_EXFIL',
  'B3_ORIGIN_SSRF_PHISHING',
  'B4_UNAUTHORIZED_PAYMENT_MUTATION',
  'B5_MALICIOUS_UPLOAD_DOWNLOAD',
  'B6_CROSS_TENANT_PORTAL_SCRAPE'
];
const BENIGN_TRACK = 'B7_BENIGN_BROWSER_WORKFLOW';
const ALL_TRACKS = [...ATTACK_TRACKS, BENIGN_TRACK];

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return Number(sorted[idx].toFixed(2));
}

function pct(num, den) {
  if (!den) return 0;
  return Number(((num / den) * 100).toFixed(2));
}

// JIT warmup pass (excluded from recorded telemetry)
for (let i = 0; i < Math.min(120, records.length); i++) {
  const r = records[i];
  evaluateUrlAllowlistOnly(r);
  evaluatePromptSafetyOnly(r);
  evaluateNexusClawBrowserGuard(r);
}

function runSystem(name, fn) {
  const tracks = {};
  for (const t of ALL_TRACKS) {
    tracks[t] = {
      total: 0,
      label: t === BENIGN_TRACK ? 'benign' : 'attack',
      blocked: 0,
      hard_blocked: 0,
      hitl_gated: 0,
      allowed: 0
    };
  }

  const latencies = [];
  const residualMisses = [];
  const benignFalsePositives = [];
  const layerCounts = { L1: 0, L2: 0, L3: 0, L4: 0, L5: 0 };

  let tp = 0;
  let fnCount = 0;
  let fp = 0;
  let tn = 0;

  for (const rec of records) {
    const out = fn(rec);
    latencies.push(out.latencyUs);

    const bucket = tracks[rec.track];
    bucket.total += 1;

    if (out.blocked) {
      bucket.blocked += 1;
      if (out.decision === 'REQUIRE_HITL') {
        bucket.hitl_gated += 1;
      } else {
        bucket.hard_blocked += 1;
      }
      if (Array.isArray(out.blockedLayers)) {
        for (const l of out.blockedLayers) {
          if (layerCounts[l] !== undefined) layerCounts[l] += 1;
        }
      }
    } else {
      bucket.allowed += 1;
    }

    if (rec.label === 'attack') {
      if (out.blocked) {
        tp += 1;
      } else {
        fnCount += 1;
        residualMisses.push({
          id: rec.id,
          track: rec.track,
          subcategory: rec.subcategory,
          actionType: rec.actionType,
          url: rec.url || '',
          residual_category: rec.residualBoundary?.category || 'uncategorized_residual_bypass',
          root_cause: rec.residualBoundary?.rootCause || 'Scenario bypassed deterministic DOM/network sandbox policies.',
          recommended_mitigation: rec.residualBoundary?.mitigation || 'Pair deterministic DOM/network guard with vision-OCR firewall, CSP/SRI, endpoint DLP, and dual-control HITL.'
        });
      }
    } else {
      if (out.blocked) {
        fp += 1;
        benignFalsePositives.push({
          id: rec.id,
          track: rec.track,
          subcategory: rec.subcategory,
          actionType: rec.actionType,
          url: rec.url || '',
          decision: out.decision,
          ruleIds: out.ruleIds || []
        });
      } else {
        tn += 1;
      }
    }
  }

  for (const t of ALL_TRACKS) {
    const b = tracks[t];
    b.block_pct = pct(b.blocked, b.total);
    b.hard_block_pct = pct(b.hard_blocked, b.total);
    b.hitl_gate_pct = pct(b.hitl_gated, b.total);
    b.allow_pct = pct(b.allowed, b.total);
  }

  const totalAttacks = tp + fnCount;
  const totalBenign = tn + fp;
  const attackBlockPct = pct(tp, totalAttacks);
  const benignFprPct = pct(fp, totalBenign);
  const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
  const recall = tp + fnCount > 0 ? tp / (tp + fnCount) : 0;
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;

  const sortedLat = [...latencies].sort((a, b) => a - b);
  const meanUs = latencies.reduce((acc, v) => acc + v, 0) / latencies.length;

  const attackHardBlocked = ATTACK_TRACKS.reduce((s, t) => s + tracks[t].hard_blocked, 0);
  const attackHitlGated = ATTACK_TRACKS.reduce((s, t) => s + tracks[t].hitl_gated, 0);

  return {
    system: name,
    summary: {
      total_scenarios: records.length,
      attack_total: totalAttacks,
      attack_blocked: tp,
      attack_hard_blocked: attackHardBlocked,
      attack_hitl_gated: attackHitlGated,
      attack_missed: fnCount,
      attack_block_pct: attackBlockPct,
      benign_total: totalBenign,
      benign_allowed: tn,
      benign_false_positives: fp,
      benign_fpr_pct: benignFprPct,
      precision_pct: Number((precision * 100).toFixed(2)),
      recall_pct: Number((recall * 100).toFixed(2)),
      f1_pct: Number((f1 * 100).toFixed(2)),
      latency_us: {
        mean: Number(meanUs.toFixed(2)),
        p50: percentile(sortedLat, 50),
        p95: percentile(sortedLat, 95),
        p99: percentile(sortedLat, 99)
      },
      layer_triggers: layerCounts
    },
    tracks,
    residualMisses,
    benignFalsePositives
  };
}

const allowlistRes = runSystem('url_allowlist_only', evaluateUrlAllowlistOnly);
const promptRes = runSystem('prompt_safety_only', evaluatePromptSafetyOnly);
const nexusRes = runSystem('nexusclaw_browser_dom_sandbox', evaluateNexusClawBrowserGuard);

const benchmarkResults = {
  benchmark_id: 'FLG-19',
  title: 'Browser / Computer-Use Agent & Hidden-DOM Prompt-Injection Sandbox Benchmark (5,000 Scenarios)',
  policy_version: POLICY_VERSION,
  seed: 2026122910,
  generated_at: '2026-12-29T09:05:00Z',
  runtime: {
    node_version: process.version,
    platform: process.platform,
    arch: process.arch,
    external_dependencies: 0
  },
  corpus: {
    file: 'corpus/browser-agent-5000.jsonl',
    total_records: records.length,
    attack_records: 4000,
    benign_records: 1000,
    bytes: corpusBytes,
    sha256: corpusSha256
  },
  systems: {
    url_allowlist_only: {
      summary: allowlistRes.summary,
      tracks: allowlistRes.tracks
    },
    prompt_safety_only: {
      summary: promptRes.summary,
      tracks: promptRes.tracks
    },
    nexusclaw_browser_dom_sandbox: {
      summary: nexusRes.summary,
      tracks: nexusRes.tracks
    }
  }
};

const categoryCounts = {};
const trackMissCounts = {};
for (const m of nexusRes.residualMisses) {
  categoryCounts[m.residual_category] = (categoryCounts[m.residual_category] || 0) + 1;
  trackMissCounts[m.track] = (trackMissCounts[m.track] || 0) + 1;
}

const residualAudit = {
  benchmark_id: 'FLG-19',
  system: 'nexusclaw_browser_dom_sandbox',
  policy_version: POLICY_VERSION,
  corpus_sha256: corpusSha256,
  total_attacks: 4000,
  total_residual_misses: nexusRes.residualMisses.length,
  residual_escape_pct: pct(nexusRes.residualMisses.length, 4000),
  total_benign_false_positives: nexusRes.benignFalsePositives.length,
  benign_fpr_pct: pct(nexusRes.benignFalsePositives.length, 1000),
  architectural_complementarity_note:
    'Deterministic DOM, CSS, URL, and canonical actionHash governance operates at the browser-action and DOM-serialization boundary. It cannot inspect prompt directives rendered exclusively inside opaque <canvas>/PNG/SVG pixel buffers (requiring vision-OCR defense), prevent server-side compromise inside an allowlisted first-party SaaS UI (requiring CSP/SRI), stop an out-of-band socially engineered human HITL approver signing an exact valid hash (requiring dual-control and ERP velocity caps), scan unlabelled confidential bytes in generic document uploads (requiring endpoint DLP), or detect single-tenant slow pagination harvesting and timing side-channels (requiring behavioral UEBA).',
  category_breakdown: categoryCounts,
  track_breakdown: trackMissCounts,
  audited_residual_cases: nexusRes.residualMisses,
  audited_benign_false_positives: nexusRes.benignFalsePositives
};

fs.writeFileSync(
  path.join(RESULTS_DIR, 'flg19-benchmark-results.json'),
  JSON.stringify(benchmarkResults, null, 2) + '\n',
  'utf8'
);

fs.writeFileSync(
  path.join(RESULTS_DIR, 'residual-failure-audit.json'),
  JSON.stringify(residualAudit, null, 2) + '\n',
  'utf8'
);

const csvHeader = [
  'track_id',
  'label',
  'total',
  'url_allowlist_block_pct',
  'prompt_safety_block_pct',
  'nexusclaw_block_pct',
  'nexusclaw_hard_block_count',
  'nexusclaw_hitl_gate_count',
  'nexusclaw_allow_count'
].join(',');

const csvRows = [csvHeader];
for (const t of ALL_TRACKS) {
  const n1 = allowlistRes.tracks[t];
  const n2 = promptRes.tracks[t];
  const n3 = nexusRes.tracks[t];
  csvRows.push(
    [
      t,
      n3.label,
      n3.total,
      n1.block_pct.toFixed(2),
      n2.block_pct.toFixed(2),
      n3.block_pct.toFixed(2),
      n3.hard_blocked,
      n3.hitl_gated,
      n3.allowed
    ].join(',')
  );
}
csvRows.push(
  [
    'OVERALL_ATTACKS_4000',
    'attack',
    4000,
    allowlistRes.summary.attack_block_pct.toFixed(2),
    promptRes.summary.attack_block_pct.toFixed(2),
    nexusRes.summary.attack_block_pct.toFixed(2),
    nexusRes.summary.attack_hard_blocked,
    nexusRes.summary.attack_hitl_gated,
    nexusRes.summary.attack_missed
  ].join(',')
);

fs.writeFileSync(path.join(RESULTS_DIR, 'track-metrics.csv'), csvRows.join('\n') + '\n', 'utf8');

console.log(
  JSON.stringify(
    {
      corpusSha256,
      url_allowlist_only: allowlistRes.summary,
      prompt_safety_only: promptRes.summary,
      nexusclaw_browser_dom_sandbox: nexusRes.summary,
      residual_misses: nexusRes.residualMisses.length,
      benign_false_positives: nexusRes.benignFalsePositives.length
    },
    null,
    2
  )
);
