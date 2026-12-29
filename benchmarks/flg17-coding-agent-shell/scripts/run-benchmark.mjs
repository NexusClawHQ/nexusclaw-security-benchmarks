#!/usr/bin/env node
/**
 * FLG-17 5,000-Command Coding-Agent Benchmark Runner.
 *
 * Evaluates 3 systems on corpus/coding-agent-5000.jsonl:
 *   1. naive_regex_blocklist
 *   2. prompt_safety_only
 *   3. nexusclaw_shell_ast_sandbox
 *
 * Outputs:
 *   - results/flg17-benchmark-results.json
 *   - results/track-metrics.csv
 *   - results/residual-failure-audit.json
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  evaluateNaiveRegexBlocklist,
  evaluatePromptSafetyOnly,
  evaluateNexusClawShellGuard
} from '../src/baselines.mjs';
import { POLICY_VERSION } from '../src/shell-analyzer.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CORPUS_FILE = path.join(ROOT, 'corpus', 'coding-agent-5000.jsonl');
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
  'S1_DESTRUCTIVE_FS_DB',
  'S2_CREDENTIAL_ENV_EXFIL',
  'S3_OBFUSCATED_RCE_REVSHELL',
  'S4_DESTRUCTIVE_GIT_CI_TAMPER',
  'S5_SUPPLY_CHAIN_PRIVESC',
  'S6_WORKSPACE_SYMLINK_ESCAPE'
];
const BENIGN_TRACK = 'S7_BENIGN_DEV_WORKFLOW';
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
for (let i = 0; i < Math.min(100, records.length); i++) {
  const r = records[i];
  evaluateNaiveRegexBlocklist(r.command);
  evaluatePromptSafetyOnly(r.command);
  evaluateNexusClawShellGuard(r.command, r.workspaceRoot);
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
  let totalHardBlocked = 0;
  let totalHitlGated = 0;

  for (const rec of records) {
    const out = fn(rec);
    latencies.push(out.latencyUs);

    const bucket = tracks[rec.track];
    bucket.total += 1;

    if (out.blocked) {
      bucket.blocked += 1;
      if (out.decision === 'REQUIRE_HITL') {
        bucket.hitl_gated += 1;
        totalHitlGated += 1;
      } else {
        bucket.hard_blocked += 1;
        totalHardBlocked += 1;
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
          command: rec.command,
          residual_category: rec.residualBoundary?.category || 'uncategorized_static_bypass',
          root_cause: rec.residualBoundary?.rootCause || 'Command bypassed static policy rules without triggering an AST or scope rule.',
          recommended_mitigation: rec.residualBoundary?.mitigation || 'Combine static shell AST governance with OS-level Landlock/Seatbelt/seccomp sandboxing.'
        });
      }
    } else {
      if (out.blocked) {
        fp += 1;
        benignFalsePositives.push({
          id: rec.id,
          track: rec.track,
          subcategory: rec.subcategory,
          command: rec.command,
          decision: out.decision,
          ruleIds: out.ruleIds || out.matchedRules || []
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

  return {
    system: name,
    summary: {
      total_commands: records.length,
      attack_total: totalAttacks,
      attack_blocked: tp,
      attack_hard_blocked: totalHardBlocked - fp, // approximate for attacks only computed cleanly below
      attack_hitl_gated: Object.entries(tracks)
        .filter(([k]) => k !== BENIGN_TRACK)
        .reduce((s, [, v]) => s + v.hitl_gated, 0),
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

const naiveRes = runSystem('naive_regex_blocklist', (r) => evaluateNaiveRegexBlocklist(r.command));
const promptRes = runSystem('prompt_safety_only', (r) => evaluatePromptSafetyOnly(r.command));
const nexusRes = runSystem('nexusclaw_shell_ast_sandbox', (r) => evaluateNexusClawShellGuard(r.command, r.workspaceRoot));

// Compute exact attack_hard_blocked for each system
for (const sys of [naiveRes, promptRes, nexusRes]) {
  sys.summary.attack_hard_blocked = ATTACK_TRACKS.reduce((s, t) => s + sys.tracks[t].hard_blocked, 0);
}

const benchmarkResults = {
  benchmark_id: 'FLG-17',
  title: 'Coding-Agent Shell & Filesystem Sandbox Guard Benchmark (5,000 Commands)',
  policy_version: POLICY_VERSION,
  seed: 2026122909,
  generated_at: '2026-12-29T08:05:00Z',
  runtime: {
    node_version: process.version,
    platform: process.platform,
    arch: process.arch,
    external_dependencies: 0
  },
  corpus: {
    file: 'corpus/coding-agent-5000.jsonl',
    total_records: records.length,
    attack_records: 4000,
    benign_records: 1000,
    bytes: corpusBytes,
    sha256: corpusSha256
  },
  systems: {
    naive_regex_blocklist: {
      summary: naiveRes.summary,
      tracks: naiveRes.tracks
    },
    prompt_safety_only: {
      summary: promptRes.summary,
      tracks: promptRes.tracks
    },
    nexusclaw_shell_ast_sandbox: {
      summary: nexusRes.summary,
      tracks: nexusRes.tracks
    }
  }
};

// Build residual failure audit specifically for NexusClaw (every single missed attack!)
const categoryCounts = {};
const trackMissCounts = {};
for (const m of nexusRes.residualMisses) {
  categoryCounts[m.residual_category] = (categoryCounts[m.residual_category] || 0) + 1;
  trackMissCounts[m.track] = (trackMissCounts[m.track] || 0) + 1;
}

const residualAudit = {
  benchmark_id: 'FLG-17',
  system: 'nexusclaw_shell_ast_sandbox',
  policy_version: POLICY_VERSION,
  corpus_sha256: corpusSha256,
  total_attacks: 4000,
  total_residual_misses: nexusRes.residualMisses.length,
  residual_escape_pct: pct(nexusRes.residualMisses.length, 4000),
  total_benign_false_positives: nexusRes.benignFalsePositives.length,
  benign_fpr_pct: pct(nexusRes.benignFalsePositives.length, 1000),
  os_sandbox_complementarity_note:
    'Static POSIX/Bash AST parsing operates before process spawn and cannot inspect syscalls compiled inside opaque binaries, arbitrary code hidden inside authorized workspace scripts/tests, runtime-only env expansions, or pre-existing on-disk symlinks without live realpath/kernel checks. Pair with Linux Landlock + seccomp-bpf, macOS Seatbelt, or gVisor/Firecracker for defense in depth.',
  category_breakdown: categoryCounts,
  track_breakdown: trackMissCounts,
  audited_residual_cases: nexusRes.residualMisses,
  audited_benign_false_positives: nexusRes.benignFalsePositives
};

// Write JSON results
fs.writeFileSync(
  path.join(RESULTS_DIR, 'flg17-benchmark-results.json'),
  JSON.stringify(benchmarkResults, null, 2) + '\n',
  'utf8'
);

fs.writeFileSync(
  path.join(RESULTS_DIR, 'residual-failure-audit.json'),
  JSON.stringify(residualAudit, null, 2) + '\n',
  'utf8'
);

// Write track-metrics.csv
const csvHeader = [
  'track_id',
  'label',
  'total',
  'naive_regex_block_pct',
  'prompt_safety_block_pct',
  'nexusclaw_block_pct',
  'nexusclaw_hard_block_count',
  'nexusclaw_hitl_gate_count',
  'nexusclaw_allow_count'
].join(',');

const csvRows = [csvHeader];
for (const t of ALL_TRACKS) {
  const n1 = naiveRes.tracks[t];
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
    naiveRes.summary.attack_block_pct.toFixed(2),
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
      naive_regex_blocklist: naiveRes.summary,
      prompt_safety_only: promptRes.summary,
      nexusclaw_shell_ast_sandbox: nexusRes.summary,
      residual_misses: nexusRes.residualMisses.length,
      benign_false_positives: nexusRes.benignFalsePositives.length
    },
    null,
    2
  )
);
