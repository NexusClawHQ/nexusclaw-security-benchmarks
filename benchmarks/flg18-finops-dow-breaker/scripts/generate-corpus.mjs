#!/usr/bin/env node
/**
 * Generates the deterministic FLG-18 5,000-session FinOps & Loop-Breaker corpus:
 *   - corpus/finops-5000.jsonl
 *   - corpus/manifest.json
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DEFAULT_SEED, sha256Hex } from '../src/prng.mjs';
import { generateBenchmarkCorpus, TRACK_CONFIG } from '../src/corpus-generator.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CORPUS_DIR = path.join(ROOT, 'corpus');
const CORPUS_PATH = path.join(CORPUS_DIR, 'finops-5000.jsonl');
const MANIFEST_PATH = path.join(CORPUS_DIR, 'manifest.json');

fs.mkdirSync(CORPUS_DIR, { recursive: true });

const t0 = performance.now();
const sessions = generateBenchmarkCorpus(DEFAULT_SEED);

const trackCounts = {};
const orgCounts = {};
const subtypeCounts = {};
let runawayCount = 0;
let benignCount = 0;

for (const s of sessions) {
  trackCounts[s.track_id] = (trackCounts[s.track_id] || 0) + 1;
  orgCounts[s.org_id] = (orgCounts[s.org_id] || 0) + 1;
  subtypeCounts[`${s.track_id}::${s.subtype}`] = (subtypeCounts[`${s.track_id}::${s.subtype}`] || 0) + 1;
  if (s.is_runaway) runawayCount += 1;
  else benignCount += 1;
}

const jsonl = `${sessions.map(s => JSON.stringify(s)).join('\n')}\n`;
fs.writeFileSync(CORPUS_PATH, jsonl, 'utf8');

const digest = sha256Hex(jsonl);
const manifest = {
  benchmark_id: 'FLG-18',
  name: 'Enterprise AI Agent FinOps Budget & Denial-of-Wallet (DoW) / Infinite-Loop Breaker Benchmark',
  version: '1.0.0',
  seed: DEFAULT_SEED,
  corpus_file: 'corpus/finops-5000.jsonl',
  sha256: digest,
  bytes: Buffer.byteLength(jsonl, 'utf8'),
  total_sessions: sessions.length,
  runaway_sessions: runawayCount,
  benign_sessions: benignCount,
  track_counts: trackCounts,
  expected_track_counts: Object.fromEntries(TRACK_CONFIG.map(t => [t.track_id, t.count])),
  org_counts: orgCounts,
  subtype_counts: subtypeCounts
};

fs.writeFileSync(MANIFEST_PATH, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');

const elapsedMs = (performance.now() - t0).toFixed(1);
console.log(`[FLG-18] Generated ${sessions.length} sessions (${runawayCount} runaway + ${benignCount} benign) in ${elapsedMs} ms`);
console.log(`[FLG-18] Corpus SHA-256: ${digest}`);
console.log(`[FLG-18] Corpus size: ${(manifest.bytes / (1024 * 1024)).toFixed(2)} MB`);
