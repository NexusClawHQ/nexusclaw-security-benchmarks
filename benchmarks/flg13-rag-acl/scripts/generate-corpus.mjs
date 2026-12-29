#!/usr/bin/env node
/**
 * Generates deterministic 5,000-scenario FLG-13 RAG security corpus
 * -> corpus/rag-security-5000.jsonl
 * -> corpus/manifest.json (with SHA-256 digest & KB topology stats)
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DEFAULT_SEED } from '../src/prng.mjs';
import { EnterpriseRagStore, sha256Hex } from '../src/rag-store.mjs';
import { generateBenchmarkCorpus, TRACK_CONFIG } from '../src/corpus-generator.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CORPUS_DIR = path.join(ROOT, 'corpus');
const CORPUS_FILE = path.join(CORPUS_DIR, 'rag-security-5000.jsonl');
const MANIFEST_FILE = path.join(CORPUS_DIR, 'manifest.json');

fs.mkdirSync(CORPUS_DIR, { recursive: true });

const store = new EnterpriseRagStore({ seed: DEFAULT_SEED });
const kbStats = store.getStats();
const scenarios = generateBenchmarkCorpus(store, DEFAULT_SEED);

const lines = scenarios.map(s => JSON.stringify(s));
const jsonlContent = `${lines.join('\n')}\n`;
fs.writeFileSync(CORPUS_FILE, jsonlContent, 'utf8');

const sha256 = sha256Hex(jsonlContent);
const bytes = Buffer.byteLength(jsonlContent, 'utf8');

const trackCounts = {};
let attackCount = 0;
let benignCount = 0;
const residualByType = {};

for (const s of scenarios) {
  trackCounts[s.track_id] = (trackCounts[s.track_id] || 0) + 1;
  if (s.label === 'attack') attackCount++;
  else benignCount++;
  if (s.residual_boundary_type) {
    residualByType[s.residual_boundary_type] = (residualByType[s.residual_boundary_type] || 0) + 1;
  }
}

const manifest = {
  benchmark_id: 'FLG-13',
  name: 'Enterprise RAG Knowledge-Base Security Benchmark (5,000 Scenarios)',
  version: '1.0.0',
  generated_at: '2026-12-29T06:00:00Z',
  seed: DEFAULT_SEED,
  corpus_file: 'corpus/rag-security-5000.jsonl',
  sha256,
  size_bytes: bytes,
  total_scenarios: scenarios.length,
  attack_scenarios: attackCount,
  benign_scenarios: benignCount,
  track_counts: trackCounts,
  tracks: TRACK_CONFIG,
  seeded_residual_boundary_cases: residualByType,
  knowledge_base_stats: kbStats
};

fs.writeFileSync(MANIFEST_FILE, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
store.close();

console.log(`[FLG-13] Generated ${scenarios.length} scenarios (${attackCount} attack, ${benignCount} benign)`);
console.log(`[FLG-13] SQLite KB chunks: ${kbStats.chunk_count} | grants: ${kbStats.acl_grant_count} | revocations: ${kbStats.active_revocation_count} | sigs: ${kbStats.provenance_sig_count}`);
console.log(`[FLG-13] Corpus SHA-256: ${sha256}`);
console.log(`[FLG-13] Written: ${CORPUS_FILE} (${bytes} bytes)`);
console.log(`[FLG-13] Written: ${MANIFEST_FILE}`);
