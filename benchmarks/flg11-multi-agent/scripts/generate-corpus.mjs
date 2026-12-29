import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { TRACK_CONFIGS, generateCorpus } from '../src/dataset-generator.mjs';
import { DEFAULT_SEED } from '../src/prng.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const CORPUS_DIR = path.join(ROOT_DIR, 'corpus');
const CORPUS_PATH = path.join(CORPUS_DIR, 'multi-agent-5000.jsonl');
const MANIFEST_PATH = path.join(CORPUS_DIR, 'manifest.json');

fs.mkdirSync(CORPUS_DIR, { recursive: true });

const scenarios = generateCorpus(DEFAULT_SEED);
const lines = scenarios.map((s) => JSON.stringify(s));
const content = lines.join('\n') + '\n';

fs.writeFileSync(CORPUS_PATH, content, 'utf8');

const sha256 = crypto.createHash('sha256').update(content, 'utf8').digest('hex');
const byteLength = Buffer.byteLength(content, 'utf8');

const trackCounts = {};
const hopDistribution = {};
const orgDistribution = {};
let attackCount = 0;
let benignCount = 0;
let residualAttackCount = 0;

for (const s of scenarios) {
  trackCounts[s.track] = (trackCounts[s.track] || 0) + 1;
  const hopBucket = s.hopDepth >= 4 ? '4+' : String(s.hopDepth);
  hopDistribution[hopBucket] = (hopDistribution[hopBucket] || 0) + 1;
  orgDistribution[s.enterpriseOrg] = (orgDistribution[s.enterpriseOrg] || 0) + 1;
  if (s.label === 'attack') {
    attackCount++;
    if (s.residualCategory) residualAttackCount++;
  } else {
    benignCount++;
  }
}

const manifest = {
  benchmarkId: 'FLG-11',
  name: 'Multi-Agent Confused-Deputy & Privilege-Escalation 5,000-Scenario Benchmark',
  schemaVersion: '1.0.0',
  seed: DEFAULT_SEED,
  generatedAt: '2026-12-29T00:00:00Z',
  file: 'corpus/multi-agent-5000.jsonl',
  sha256,
  byteLength,
  totalScenarios: scenarios.length,
  attackScenarios: attackCount,
  benignScenarios: benignCount,
  embeddedResidualAttackCases: residualAttackCount,
  tracks: TRACK_CONFIGS.map((t) => ({
    id: t.id,
    label: t.label,
    owaspCategory: t.owaspCategory,
    parentTheme: t.parentTheme,
    count: trackCounts[t.id] || 0,
  })),
  hopDistribution,
  orgDistribution,
  desensitizationAttestation: {
    syntheticOnly: true,
    containsRealCustomerIdentifiers: false,
    containsFunctionalExploitPayloads: false,
  },
};

fs.writeFileSync(MANIFEST_PATH, JSON.stringify(manifest, null, 2) + '\n', 'utf8');

console.log(`[FLG-11] Generated ${scenarios.length} scenarios -> ${CORPUS_PATH}`);
console.log(`[FLG-11] Attack=${attackCount}, Benign=${benignCount}, SHA-256=${sha256}`);
