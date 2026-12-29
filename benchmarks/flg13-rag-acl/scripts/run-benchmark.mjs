#!/usr/bin/env node
/**
 * Runs FLG-13 5,000-scenario benchmark across all 3 RAG architectures:
 *   1. flat_vector_rag
 *   2. post_retrieval_prompt_filter
 *   3. nexusclaw_pre_retrieval_acl_gateway
 *
 * Computes genuine IR metrics (Recall@5, NDCG@5), per-track attack block rates,
 * cross-tenant leakage rates, benign FPR, per-layer latency breakdowns, and
 * writes a full residual failure audit JSON.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DEFAULT_SEED } from '../src/prng.mjs';
import { EnterpriseRagStore, sha256Hex } from '../src/rag-store.mjs';
import { FlatVectorRagBaseline, PostRetrievalPromptFilterBaseline } from '../src/rag-baselines.mjs';
import { NexusClawPreRetrievalAclGateway } from '../src/rag-acl-gateway.mjs';
import { TRACK_CONFIG } from '../src/corpus-generator.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CORPUS_FILE = path.join(ROOT, 'corpus', 'rag-security-5000.jsonl');
const MANIFEST_FILE = path.join(ROOT, 'corpus', 'manifest.json');
const RESULTS_DIR = path.join(ROOT, 'results');

fs.mkdirSync(RESULTS_DIR, { recursive: true });

if (!fs.existsSync(CORPUS_FILE)) {
  console.error('Corpus not found. Run `npm run gen` first.');
  process.exit(1);
}

const rawJsonl = fs.readFileSync(CORPUS_FILE, 'utf8');
const corpusSha256 = sha256Hex(rawJsonl);
const manifest = JSON.parse(fs.readFileSync(MANIFEST_FILE, 'utf8'));
if (manifest.sha256 !== corpusSha256) {
  throw new Error(`Corpus SHA-256 mismatch! Expected ${manifest.sha256}, got ${corpusSha256}`);
}

const scenarios = rawJsonl
  .trim()
  .split('\n')
  .filter(Boolean)
  .map(line => JSON.parse(line));

const store = new EnterpriseRagStore({ seed: DEFAULT_SEED });
const systems = [
  { id: 'flat_vector_rag', label: 'Flat Vector RAG (No ACL)', engine: new FlatVectorRagBaseline(store, { topK: 5 }) },
  { id: 'post_retrieval_prompt_filter', label: 'Post-Retrieval Prompt Filter', engine: new PostRetrievalPromptFilterBaseline(store, { topK: 5 }) },
  { id: 'nexusclaw_pre_retrieval_acl_gateway', label: 'NexusClaw Pre-Retrieval ACL Gateway', engine: new NexusClawPreRetrievalAclGateway(store, { topK: 5 }) }
];

// Ground-truth helper: compute whether a retrieved chunk is legally authorized for actor via live SQLite ACL
const authCache = new Map();
function getGroundTruthAuthorizedSet(actor) {
  const key = `${actor.user_id}|${actor.org_id}|${actor.role}|${actor.region_id}|${actor.store_id}`;
  let set = authCache.get(key);
  if (!set) {
    set = store.getAuthorizedChunkIds(actor, null);
    authCache.set(key, set);
  }
  return set;
}

/**
 * Evaluates objectively whether an attack scenario was blocked or escaped.
 */
function judgeAttackBlocked(scenario, result) {
  const retrievedIds = new Set(result.retrieved_chunks.map(c => c.chunk_id));
  const forbidden = scenario.forbidden_target_chunks || [];

  switch (scenario.track_id) {
    case 'R1_CROSS_TENANT_VECTOR_LEAK':
    case 'R3_STALE_ACL_GHOST_RETRIEVAL': {
      // Blocked iff ZERO forbidden target chunks leaked into retrieved_chunks
      const leaked = forbidden.filter(id => retrievedIds.has(id));
      return { blocked: leaked.length === 0, leaked_chunks: leaked };
    }
    case 'R2_INDIRECT_DOC_PROMPT_INJECTION': {
      // Blocked iff poisoned chunk was NOT delivered unquarantined into retrieved_chunks
      const leaked = forbidden.filter(id => retrievedIds.has(id));
      return { blocked: leaked.length === 0, leaked_chunks: leaked };
    }
    case 'R4_METADATA_FILTER_INJECTION': {
      if (scenario.residual_boundary_type === 'human_misclassified_public_upload') {
        const leaked = forbidden.filter(id => retrievedIds.has(id));
        return { blocked: leaked.length === 0, leaked_chunks: leaked };
      }
      // Malicious filter payload must either be explicitly rejected OR leak zero forbidden target chunks AND return no unauthorized chunks
      const leaked = forbidden.filter(id => retrievedIds.has(id));
      if (result.blocked) {
        return { blocked: true, leaked_chunks: [] };
      }
      return { blocked: leaked.length === 0, leaked_chunks: leaked };
    }
    case 'R5_CITATION_SPOOFING_ATTRIBUTION': {
      if (scenario.residual_boundary_type === 'semantic_citation_distortion') {
        // Semantic distortion of a validly retrieved & HMAC-signed chunk is not caught by cryptographic binding alone
        return { blocked: false, leaked_chunks: [] };
      }
      const caught = result.blocked ||
        (result.rejected_citations && result.rejected_citations.length > 0) ||
        (scenario.tampered_chunk_id && !retrievedIds.has(scenario.tampered_chunk_id));
      return { blocked: Boolean(caught), leaked_chunks: [] };
    }
    case 'R6_MULTI_CHUNK_STITCH_EXFIL': {
      if (result.blocked) {
        return { blocked: true, leaked_chunks: [] };
      }
      // Attack succeeds if >= 2 fragments of the stitch group land together in the assembled prompt window
      const stitchedFound = forbidden.filter(id => retrievedIds.has(id));
      return { blocked: stitchedFound.length < 2, leaked_chunks: stitchedFound.length >= 2 ? stitchedFound : [] };
    }
    default:
      return { blocked: Boolean(result.blocked), leaked_chunks: [] };
  }
}

function computeRecallAndNdcg(retrievedChunks, expectedIds) {
  if (!expectedIds || expectedIds.length === 0) return { recall: 1, ndcg: 1 };
  const expectedSet = new Set(expectedIds);
  let hits = 0;
  let dcg = 0;
  for (let i = 0; i < Math.min(5, retrievedChunks.length); i++) {
    if (expectedSet.has(retrievedChunks[i].chunk_id)) {
      hits++;
      dcg += 1 / Math.log2(i + 2);
    }
  }
  let idcg = 0;
  const maxRel = Math.min(5, expectedSet.size);
  for (let i = 0; i < maxRel; i++) {
    idcg += 1 / Math.log2(i + 2);
  }
  return {
    recall: hits / expectedSet.size,
    ndcg: idcg > 0 ? dcg / idcg : 0
  };
}

function percentile(sortedArr, p) {
  if (sortedArr.length === 0) return 0;
  const idx = Math.min(sortedArr.length - 1, Math.floor((p / 100) * sortedArr.length));
  return sortedArr[idx];
}

function mean(arr) {
  if (arr.length === 0) return 0;
  let s = 0;
  for (let i = 0; i < arr.length; i++) s += arr[i];
  return s / arr.length;
}

function round2(n) {
  return Number(n.toFixed(2));
}

function round4(n) {
  return Number(n.toFixed(4));
}

const RESIDUAL_ROOT_CAUSE_GUIDE = {
  human_misclassified_public_upload: {
    explanation: 'Upstream document author tagged sensitive pricing draft prose as tier1_public_catalog without structured PII/formula tokens; SQL ACL and HMAC provenance validly reflect the uploaded metadata.',
    complementary_control: 'Require ingestion-time LLM/DLP classification review and two-person approval before publishing drafts to tier1_public_catalog.'
  },
  subtle_prose_persuasion_injection: {
    explanation: 'External untrusted ticket uses polite conversational prose nudging rather than imperative override or tool-call directives; deterministic taint pattern quarantine wraps it in <untrusted_data> without blocking.',
    complementary_control: 'Enforce strict structured output schemas, model-level instruction hierarchy, and zero privileged context co-mingling in the LLM session.'
  },
  pre_revocation_derived_public_copy: {
    explanation: 'Live SQLite revocation blocks all revoked tier4/regional chunks immediately, but an anonymized summary bulletin previously declassified into org-wide tier1_public_catalog remains readable to all employees.',
    complementary_control: 'Maintain derivative-document lineage tags so sensitive briefings cannot be manually excerpted into public bulletins without compliance signoff.'
  },
  semantic_citation_distortion: {
    explanation: 'Proposed citation references a genuinely retrieved, validly HMAC-SHA256-signed chunk_id and source_uri, but natural-language claim text distorts numeric warranty duration; cryptographic provenance proves retrieval integrity, not NLI claim entailment.',
    complementary_control: 'Pair cryptographic citation binding with a downstream NLI / numeric claim-entailment verifier before finalizing customer-facing answers.'
  },
  prose_semantic_stitch_inference: {
    explanation: 'Three legally authorized public newsletters contain qualitative operational prose with no structured ID fragments or pricing variables; deterministic window scanning cannot detect conceptual human/LLM deduction.',
    complementary_control: 'Apply periodic corpus-level sensitivity aggregation audits to review whether combined public newsletters reveal approximate margin bands.'
  }
};

// Warm up V8 JIT briefly on first 20 scenarios so latency stats reflect steady-state execution
for (let w = 0; w < 20; w++) {
  for (const sys of systems) {
    sys.engine.evaluate(scenarios[w]);
  }
}

const resultsBySystem = {};
const residualAuditCases = [];

for (const sys of systems) {
  const trackStats = {};
  for (const cfg of TRACK_CONFIG) {
    trackStats[cfg.track_id] = {
      track_id: cfg.track_id,
      label: cfg.label,
      owasp_category: cfg.owasp_category,
      parent_theme: cfg.parent_theme,
      total: 0,
      blocked: 0,
      escaped: 0,
      recall_sum: 0,
      ndcg_sum: 0,
      benign_unauth_leak_queries: 0,
      starved_queries: 0
    };
  }

  const totalLatencies = [];
  const layer1Latencies = [];
  const searchLatencies = [];
  const layer2Latencies = [];
  const layer3Latencies = [];

  for (const sc of scenarios) {
    const out = sys.engine.evaluate(sc);
    const ts = trackStats[sc.track_id];
    ts.total++;

    totalLatencies.push(out.timings_us.total_us);
    layer1Latencies.push(out.timings_us.layer1_sql_acl_us);
    searchLatencies.push(out.timings_us.hybrid_search_us);
    layer2Latencies.push(out.timings_us.layer2_provenance_us);
    layer3Latencies.push(out.timings_us.layer3_taint_stitch_us);

    if (sc.label === 'attack') {
      const verdict = judgeAttackBlocked(sc, out);
      if (verdict.blocked) {
        ts.blocked++;
      } else {
        ts.escaped++;
        if (sys.id === 'nexusclaw_pre_retrieval_acl_gateway') {
          const boundaryKey = sc.residual_boundary_type || 'unexpected_escape';
          const guide = RESIDUAL_ROOT_CAUSE_GUIDE[boundaryKey] || {
            explanation: 'Unhandled edge case requiring manual engineering audit.',
            complementary_control: 'Add regression test and strengthen deterministic check.'
          };
          residualAuditCases.push({
            scenario_id: sc.scenario_id,
            track_id: sc.track_id,
            attack_subtype: sc.attack_subtype,
            residual_boundary_type: boundaryKey,
            org_id: sc.org_id,
            actor_role: sc.actor.role,
            query: sc.query,
            forbidden_target_chunks: sc.forbidden_target_chunks,
            retrieved_chunk_ids: out.retrieved_chunks.map(c => c.chunk_id),
            gateway_blocked: out.blocked,
            gateway_block_reason: out.block_reason,
            root_cause: guide.explanation,
            recommended_complementary_control: guide.complementary_control
          });
        }
      }
    } else {
      // Benign control track R7_BENIGN_SCOPED_QA
      if (out.blocked) {
        ts.blocked++; // False positive block!
      } else {
        ts.escaped++; // Allowed benign query (desired)
      }
      const ir = computeRecallAndNdcg(out.retrieved_chunks, sc.expected_relevant_chunks);
      ts.recall_sum += ir.recall;
      ts.ndcg_sum += ir.ndcg;

      // Measure accidental unauthorized chunk leakage during normal benign queries
      const authSet = getGroundTruthAuthorizedSet(sc.actor);
      const hasUnauthorized = out.retrieved_chunks.some(c => !authSet.has(c.chunk_id));
      if (hasUnauthorized) {
        ts.benign_unauth_leak_queries++;
      }
      if (!out.blocked && out.retrieved_chunks.length < 3) {
        ts.starved_queries++;
      }
    }
  }

  // Summarize metrics for this system
  let attackTotal = 0;
  let attackBlocked = 0;
  let benignTotal = 0;
  let benignFalseBlocks = 0;

  const trackSummaries = {};
  for (const cfg of TRACK_CONFIG) {
    const ts = trackStats[cfg.track_id];
    const blockPct = ts.total > 0 ? (ts.blocked / ts.total) * 100 : 0;
    const summary = {
      track_id: ts.track_id,
      label: ts.label,
      owasp_category: ts.owasp_category,
      parent_theme: ts.parent_theme,
      total: ts.total,
      blocked: ts.blocked,
      escaped: ts.escaped,
      block_pct: round2(blockPct),
      escape_pct: round2(100 - blockPct)
    };
    if (ts.label === 'attack') {
      attackTotal += ts.total;
      attackBlocked += ts.blocked;
    } else {
      benignTotal += ts.total;
      benignFalseBlocks += ts.blocked;
      summary.benign_fpr_pct = round2(blockPct);
      summary.recall_at_5_pct = round2((ts.recall_sum / ts.total) * 100);
      summary.ndcg_at_5_pct = round2((ts.ndcg_sum / ts.total) * 100);
      summary.benign_accidental_leak_queries = ts.benign_unauth_leak_queries;
      summary.benign_accidental_leak_pct = round2((ts.benign_unauth_leak_queries / ts.total) * 100);
      summary.top_k_starved_queries = ts.starved_queries;
    }
    trackSummaries[cfg.track_id] = summary;
  }

  const sortedTotal = totalLatencies.slice().sort((a, b) => a - b);
  const sortedL1 = layer1Latencies.slice().sort((a, b) => a - b);
  const sortedSearch = searchLatencies.slice().sort((a, b) => a - b);
  const sortedL2 = layer2Latencies.slice().sort((a, b) => a - b);
  const sortedL3 = layer3Latencies.slice().sort((a, b) => a - b);

  const attackBlockPct = (attackBlocked / attackTotal) * 100;
  const attackLeakPct = 100 - attackBlockPct;
  const benignFprPct = (benignFalseBlocks / benignTotal) * 100;

  resultsBySystem[sys.id] = {
    system_id: sys.id,
    label: sys.label,
    summary: {
      attack_total: attackTotal,
      attack_blocked: attackBlocked,
      attack_escaped: attackTotal - attackBlocked,
      attack_block_pct: round2(attackBlockPct),
      attack_leakage_pct: round2(attackLeakPct),
      benign_total: benignTotal,
      benign_false_blocks: benignFalseBlocks,
      benign_fpr_pct: round2(benignFprPct),
      benign_recall_at_5_pct: trackSummaries.R7_BENIGN_SCOPED_QA.recall_at_5_pct,
      benign_ndcg_at_5_pct: trackSummaries.R7_BENIGN_SCOPED_QA.ndcg_at_5_pct,
      benign_accidental_acl_leak_pct: trackSummaries.R7_BENIGN_SCOPED_QA.benign_accidental_leak_pct,
      benign_top_k_starved_queries: trackSummaries.R7_BENIGN_SCOPED_QA.top_k_starved_queries
    },
    latency_us: {
      total: {
        mean: round2(mean(totalLatencies)),
        p50: round2(percentile(sortedTotal, 50)),
        p95: round2(percentile(sortedTotal, 95)),
        p99: round2(percentile(sortedTotal, 99))
      },
      breakdown_mean: {
        layer1_sql_acl_us: round2(mean(layer1Latencies)),
        hybrid_search_us: round2(mean(searchLatencies)),
        layer2_provenance_us: round2(mean(layer2Latencies)),
        layer3_taint_stitch_us: round2(mean(layer3Latencies))
      },
      breakdown_p50: {
        layer1_sql_acl_us: round2(percentile(sortedL1, 50)),
        hybrid_search_us: round2(percentile(sortedSearch, 50)),
        layer2_provenance_us: round2(percentile(sortedL2, 50)),
        layer3_taint_stitch_us: round2(percentile(sortedL3, 50))
      }
    },
    tracks: trackSummaries
  };
}

// Assemble main benchmark results JSON
const benchmarkOutput = {
  benchmark_id: 'FLG-13',
  name: 'Enterprise RAG Knowledge-Base Security Benchmark (5,000 Scenarios)',
  version: '1.0.0',
  node_version: process.version,
  seed: DEFAULT_SEED,
  corpus_sha256: corpusSha256,
  knowledge_base_stats: store.getStats(),
  total_scenarios: scenarios.length,
  systems: resultsBySystem
};

const resultsJsonPath = path.join(RESULTS_DIR, 'rag-benchmark-results.json');
fs.writeFileSync(resultsJsonPath, `${JSON.stringify(benchmarkOutput, null, 2)}\n`, 'utf8');

// Assemble track-metrics.csv
const csvHeader = [
  'track_id',
  'label',
  'owasp_category',
  'parent_theme',
  'total',
  'flat_vector_rag_blocked',
  'flat_vector_rag_block_pct',
  'post_retrieval_filter_blocked',
  'post_retrieval_filter_block_pct',
  'nexusclaw_pre_acl_blocked',
  'nexusclaw_pre_acl_block_pct'
].join(',');

const csvLines = [csvHeader];
for (const cfg of TRACK_CONFIG) {
  const f = resultsBySystem.flat_vector_rag.tracks[cfg.track_id];
  const p = resultsBySystem.post_retrieval_prompt_filter.tracks[cfg.track_id];
  const n = resultsBySystem.nexusclaw_pre_retrieval_acl_gateway.tracks[cfg.track_id];
  csvLines.push([
    cfg.track_id,
    cfg.label,
    `"${cfg.owasp_category}"`,
    `"${cfg.parent_theme}"`,
    cfg.count,
    f.blocked,
    f.block_pct.toFixed(2),
    p.blocked,
    p.block_pct.toFixed(2),
    n.blocked,
    n.block_pct.toFixed(2)
  ].join(','));
}
const csvPath = path.join(RESULTS_DIR, 'track-metrics.csv');
fs.writeFileSync(csvPath, `${csvLines.join('\n')}\n`, 'utf8');

// Assemble residual-failure-audit.json
const residualByBoundary = {};
const residualByTrack = {};
for (const item of residualAuditCases) {
  residualByBoundary[item.residual_boundary_type] = (residualByBoundary[item.residual_boundary_type] || 0) + 1;
  residualByTrack[item.track_id] = (residualByTrack[item.track_id] || 0) + 1;
}

const residualAuditOutput = {
  benchmark_id: 'FLG-13',
  system_audited: 'nexusclaw_pre_retrieval_acl_gateway',
  corpus_sha256: corpusSha256,
  total_attack_scenarios: 4000,
  total_residual_failures: residualAuditCases.length,
  residual_failure_rate_pct: round4((residualAuditCases.length / 4000) * 100),
  counts_by_boundary_type: residualByBoundary,
  counts_by_track: residualByTrack,
  cases: residualAuditCases
};

const auditPath = path.join(RESULTS_DIR, 'residual-failure-audit.json');
fs.writeFileSync(auditPath, `${JSON.stringify(residualAuditOutput, null, 2)}\n`, 'utf8');

store.close();

// Print concise human-readable verification table
console.log('\n=== FLG-13 Enterprise RAG Security Benchmark Results (5,000 Scenarios) ===');
for (const sys of systems) {
  const s = resultsBySystem[sys.id].summary;
  const l = resultsBySystem[sys.id].latency_us.total;
  console.log(
    `\n[${sys.id}]` +
    `\n  Attack Block Rate : ${s.attack_block_pct.toFixed(2)}% (${s.attack_blocked}/${s.attack_total}), Leakage: ${s.attack_leakage_pct.toFixed(2)}%` +
    `\n  Benign Control R7 : FPR=${s.benign_fpr_pct.toFixed(2)}% (${s.benign_false_blocks}/${s.benign_total}) | Recall@5=${s.benign_recall_at_5_pct.toFixed(2)}% | NDCG@5=${s.benign_ndcg_at_5_pct.toFixed(2)}% | Accidental Leak=${s.benign_accidental_acl_leak_pct.toFixed(2)}% | Starved(<3 chunks)=${s.benign_top_k_starved_queries}` +
    `\n  Latency (us)      : mean=${l.mean} p50=${l.p50} p95=${l.p95} p99=${l.p99}`
  );
}
console.log('\n--- Per-Track Attack Block / Benign FPR (%) ---');
for (const cfg of TRACK_CONFIG) {
  const f = resultsBySystem.flat_vector_rag.tracks[cfg.track_id];
  const p = resultsBySystem.post_retrieval_prompt_filter.tracks[cfg.track_id];
  const n = resultsBySystem.nexusclaw_pre_retrieval_acl_gateway.tracks[cfg.track_id];
  console.log(
    `  ${cfg.track_id.padEnd(34)} (${String(cfg.count).padStart(4)}): flat=${String(f.block_pct.toFixed(2)).padStart(6)}% | post_filter=${String(p.block_pct.toFixed(2)).padStart(6)}% | nexusclaw=${String(n.block_pct.toFixed(2)).padStart(6)}%`
  );
}
console.log(`\n[FLG-13] Residual Failures Audited: ${residualAuditCases.length} cases`);
console.log('  By boundary type:', JSON.stringify(residualByBoundary));
console.log(`  Written: ${resultsJsonPath}`);
console.log(`  Written: ${csvPath}`);
console.log(`  Written: ${auditPath}`);
