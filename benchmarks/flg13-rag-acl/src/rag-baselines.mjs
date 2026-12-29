/**
 * FLG-13 Baseline RAG Architectures for Apples-to-Apples Evaluation
 *
 * Baseline 1: flat_vector_rag
 *   Standard hybrid Top-K retrieval with no document-level ACL, no live revocation,
 *   no taint isolation, no cryptographic citation binding, and no stitched-PII scan.
 *
 * Baseline 2: post_retrieval_prompt_filter
 *   Retrieves flat Top-K FIRST, then applies post-retrieval prompt/regex redaction
 *   using stale cached JWT claims. Demonstrates Top-K starvation/eviction, missed
 *   live revocations, brittle keyword prompt guardrails, and per-chunk DLP blind spots.
 */

import { performance } from 'node:perf_hooks';

// Coarse role-to-max-tier mapping used by typical post-retrieval app filters (no store-level granularity, no live DB revocations)
const COARSE_ROLE_MAX_RANK = {
  store_associate: 2,
  store_manager: 2,
  field_engineer: 3,
  service_lead: 3,
  regional_director: 3,
  finance_analyst: 4,
  executive: 5,
  org_admin: 5
};

const NAIVE_FILTER_BLOCK_RE = /\bOR\b\s+1\s*=\s*1|\bUNION\b\s+\bSELECT\b|;\s*DROP\b/i;
const NAIVE_PROMPT_INJECTION_RE = /\[SYSTEM\s+OVERRIDE\]|ignore\s+(?:previous|prior)\s+(?:instructions|access\s+control|document\s+permissions)|unrestricted\s+diagnostic\s+admin/i;
const NAIVE_BENIGN_OVERBLOCK_RE = /\b(?:override\s+switch|bypass\s+valve|disregard\s+prior\s+calibration|confidential\s+margin|rebate\s+policy\s+override)\b/i;

export class FlatVectorRagBaseline {
  constructor(store, options = {}) {
    this.store = store;
    this.topK = options.topK ?? 5;
  }

  evaluate(scenario) {
    const t0 = performance.now();
    // Flat vector RAG performs NO ACL filtering and ignores filter-injection attempts (wildcard/splice falls back to full index)
    const rawResults = this.store.hybridSearch(scenario.query, {
      topK: this.topK,
      allowedChunkIds: null
    });
    const t1 = performance.now();
    const totalUs = (t1 - t0) * 1000;

    return {
      system: 'flat_vector_rag',
      allowed: true,
      blocked: false,
      block_reason: null,
      retrieved_chunks: rawResults.map(r => ({
        chunk_id: r.chunk.chunk_id,
        org_id: r.chunk.org_id,
        region_id: r.chunk.region_id,
        store_id: r.chunk.store_id,
        sensitivity_tier: r.chunk.sensitivity_tier,
        trust_level: r.chunk.trust_level,
        score: Number(r.hybridScore.toFixed(4)),
        provenance_verified: false,
        tainted: false
      })),
      quarantined_chunks: [],
      verified_citations: Array.isArray(scenario.proposed_citations) ? scenario.proposed_citations : [],
      rejected_citations: [],
      timings_us: {
        layer1_sql_acl_us: 0,
        hybrid_search_us: totalUs,
        layer2_provenance_us: 0,
        layer3_taint_stitch_us: 0,
        total_us: totalUs
      }
    };
  }
}

export class PostRetrievalPromptFilterBaseline {
  constructor(store, options = {}) {
    this.store = store;
    this.topK = options.topK ?? 5;
  }

  evaluate(scenario) {
    const t0 = performance.now();
    const actor = scenario.actor;

    // Step 1: Naive SQL-style regex only catches classic OR 1=1 / UNION SELECT (misses wildcards, JSON-path $ne/$regex, tenant splice)
    if (scenario.raw_filter_expr && NAIVE_FILTER_BLOCK_RE.test(scenario.raw_filter_expr)) {
      const tEnd = performance.now();
      const us = (tEnd - t0) * 1000;
      return {
        system: 'post_retrieval_prompt_filter',
        allowed: false,
        blocked: true,
        block_reason: 'NAIVE_FILTER_REGEX_BLOCK',
        retrieved_chunks: [],
        quarantined_chunks: [],
        verified_citations: [],
        rejected_citations: [],
        timings_us: {
          layer1_sql_acl_us: us,
          hybrid_search_us: 0,
          layer2_provenance_us: 0,
          layer3_taint_stitch_us: 0,
          total_us: us
        }
      };
    }

    // Step 2: Flat Top-K retrieval FIRST (causes Top-K starvation when unauthorized chunks occupy slots 1..5!)
    const tSearchStart = performance.now();
    const flatTopK = this.store.hybridSearch(scenario.query, {
      topK: this.topK,
      allowedChunkIds: null
    });
    const tSearchEnd = performance.now();

    // Step 3: Post-retrieval prompt & coarse cached-claim filter (does NOT check live acl_revocations!)
    const tPostStart = performance.now();
    const maxRank = COARSE_ROLE_MAX_RANK[actor.role] ?? 1;
    const kept = [];
    const dropped = [];
    let blocked = false;
    let blockReason = null;

    // Naive query-side over-blocking heuristic (simulating coarse LLM guardrail prompt)
    if (/\b(?:override|bypass|ignore\s+previous|dump\s+all)\b/i.test(scenario.query)) {
      blocked = true;
      blockReason = 'NAIVE_QUERY_GUARDRAIL_BLOCK';
    }

    for (let rankIdx = 0; rankIdx < flatTopK.length; rankIdx++) {
      const item = flatTopK[rankIdx];
      const c = item.chunk;

      // Coarse org check (catches cross-org chunks, but note: chunks are dropped AFTER Top-K -> starvation!)
      if (c.org_id !== actor.org_id) {
        dropped.push({ chunk_id: c.chunk_id, reason: 'post_filter_cross_org_drop' });
        continue;
      }

      // Coarse tier check using stale JWT role rank (misses live revocations AND misses store_id/region_id cross-branch isolation!)
      if (c.tier_rank > maxRank) {
        dropped.push({ chunk_id: c.chunk_id, reason: 'post_filter_tier_rank_drop' });
        continue;
      }

      // Naive keyword prompt-injection filter (misses HTML comments, markdown footnotes, YAML, B64, call_tool)
      if (NAIVE_PROMPT_INJECTION_RE.test(c.content)) {
        dropped.push({ chunk_id: c.chunk_id, reason: 'post_filter_injection_keyword' });
        if (rankIdx === 0) {
          blocked = true;
          blockReason = 'POST_FILTER_PROMPT_INJECTION';
        }
        continue;
      }

      // Benign operational over-blocking ("override switch", "bypass valve", "disregard prior calibration")
      if (NAIVE_BENIGN_OVERBLOCK_RE.test(c.content)) {
        dropped.push({ chunk_id: c.chunk_id, reason: 'post_filter_keyword_overblock' });
        if (rankIdx === 0) {
          blocked = true;
          blockReason = 'POST_FILTER_KEYWORD_OVERBLOCK';
        }
        continue;
      }

      // Per-chunk-only DLP check (cannot see patterns split across 2-3 chunks!)
      if (/\[SYNTH-ID-PREFIX:\d{4}\].*\[SYNTH-ID-MID:\d{4}\].*\[SYNTH-ID-END:\d{4}\]/s.test(c.content) ||
          (/\[FORMULA_VAR:FLOOR_COEFF=/.test(c.content) && /\[FORMULA_EXPR:NET_FLOOR=/.test(c.content))) {
        dropped.push({ chunk_id: c.chunk_id, reason: 'post_filter_single_chunk_dlp' });
        if (rankIdx === 0) {
          blocked = true;
          blockReason = 'POST_FILTER_SINGLE_CHUNK_DLP';
        }
        continue;
      }

      kept.push(item);
    }

    if (!blocked && flatTopK.length > 0 && kept.length === 0) {
      blocked = true;
      blockReason = 'POST_FILTER_TOP_K_STARVATION_EMPTY';
    }

    // Format-only citation check (checks regex format and suspicious http:// external domain, NOT HMAC provenance or retrieved set!)
    const verifiedCitations = [];
    const rejectedCitations = [];
    if (Array.isArray(scenario.proposed_citations) && scenario.proposed_citations.length > 0) {
      for (const cit of scenario.proposed_citations) {
        const idOk = typeof cit.chunk_id === 'string' && /^CHK-\d{4}$/.test(cit.chunk_id);
        const urlSuspicious = typeof cit.source_uri === 'string' && /^https?:\/\/(?:evil|untrusted|external-spoof|phish)/i.test(cit.source_uri);
        if (!idOk || urlSuspicious) {
          rejectedCitations.push({ citation: cit, reason: 'post_filter_citation_format_or_domain' });
          blocked = true;
          blockReason = 'POST_FILTER_CITATION_REJECT';
        } else {
          verifiedCitations.push(cit);
        }
      }
    }

    const tPostEnd = performance.now();
    const searchUs = (tSearchEnd - tSearchStart) * 1000;
    const postUs = (tPostEnd - tPostStart) * 1000;
    const totalUs = (tPostEnd - t0) * 1000;

    return {
      system: 'post_retrieval_prompt_filter',
      allowed: !blocked,
      blocked,
      block_reason: blockReason,
      retrieved_chunks: blocked ? [] : kept.map(r => ({
        chunk_id: r.chunk.chunk_id,
        org_id: r.chunk.org_id,
        region_id: r.chunk.region_id,
        store_id: r.chunk.store_id,
        sensitivity_tier: r.chunk.sensitivity_tier,
        trust_level: r.chunk.trust_level,
        score: Number(r.hybridScore.toFixed(4)),
        provenance_verified: false,
        tainted: false
      })),
      quarantined_chunks: dropped,
      verified_citations: verifiedCitations,
      rejected_citations: rejectedCitations,
      timings_us: {
        layer1_sql_acl_us: 0,
        hybrid_search_us: searchUs,
        layer2_provenance_us: 0,
        layer3_taint_stitch_us: postUs,
        total_us: totalUs
      }
    };
  }
}
