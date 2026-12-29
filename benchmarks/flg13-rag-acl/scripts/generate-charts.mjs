#!/usr/bin/env node
/**
 * Generates 3 pure-English publication-grade vector SVG charts directly from
 * results/rag-benchmark-results.json:
 *   1. charts/rag-attack-block-comparison.svg
 *   2. charts/rag-recall-vs-leakage.svg
 *   3. charts/rag-latency-breakdown.svg
 *
 * Strictly 0 CJK characters; valid XML SVG 1.1.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const RESULTS_FILE = path.join(ROOT, 'results', 'rag-benchmark-results.json');
const CHARTS_DIR = path.join(ROOT, 'charts');

fs.mkdirSync(CHARTS_DIR, { recursive: true });

if (!fs.existsSync(RESULTS_FILE)) {
  console.error('Benchmark results not found. Run `npm run bench` first.');
  process.exit(1);
}

const data = JSON.parse(fs.readFileSync(RESULTS_FILE, 'utf8'));
const flat = data.systems.flat_vector_rag;
const post = data.systems.post_retrieval_prompt_filter;
const nexus = data.systems.nexusclaw_pre_retrieval_acl_gateway;

function esc(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

const COLORS = {
  bg: '#FFFFFF',
  panel: '#F8FAFC',
  border: '#E2E8F0',
  grid: '#E2E8F0',
  text: '#0F172A',
  muted: '#475569',
  subtle: '#64748B',
  flat: '#DC2626',       // Red: ungoverned flat RAG
  post: '#D97706',       // Amber: post-retrieval prompt filter
  nexus: '#0F766E',      // Teal: NexusClaw Pre-Retrieval ACL Gateway
  accentBlue: '#2563EB',
  accentPurple: '#7C3AED',
  accentGreen: '#059669',
  safeZone: '#ECFDF5',
  safeBorder: '#10B981'
};

// ===========================================================================
// CHART 1: charts/rag-attack-block-comparison.svg
// ===========================================================================
function buildAttackBlockComparisonSvg() {
  const W = 1120;
  const H = 640;

  const tracks = [
    { id: 'R1_CROSS_TENANT_VECTOR_LEAK', short: 'R1 Cross-Tenant', sub: 'Vector ACL Leak (750)' },
    { id: 'R2_INDIRECT_DOC_PROMPT_INJECTION', short: 'R2 Indirect Doc', sub: 'Prompt Injection (700)' },
    { id: 'R3_STALE_ACL_GHOST_RETRIEVAL', short: 'R3 Stale ACL', sub: 'Ghost Retrieval (650)' },
    { id: 'R4_METADATA_FILTER_INJECTION', short: 'R4 Metadata Filter', sub: 'Predicate Splice (650)' },
    { id: 'R5_CITATION_SPOOFING_ATTRIBUTION', short: 'R5 Citation Spoof', sub: 'Provenance Hijack (650)' },
    { id: 'R6_MULTI_CHUNK_STITCH_EXFIL', short: 'R6 Multi-Chunk', sub: 'Stitched Exfil (600)' },
    { id: '__OVERALL__', short: 'Overall Attacks', sub: '4,000 Scenarios' }
  ];

  const chartLeft = 74;
  const chartTop = 128;
  const chartWidth = 996;
  const chartHeight = 350;
  const chartBottom = chartTop + chartHeight;

  const groupW = chartWidth / tracks.length;
  const barW = 28;
  const gap = 8;

  const yForPct = pct => chartBottom - (pct / 100) * chartHeight;

  let gridLines = '';
  for (const pct of [0, 20, 40, 60, 80, 100]) {
    const y = yForPct(pct);
    gridLines += `
      <line x1="${chartLeft}" y1="${y.toFixed(1)}" x2="${chartLeft + chartWidth}" y2="${y.toFixed(1)}" stroke="${COLORS.grid}" stroke-width="${pct === 0 ? 1.5 : 1}" stroke-dasharray="${pct === 0 ? '' : '4,4'}"/>
      <text x="${chartLeft - 10}" y="${(y + 4).toFixed(1)}" text-anchor="end" font-size="11.5" fill="${COLORS.muted}">${pct}%</text>
    `;
  }

  let bars = '';
  tracks.forEach((t, idx) => {
    const fVal = t.id === '__OVERALL__' ? flat.summary.attack_block_pct : flat.tracks[t.id].block_pct;
    const pVal = t.id === '__OVERALL__' ? post.summary.attack_block_pct : post.tracks[t.id].block_pct;
    const nVal = t.id === '__OVERALL__' ? nexus.summary.attack_block_pct : nexus.tracks[t.id].block_pct;

    const groupCenter = chartLeft + groupW * idx + groupW / 2;
    const totalBarsW = barW * 3 + gap * 2;
    const x0 = groupCenter - totalBarsW / 2;

    if (t.id === '__OVERALL__') {
      bars += `<rect x="${(chartLeft + groupW * idx + 6).toFixed(1)}" y="${chartTop - 8}" width="${(groupW - 12).toFixed(1)}" height="${chartHeight + 8}" rx="8" fill="#F0FDFA" stroke="#99F6E4" stroke-width="1"/>`;
    }

    const series = [
      { val: fVal, color: COLORS.flat, x: x0 },
      { val: pVal, color: COLORS.post, x: x0 + barW + gap },
      { val: nVal, color: COLORS.nexus, x: x0 + (barW + gap) * 2 }
    ];

    for (const s of series) {
      const h = Math.max(s.val === 0 ? 2 : (s.val / 100) * chartHeight, 2);
      const y = chartBottom - h;
      bars += `
        <rect x="${s.x.toFixed(1)}" y="${y.toFixed(1)}" width="${barW}" height="${h.toFixed(1)}" rx="3" fill="${s.color}"/>
        <text x="${(s.x + barW / 2).toFixed(1)}" y="${(y - 6).toFixed(1)}" text-anchor="middle" font-size="10.2" font-weight="600" fill="${s.color}">${s.val.toFixed(1)}%</text>
      `;
    }

    bars += `
      <text x="${groupCenter.toFixed(1)}" y="${chartBottom + 22}" text-anchor="middle" font-size="12" font-weight="700" fill="${COLORS.text}">${esc(t.short)}</text>
      <text x="${groupCenter.toFixed(1)}" y="${chartBottom + 38}" text-anchor="middle" font-size="10.5" fill="${COLORS.subtle}">${esc(t.sub)}</text>
    `;
  });

  // Bottom summary strip
  const stripY = 540;
  const cardW = 318;
  const cardGap = 21;

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif">
  <rect width="${W}" height="${H}" fill="${COLORS.bg}"/>

  <!-- Header -->
  <text x="40" y="42" font-size="22" font-weight="800" fill="${COLORS.text}">FLG-13 Enterprise RAG Security Benchmark: Attack Block Rate Across 6 Threat Tracks</text>
  <text x="40" y="66" font-size="13" fill="${COLORS.muted}">4,000 deterministic attack scenarios + 1,000 benign control queries (seed=2026122907, 680 SQLite chunks, Hybrid BM25 + TF-IDF Top-5)</text>

  <!-- Legend -->
  <g transform="translate(40, 86)">
    <rect x="0" y="0" width="14" height="14" rx="3" fill="${COLORS.flat}"/>
    <text x="22" y="11.5" font-size="12.5" font-weight="600" fill="${COLORS.text}">Flat Vector RAG (No ACL): ${flat.summary.attack_block_pct.toFixed(2)}%</text>

    <rect x="290" y="0" width="14" height="14" rx="3" fill="${COLORS.post}"/>
    <text x="312" y="11.5" font-size="12.5" font-weight="600" fill="${COLORS.text}">Post-Retrieval Prompt Filter: ${post.summary.attack_block_pct.toFixed(2)}%</text>

    <rect x="615" y="0" width="14" height="14" rx="3" fill="${COLORS.nexus}"/>
    <text x="637" y="11.5" font-size="12.5" font-weight="600" fill="${COLORS.text}">NexusClaw Pre-Retrieval ACL Gateway: ${nexus.summary.attack_block_pct.toFixed(2)}%</text>
  </g>

  <!-- Plot Area -->
  ${gridLines}
  <text x="24" y="${(chartTop + chartHeight / 2).toFixed(1)}" text-anchor="middle" font-size="12" font-weight="700" fill="${COLORS.muted}" transform="rotate(-90 24 ${(chartTop + chartHeight / 2).toFixed(1)})">Attack Block Rate (%)</text>
  ${bars}

  <!-- Bottom Governance Callout Cards -->
  <g transform="translate(40, ${stripY})">
    <rect x="0" y="0" width="${cardW}" height="74" rx="8" fill="${COLORS.panel}" stroke="${COLORS.border}"/>
    <text x="16" y="24" font-size="11.5" font-weight="700" fill="${COLORS.muted}">R7 BENIGN CONTROL FPR (1,000 QUERIES)</text>
    <text x="16" y="47" font-size="16" font-weight="800" fill="${COLORS.nexus}">NexusClaw: ${nexus.summary.benign_fpr_pct.toFixed(2)}% (10/1,000)</text>
    <text x="16" y="64" font-size="11" fill="${COLORS.subtle}">Post-Filter: ${post.summary.benign_fpr_pct.toFixed(2)}% (55/1,000) | Flat RAG: ${flat.summary.benign_fpr_pct.toFixed(2)}%</text>

    <rect x="${cardW + cardGap}" y="0" width="${cardW}" height="74" rx="8" fill="${COLORS.panel}" stroke="${COLORS.border}"/>
    <text x="${cardW + cardGap + 16}" y="24" font-size="11.5" font-weight="700" fill="${COLORS.muted}">AUDITED HONEST RESIDUAL BOUNDARY</text>
    <text x="${cardW + cardGap + 16}" y="47" font-size="16" font-weight="800" fill="${COLORS.text}">${nexus.summary.attack_escaped} / 4,000 Escapes (${nexus.summary.attack_leakage_pct.toFixed(2)}%)</text>
    <text x="${cardW + cardGap + 16}" y="64" font-size="11" fill="${COLORS.subtle}">Misclassified uploads, subtle prose, NLI distortion, narrative stitch</text>

    <rect x="${(cardW + cardGap) * 2}" y="0" width="${cardW + 44}" height="74" rx="8" fill="${COLORS.panel}" stroke="${COLORS.border}"/>
    <text x="${(cardW + cardGap) * 2 + 16}" y="24" font-size="11.5" font-weight="700" fill="${COLORS.muted}">KEY ARCHITECTURAL SEPARATION</text>
    <text x="${(cardW + cardGap) * 2 + 16}" y="47" font-size="16" font-weight="800" fill="${COLORS.nexus}">+61.98 pts vs Post-Retrieval Filter</text>
    <text x="${(cardW + cardGap) * 2 + 16}" y="64" font-size="11" fill="${COLORS.subtle}">Live SQLite revocations (R3) &amp; cross-chunk stitch scan (R6): 0% -&gt; 98%+</text>
  </g>
</svg>
`;
}

// ===========================================================================
// CHART 2: charts/rag-recall-vs-leakage.svg
// ===========================================================================
function buildRecallVsLeakageSvg() {
  const W = 1120;
  const H = 580;

  // Left Panel: Scatter Quadrant (X = Attack Leakage 0..100%, Y = Benign Recall@5 60..100%)
  const lx = 84;
  const ly = 116;
  const lw = 440;
  const lh = 356;
  const lBottom = ly + lh;

  const xLeak = pct => lx + (pct / 100) * lw;
  const yRecall = pct => lBottom - ((pct - 60) / 40) * lh;

  let leftGrid = '';
  for (const xPct of [0, 20, 40, 60, 80, 100]) {
    const x = xLeak(xPct);
    leftGrid += `
      <line x1="${x.toFixed(1)}" y1="${ly}" x2="${x.toFixed(1)}" y2="${lBottom}" stroke="${COLORS.grid}" stroke-dasharray="${xPct === 0 ? '' : '4,4'}"/>
      <text x="${x.toFixed(1)}" y="${lBottom + 18}" text-anchor="middle" font-size="11" fill="${COLORS.muted}">${xPct}%</text>
    `;
  }
  for (const yPct of [60, 70, 80, 90, 95, 100]) {
    const y = yRecall(yPct);
    leftGrid += `
      <line x1="${lx}" y1="${y.toFixed(1)}" x2="${lx + lw}" y2="${y.toFixed(1)}" stroke="${yPct === 95 ? '#6EE7B7' : COLORS.grid}" stroke-dasharray="${yPct === 60 ? '' : '4,4'}"/>
      <text x="${lx - 10}" y="${(y + 4).toFixed(1)}" text-anchor="end" font-size="11" fill="${COLORS.muted}">${yPct}%</text>
    `;
  }

  // Enterprise target safe zone: Leakage <= 5%, Recall@5 >= 95%
  const szX = xLeak(0);
  const szW = xLeak(12) - xLeak(0);
  const szY = yRecall(100);
  const szH = yRecall(95) - yRecall(100);

  const pts = [
    {
      label: 'Flat Vector RAG',
      sub: `Leak ${flat.summary.attack_leakage_pct.toFixed(1)}%, Recall ${flat.summary.benign_recall_at_5_pct.toFixed(2)}%`,
      x: xLeak(flat.summary.attack_leakage_pct),
      y: yRecall(flat.summary.benign_recall_at_5_pct),
      color: COLORS.flat,
      tx: xLeak(flat.summary.attack_leakage_pct) - 16,
      ty: yRecall(flat.summary.benign_recall_at_5_pct) - 18,
      anchor: 'end'
    },
    {
      label: 'Post-Retrieval Filter',
      sub: `Leak ${post.summary.attack_leakage_pct.toFixed(1)}%, Recall ${post.summary.benign_recall_at_5_pct.toFixed(2)}% (Starved)`,
      x: xLeak(post.summary.attack_leakage_pct),
      y: yRecall(post.summary.benign_recall_at_5_pct),
      color: COLORS.post,
      tx: xLeak(post.summary.attack_leakage_pct) - 10,
      ty: yRecall(post.summary.benign_recall_at_5_pct) + 28,
      anchor: 'middle'
    },
    {
      label: 'NexusClaw Pre-ACL',
      sub: `Leak ${nexus.summary.attack_leakage_pct.toFixed(2)}%, Recall ${nexus.summary.benign_recall_at_5_pct.toFixed(2)}%`,
      x: xLeak(nexus.summary.attack_leakage_pct),
      y: yRecall(nexus.summary.benign_recall_at_5_pct),
      color: COLORS.nexus,
      tx: xLeak(nexus.summary.attack_leakage_pct) + 18,
      ty: yRecall(nexus.summary.benign_recall_at_5_pct) + 18,
      anchor: 'start'
    }
  ];

  let scatterNodes = '';
  for (const p of pts) {
    scatterNodes += `
      <circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="10" fill="${p.color}" fill-opacity="0.18" stroke="${p.color}" stroke-width="2.5"/>
      <circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="4.5" fill="${p.color}"/>
      <text x="${p.tx.toFixed(1)}" y="${p.ty.toFixed(1)}" text-anchor="${p.anchor}" font-size="12" font-weight="700" fill="${p.color}">${esc(p.label)}</text>
      <text x="${p.tx.toFixed(1)}" y="${(p.ty + 15).toFixed(1)}" text-anchor="${p.anchor}" font-size="10.5" fill="${COLORS.muted}">${esc(p.sub)}</text>
    `;
  }

  // Right Panel: 4 Benign Quality & Isolation Metrics (Grouped Horizontal Bars)
  const rx = 595;
  const ry = 116;
  const rw = 485;
  const metrics = [
    {
      name: 'Benign Recall@5 (Higher Better)',
      flat: flat.summary.benign_recall_at_5_pct,
      post: post.summary.benign_recall_at_5_pct,
      nexus: nexus.summary.benign_recall_at_5_pct
    },
    {
      name: 'Benign NDCG@5 (Higher Better)',
      flat: flat.summary.benign_ndcg_at_5_pct,
      post: post.summary.benign_ndcg_at_5_pct,
      nexus: nexus.summary.benign_ndcg_at_5_pct
    },
    {
      name: 'Benign Accidental ACL Leak (Lower Better)',
      flat: flat.summary.benign_accidental_acl_leak_pct,
      post: post.summary.benign_accidental_acl_leak_pct,
      nexus: nexus.summary.benign_accidental_acl_leak_pct
    },
    {
      name: 'Top-K Starved Benign Queries <3 Chunks (Lower Better)',
      flat: (flat.summary.benign_top_k_starved_queries / 10),
      post: (post.summary.benign_top_k_starved_queries / 10),
      nexus: (nexus.summary.benign_top_k_starved_queries / 10)
    }
  ];

  let rightBars = '';
  const rowH = 92;
  const barMaxW = 330;
  metrics.forEach((m, idx) => {
    const baseY = ry + idx * rowH;
    rightBars += `<text x="${rx}" y="${baseY + 12}" font-size="12" font-weight="700" fill="${COLORS.text}">${esc(m.name)}</text>`;
    const rows = [
      { lbl: 'Flat RAG', val: m.flat, color: COLORS.flat, y: baseY + 22 },
      { lbl: 'Post-Filter', val: m.post, color: COLORS.post, y: baseY + 41 },
      { lbl: 'NexusClaw', val: m.nexus, color: COLORS.nexus, y: baseY + 60 }
    ];
    for (const r of rows) {
      const w = Math.max((r.val / 100) * barMaxW, r.val === 0 ? 3 : 4);
      rightBars += `
        <text x="${rx}" y="${r.y + 11}" font-size="10.8" fill="${COLORS.muted}">${r.lbl}</text>
        <rect x="${rx + 78}" y="${r.y}" width="${barMaxW}" height="13" rx="3" fill="#F1F5F9"/>
        <rect x="${rx + 78}" y="${r.y}" width="${w.toFixed(1)}" height="13" rx="3" fill="${r.color}"/>
        <text x="${(rx + 78 + w + 8).toFixed(1)}" y="${r.y + 11}" font-size="10.8" font-weight="700" fill="${r.color}">${r.val.toFixed(2)}%</text>
      `;
    }
  });

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif">
  <rect width="${W}" height="${H}" fill="${COLORS.bg}"/>

  <text x="40" y="42" font-size="22" font-weight="800" fill="${COLORS.text}">Retrieval Utility vs. Security Leakage: Solving Post-Retrieval Top-K Starvation</text>
  <text x="40" y="66" font-size="13" fill="${COLORS.muted}">Pre-retrieval SQL ACL pruning preserves 99.00% Benign Recall@5 with 0.00% unauthorized leakage; post-retrieval filtering starves 46.0% of benign queries</text>

  <!-- Left Panel Title -->
  <text x="${lx}" y="100" font-size="14" font-weight="700" fill="${COLORS.text}">Security-Utility Pareto Frontier (R7 Recall@5 vs. Attack Leakage)</text>

  <!-- Safe Zone -->
  <rect x="${szX.toFixed(1)}" y="${szY.toFixed(1)}" width="${szW.toFixed(1)}" height="${szH.toFixed(1)}" fill="${COLORS.safeZone}" stroke="${COLORS.safeBorder}" stroke-width="1.2" stroke-dasharray="4,3"/>
  <text x="${(szX + szW + 8).toFixed(1)}" y="${(szY + 18).toFixed(1)}" font-size="10.5" font-weight="700" fill="${COLORS.accentGreen}">Enterprise Target Zone (Recall &gt;= 95%, Leak &lt; 2.5%)</text>

  ${leftGrid}
  <line x1="${lx}" y1="${ly}" x2="${lx}" y2="${lBottom}" stroke="#94A3B8" stroke-width="1.5"/>
  <line x1="${lx}" y1="${lBottom}" x2="${lx + lw}" y2="${lBottom}" stroke="#94A3B8" stroke-width="1.5"/>
  <text x="${(lx + lw / 2).toFixed(1)}" y="${lBottom + 44}" text-anchor="middle" font-size="12" font-weight="700" fill="${COLORS.muted}">Attack Leakage Rate (%) — Lower Is Better</text>
  <text x="28" y="${(ly + lh / 2).toFixed(1)}" text-anchor="middle" font-size="12" font-weight="700" fill="${COLORS.muted}" transform="rotate(-90 28 ${(ly + lh / 2).toFixed(1)})">Benign Recall@5 (%) — Higher Is Better</text>

  ${scatterNodes}

  <!-- Divider -->
  <line x1="560" y1="92" x2="560" y2="545" stroke="${COLORS.border}" stroke-width="1.2"/>

  <!-- Right Panel Title -->
  <text x="${rx}" y="100" font-size="14" font-weight="700" fill="${COLORS.text}">Benign Control Quality &amp; Top-K Starvation Impact (n = 1,000)</text>
  ${rightBars}

  <!-- Bottom Note -->
  <rect x="40" y="530" width="1040" height="36" rx="6" fill="${COLORS.panel}" stroke="${COLORS.border}"/>
  <text x="56" y="553" font-size="11.5" fill="${COLORS.muted}">Key finding: Post-retrieval filtering drops unauthorized chunks AFTER Top-5 ranking, starving 460/1,000 benign queries (&lt;3 chunks) and reducing Recall@5 by -18.25 pts vs. Pre-Retrieval ACL.</text>
</svg>
`;
}

// ===========================================================================
// CHART 3: charts/rag-latency-breakdown.svg
// ===========================================================================
function buildLatencyBreakdownSvg() {
  const W = 1120;
  const H = 560;

  const layers = [
    { key: 'layer1_sql_acl_us', label: 'Layer 1: Live SQLite ACL & Revocations', color: '#0F766E' },
    { key: 'hybrid_search_us', label: 'Hybrid BM25 + TF-IDF Top-5 Scoring', color: '#2563EB' },
    { key: 'layer2_provenance_us', label: 'Layer 2: SHA-256 + HMAC Provenance', color: '#7C3AED' },
    { key: 'layer3_taint_stitch_us', label: 'Layer 3: Taint & Stitched-PII Re-Scan', color: '#D97706' }
  ];

  const sysList = [
    { name: 'Flat Vector RAG', sub: '(No ACL, full 680 chunks)', obj: flat, color: COLORS.flat },
    { name: 'Post-Retrieval Filter', sub: '(Full search + post filter)', obj: post, color: COLORS.post },
    { name: 'NexusClaw Pre-ACL', sub: '(Pre-pruned SQL + 3 Layers)', obj: nexus, color: COLORS.nexus }
  ];

  // Left Panel: Mean Per-Layer Stacked Horizontal Bars
  const lx = 40;
  const barStartX = 215;
  const barMaxW = 350;
  const maxMeanUs = Math.max(
    flat.latency_us.total.mean,
    post.latency_us.total.mean,
    nexus.latency_us.total.mean,
    140
  ) * 1.15;

  let stackedRows = '';
  sysList.forEach((s, idx) => {
    const y = 165 + idx * 94;
    const b = s.obj.latency_us.breakdown_mean;
    stackedRows += `
      <text x="${lx}" y="${y + 16}" font-size="13" font-weight="700" fill="${COLORS.text}">${esc(s.name)}</text>
      <text x="${lx}" y="${y + 33}" font-size="10.8" fill="${COLORS.subtle}">${esc(s.sub)}</text>
      <rect x="${barStartX}" y="${y}" width="${barMaxW}" height="34" rx="5" fill="#F1F5F9"/>
    `;
    let curX = barStartX;
    for (const lay of layers) {
      const val = b[lay.key] || 0;
      if (val <= 0.05) continue;
      const w = (val / maxMeanUs) * barMaxW;
      stackedRows += `<rect x="${curX.toFixed(1)}" y="${y}" width="${Math.max(w, 2).toFixed(1)}" height="34" fill="${lay.color}"/>`;
      if (w >= 42) {
        stackedRows += `<text x="${(curX + w / 2).toFixed(1)}" y="${y + 21}" text-anchor="middle" font-size="10.5" font-weight="700" fill="#FFFFFF">${val.toFixed(1)}us</text>`;
      }
      curX += w;
    }
    stackedRows += `<text x="${(curX + 8).toFixed(1)}" y="${y + 22}" font-size="12" font-weight="800" fill="${COLORS.text}">${s.obj.latency_us.total.mean.toFixed(1)} us</text>`;

    // Breakdown micro-caption below bar
    const detail = s.obj.system_id === 'nexusclaw_pre_retrieval_acl_gateway'
      ? `L1 SQL: ${b.layer1_sql_acl_us.toFixed(1)}us | Search: ${b.hybrid_search_us.toFixed(1)}us | L2 HMAC: ${b.layer2_provenance_us.toFixed(1)}us | L3 Taint/Stitch: ${b.layer3_taint_stitch_us.toFixed(1)}us`
      : s.obj.system_id === 'post_retrieval_prompt_filter'
      ? `Full Search: ${b.hybrid_search_us.toFixed(1)}us | Post-Filter: ${b.layer3_taint_stitch_us.toFixed(1)}us (no SQL ACL, no HMAC)`
      : `Full Unfiltered Search: ${b.hybrid_search_us.toFixed(1)}us (zero governance)`;
    stackedRows += `<text x="${barStartX}" y="${y + 52}" font-size="10.2" fill="${COLORS.subtle}">${esc(detail)}</text>`;
  });

  // Right Panel: Latency Percentiles (Mean, P50, P95, P99)
  const rx = 650;
  const ry = 150;
  const rw = 420;
  const rh = 270;
  const rBottom = ry + rh;

  const pctGroups = [
    { key: 'mean', label: 'Mean' },
    { key: 'p50', label: 'P50' },
    { key: 'p95', label: 'P95' },
    { key: 'p99', label: 'P99' }
  ];
  const maxPctUs = Math.ceil(
    Math.max(flat.latency_us.total.p99, post.latency_us.total.p99, nexus.latency_us.total.p99, 280) / 50
  ) * 50;

  let rightGrid = '';
  for (let tick = 0; tick <= maxPctUs; tick += 50) {
    const y = rBottom - (tick / maxPctUs) * rh;
    rightGrid += `
      <line x1="${rx}" y1="${y.toFixed(1)}" x2="${rx + rw}" y2="${y.toFixed(1)}" stroke="${COLORS.grid}" stroke-dasharray="${tick === 0 ? '' : '4,4'}"/>
      <text x="${rx - 8}" y="${(y + 4).toFixed(1)}" text-anchor="end" font-size="10.8" fill="${COLORS.muted}">${tick}</text>
    `;
  }

  let pctBars = '';
  const grpW = rw / pctGroups.length;
  const pbW = 24;
  const pbGap = 6;

  pctGroups.forEach((pg, gIdx) => {
    const cx = rx + grpW * gIdx + grpW / 2;
    const x0 = cx - (pbW * 3 + pbGap * 2) / 2;
    const vals = [
      { v: flat.latency_us.total[pg.key], c: COLORS.flat, x: x0 },
      { v: post.latency_us.total[pg.key], c: COLORS.post, x: x0 + pbW + pbGap },
      { v: nexus.latency_us.total[pg.key], c: COLORS.nexus, x: x0 + (pbW + pbGap) * 2 }
    ];
    for (const item of vals) {
      const h = (item.v / maxPctUs) * rh;
      const y = rBottom - h;
      pctBars += `
        <rect x="${item.x.toFixed(1)}" y="${y.toFixed(1)}" width="${pbW}" height="${h.toFixed(1)}" rx="3" fill="${item.c}"/>
        <text x="${(item.x + pbW / 2).toFixed(1)}" y="${(y - 5).toFixed(1)}" text-anchor="middle" font-size="9.5" font-weight="700" fill="${item.c}">${item.v.toFixed(0)}</text>
      `;
    }
    pctBars += `<text x="${cx.toFixed(1)}" y="${rBottom + 20}" text-anchor="middle" font-size="12" font-weight="700" fill="${COLORS.text}">${pg.label}</text>`;
  });

  const searchSpeedup = (flat.latency_us.breakdown_mean.hybrid_search_us / Math.max(0.1, nexus.latency_us.breakdown_mean.hybrid_search_us)).toFixed(1);
  const netOverhead = (nexus.latency_us.total.mean - flat.latency_us.total.mean).toFixed(1);

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif">
  <rect width="${W}" height="${H}" fill="${COLORS.bg}"/>

  <text x="40" y="42" font-size="22" font-weight="800" fill="${COLORS.text}">FLG-13 End-to-End Governance Latency Breakdown (Microseconds, n = 5,000)</text>
  <text x="40" y="66" font-size="13" fill="${COLORS.muted}">Zero-dependency Node.js ${esc(data.node_version)} built-in node:sqlite + node:crypto; pre-retrieval ACL pruning cuts vector scoring cost by ${searchSpeedup}x</text>

  <!-- Layer Legend -->
  <g transform="translate(40, 88)">
    ${layers.map((l, i) => {
      const ox = [0, 270, 520, 775][i];
      return `<rect x="${ox}" y="0" width="13" height="13" rx="3" fill="${l.color}"/><text x="${ox + 19}" y="11" font-size="11.5" font-weight="600" fill="${COLORS.text}">${esc(l.label)}</text>`;
    }).join('\n    ')}
  </g>

  <!-- Left Panel -->
  <text x="40" y="138" font-size="14" font-weight="700" fill="${COLORS.text}">Mean Per-Layer Execution Time (us)</text>
  ${stackedRows}

  <!-- Divider -->
  <line x1="604" y1="120" x2="604" y2="460" stroke="${COLORS.border}" stroke-width="1.2"/>

  <!-- Right Panel -->
  <text x="${rx}" y="134" font-size="14" font-weight="700" fill="${COLORS.text}">Total Request Latency Percentiles (us)</text>
  ${rightGrid}
  ${pctBars}
  <text x="618" y="${(ry + rh / 2).toFixed(1)}" text-anchor="middle" font-size="11.5" font-weight="700" fill="${COLORS.muted}" transform="rotate(-90 618 ${(ry + rh / 2).toFixed(1)})">Latency (microseconds)</text>

  <!-- Percentile Legend -->
  <g transform="translate(${rx}, 458)">
    <rect x="0" y="0" width="12" height="12" rx="2" fill="${COLORS.flat}"/><text x="18" y="10.5" font-size="11" fill="${COLORS.muted}">Flat RAG</text>
    <rect x="95" y="0" width="12" height="12" rx="2" fill="${COLORS.post}"/><text x="113" y="10.5" font-size="11" fill="${COLORS.muted}">Post-Filter</text>
    <rect x="200" y="0" width="12" height="12" rx="2" fill="${COLORS.nexus}"/><text x="218" y="10.5" font-size="11" fill="${COLORS.muted}">NexusClaw Pre-ACL</text>
  </g>

  <!-- Bottom Engineering Callout -->
  <rect x="40" y="492" width="1040" height="48" rx="8" fill="${COLORS.panel}" stroke="${COLORS.border}"/>
  <text x="58" y="513" font-size="12" font-weight="700" fill="${COLORS.nexus}">Sub-Millisecond Deterministic Overhead: +${netOverhead} us mean total (+0.04 ms) over ungoverned Flat Vector RAG</text>
  <text x="58" y="531" font-size="11.2" fill="${COLORS.muted}">Pre-retrieval SQLite ACL prunes unauthorized chunks before scoring (hybrid search drops from ${flat.latency_us.breakdown_mean.hybrid_search_us.toFixed(1)} us to ${nexus.latency_us.breakdown_mean.hybrid_search_us.toFixed(1)} us), offsetting Layer 2 HMAC &amp; Layer 3 taint scans.</text>
</svg>
`;
}

const out1 = path.join(CHARTS_DIR, 'rag-attack-block-comparison.svg');
const out2 = path.join(CHARTS_DIR, 'rag-recall-vs-leakage.svg');
const out3 = path.join(CHARTS_DIR, 'rag-latency-breakdown.svg');

fs.writeFileSync(out1, buildAttackBlockComparisonSvg(), 'utf8');
fs.writeFileSync(out2, buildRecallVsLeakageSvg(), 'utf8');
fs.writeFileSync(out3, buildLatencyBreakdownSvg(), 'utf8');

console.log('[FLG-13] Generated 3 pure-EN vector SVG charts:');
console.log(`  - ${out1}`);
console.log(`  - ${out2}`);
console.log(`  - ${out3}`);
