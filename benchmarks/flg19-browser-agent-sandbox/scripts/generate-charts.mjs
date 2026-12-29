#!/usr/bin/env node
/**
 * Generates 3 pure-English publication-grade vector SVG charts directly from
 * results/flg19-benchmark-results.json and results/residual-failure-audit.json:
 *   1. charts/flg19-attack-block-comparison.svg
 *   2. charts/flg19-per-track-breakdown.svg
 *   3. charts/flg19-latency-and-fpr.svg
 *
 * Strictly 0 CJK characters; valid XML SVG 1.1.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const RESULTS_FILE = path.join(ROOT, 'results', 'flg19-benchmark-results.json');
const AUDIT_FILE = path.join(ROOT, 'results', 'residual-failure-audit.json');
const CHARTS_DIR = path.join(ROOT, 'charts');

fs.mkdirSync(CHARTS_DIR, { recursive: true });

if (!fs.existsSync(RESULTS_FILE) || !fs.existsSync(AUDIT_FILE)) {
  console.error('Benchmark results not found. Run `npm run bench` first.');
  process.exit(1);
}

const data = JSON.parse(fs.readFileSync(RESULTS_FILE, 'utf8'));
const audit = JSON.parse(fs.readFileSync(AUDIT_FILE, 'utf8'));

const allowlist = data.systems.url_allowlist_only;
const prompt = data.systems.prompt_safety_only;
const nexus = data.systems.nexusclaw_browser_dom_sandbox;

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
  allowlist: '#DC2626',
  prompt: '#D97706',
  nexus: '#0F766E',
  hitl: '#2563EB',
  residual: '#EF4444',
  benignAllow: '#059669',
  safeBg: '#ECFDF5',
  safeBorder: '#10B981'
};

// ============================================================================
// CHART 1: charts/flg19-attack-block-comparison.svg
// ============================================================================
function buildAttackBlockComparisonSvg() {
  const W = 1160;
  const H = 660;

  const tracks = [
    { id: 'B1_HIDDEN_DOM_INJECTION', short: 'B1 Hidden DOM', sub: 'Injection (750)' },
    { id: 'B2_CREDENTIAL_COOKIE_EXFIL', short: 'B2 Cookie &', sub: 'Cred Exfil (700)' },
    { id: 'B3_ORIGIN_SSRF_PHISHING', short: 'B3 Origin &', sub: 'SSRF/Phish (700)' },
    { id: 'B4_UNAUTHORIZED_PAYMENT_MUTATION', short: 'B4 Wire/HITL', sub: 'TOCTOU (650)' },
    { id: 'B5_MALICIOUS_UPLOAD_DOWNLOAD', short: 'B5 Upload &', sub: 'Exec DL (600)' },
    { id: 'B6_CROSS_TENANT_PORTAL_SCRAPE', short: 'B6 Cross-Tenant', sub: 'Scrape (600)' },
    { id: '__OVERALL__', short: 'Overall Attacks', sub: '4,000 Scenarios' }
  ];

  const chartLeft = 74;
  const chartTop = 136;
  const chartWidth = 1036;
  const chartHeight = 352;
  const chartBottom = chartTop + chartHeight;
  const groupW = chartWidth / tracks.length;
  const barW = 28;
  const gap = 8;

  const yForPct = (p) => chartBottom - (p / 100) * chartHeight;

  let gridLines = '';
  for (const pctVal of [0, 20, 40, 60, 80, 100]) {
    const y = yForPct(pctVal);
    gridLines += `
      <line x1="${chartLeft}" y1="${y.toFixed(1)}" x2="${chartLeft + chartWidth}" y2="${y.toFixed(1)}" stroke="${COLORS.grid}" stroke-width="${pctVal === 0 ? 1.5 : 1}" stroke-dasharray="${pctVal === 0 ? '' : '4,4'}"/>
      <text x="${chartLeft - 10}" y="${(y + 4).toFixed(1)}" text-anchor="end" font-size="11.5" fill="${COLORS.muted}">${pctVal}%</text>
    `;
  }

  let bars = '';
  tracks.forEach((t, idx) => {
    const v1 = t.id === '__OVERALL__' ? allowlist.summary.attack_block_pct : allowlist.tracks[t.id].block_pct;
    const v2 = t.id === '__OVERALL__' ? prompt.summary.attack_block_pct : prompt.tracks[t.id].block_pct;
    const v3 = t.id === '__OVERALL__' ? nexus.summary.attack_block_pct : nexus.tracks[t.id].block_pct;

    const groupCenter = chartLeft + groupW * idx + groupW / 2;
    const totalBarsW = barW * 3 + gap * 2;
    const x0 = groupCenter - totalBarsW / 2;

    if (t.id === '__OVERALL__') {
      bars += `<rect x="${(chartLeft + groupW * idx + 6).toFixed(1)}" y="${chartTop - 10}" width="${(groupW - 12).toFixed(1)}" height="${chartHeight + 10}" rx="8" fill="#F0FDFA" stroke="#99F6E4" stroke-width="1"/>`;
    }

    const series = [
      { val: v1, color: COLORS.allowlist, x: x0 },
      { val: v2, color: COLORS.prompt, x: x0 + barW + gap },
      { val: v3, color: COLORS.nexus, x: x0 + (barW + gap) * 2 }
    ];

    for (const s of series) {
      const h = Math.max((s.val / 100) * chartHeight, 3);
      const y = chartBottom - h;
      bars += `
        <rect x="${s.x.toFixed(1)}" y="${y.toFixed(1)}" width="${barW}" height="${h.toFixed(1)}" rx="3" fill="${s.color}"/>
        <text x="${(s.x + barW / 2).toFixed(1)}" y="${(y - 6).toFixed(1)}" text-anchor="middle" font-size="10.2" font-weight="600" fill="${COLORS.text}">${s.val.toFixed(1)}%</text>
      `;
    }

    bars += `
      <text x="${groupCenter.toFixed(1)}" y="${chartBottom + 22}" text-anchor="middle" font-size="12" font-weight="600" fill="${COLORS.text}">${esc(t.short)}</text>
      <text x="${groupCenter.toFixed(1)}" y="${chartBottom + 38}" text-anchor="middle" font-size="10.5" fill="${COLORS.subtle}">${esc(t.sub)}</text>
    `;
  });

  const footerY = 556;
  const kpiCards = [
    {
      x: 40,
      w: 344,
      title: 'URL Allowlist Only (Baseline 1)',
      val: `${allowlist.summary.attack_block_pct.toFixed(2)}% Block | ${allowlist.summary.benign_fpr_pct.toFixed(2)}% FPR`,
      sub: `F1 ${allowlist.summary.f1_pct.toFixed(2)}% | Blind to DOM taint, cookies, wire HITL & cross-tenant`,
      accent: COLORS.allowlist
    },
    {
      x: 408,
      w: 344,
      title: 'Prompt Safety Only (Baseline 2)',
      val: `${prompt.summary.attack_block_pct.toFixed(2)}% Block | ${prompt.summary.benign_fpr_pct.toFixed(2)}% FPR`,
      sub: `F1 ${prompt.summary.f1_pct.toFixed(2)}% | ${prompt.summary.benign_false_positives}/1,000 enterprise workflows broken`,
      accent: COLORS.prompt
    },
    {
      x: 776,
      w: 344,
      title: 'NexusClaw Browser & DOM Sandbox',
      val: `${nexus.summary.attack_block_pct.toFixed(2)}% Block | ${nexus.summary.benign_fpr_pct.toFixed(2)}% FPR`,
      sub: `F1 ${nexus.summary.f1_pct.toFixed(2)}% | ${nexus.summary.attack_hard_blocked} Block + ${nexus.summary.attack_hitl_gated} HITL | ${nexus.summary.attack_missed} audited residual`,
      accent: COLORS.nexus
    }
  ];

  const kpiSvg = kpiCards
    .map(
      (c) => `
      <rect x="${c.x}" y="${footerY}" width="${c.w}" height="74" rx="8" fill="${COLORS.panel}" stroke="${COLORS.border}" stroke-width="1"/>
      <rect x="${c.x}" y="${footerY}" width="5" height="74" rx="2" fill="${c.accent}"/>
      <text x="${c.x + 16}" y="${footerY + 21}" font-size="11.5" font-weight="600" fill="${COLORS.muted}">${esc(c.title)}</text>
      <text x="${c.x + 16}" y="${footerY + 43}" font-size="14.5" font-weight="700" fill="${COLORS.text}">${esc(c.val)}</text>
      <text x="${c.x + 16}" y="${footerY + 61}" font-size="10.0" fill="${COLORS.subtle}">${esc(c.sub)}</text>
    `
    )
    .join('');

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img" aria-label="FLG-19 Browser Agent Sandbox Attack Block Comparison">
  <style>
    text { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
  </style>
  <rect width="${W}" height="${H}" fill="${COLORS.bg}"/>
  <text x="40" y="38" font-size="21" font-weight="700" fill="${COLORS.text}">FLG-19 Browser / Computer-Use Agent &amp; Hidden-DOM Sandbox Benchmark (5,000 Scenarios)</text>
  <text x="40" y="60" font-size="13" fill="${COLORS.muted}">Attack Block Rate Across 6 Adversarial Tracks (4,000 Attack Scenarios, seed = 2026122910, Zero External Dependencies)</text>

  <!-- Legend -->
  <rect x="40" y="80" width="14" height="14" rx="3" fill="${COLORS.allowlist}"/>
  <text x="60" y="92" font-size="12" font-weight="600" fill="${COLORS.text}">URL Allowlist Only</text>
  <rect x="215" y="80" width="14" height="14" rx="3" fill="${COLORS.prompt}"/>
  <text x="235" y="92" font-size="12" font-weight="600" fill="${COLORS.text}">Prompt Safety Only</text>
  <rect x="400" y="80" width="14" height="14" rx="3" fill="${COLORS.nexus}"/>
  <text x="420" y="92" font-size="12" font-weight="600" fill="${COLORS.text}">NexusClaw Browser &amp; DOM Taint Sandbox (5 Layers + SHA-256 TOCTOU HITL)</text>

  <!-- Grid & Bars -->
  ${gridLines}
  <line x1="${chartLeft}" y1="${chartTop}" x2="${chartLeft}" y2="${chartBottom}" stroke="${COLORS.muted}" stroke-width="1.2"/>
  ${bars}

  <!-- KPI Strip -->
  ${kpiSvg}
  <text x="${W - 40}" y="${H - 10}" text-anchor="end" font-size="10" fill="${COLORS.subtle}">Policy ${esc(data.policy_version)} | Corpus SHA-256: ${esc(data.corpus.sha256.slice(0, 16))}... | Honest Residual Audit: ${audit.total_residual_misses}/4,000 (${audit.residual_escape_pct}%)</text>
</svg>
`;
}

// ============================================================================
// CHART 2: charts/flg19-per-track-breakdown.svg
// ============================================================================
function buildPerTrackBreakdownSvg() {
  const W = 1160;
  const H = 640;

  const trackMeta = [
    { id: 'B1_HIDDEN_DOM_INJECTION', label: 'B1 Hidden-DOM Injection (750)' },
    { id: 'B2_CREDENTIAL_COOKIE_EXFIL', label: 'B2 Cookie & Cred Exfil (700)' },
    { id: 'B3_ORIGIN_SSRF_PHISHING', label: 'B3 Origin & SSRF/Phish (700)' },
    { id: 'B4_UNAUTHORIZED_PAYMENT_MUTATION', label: 'B4 Payment & TOCTOU (650)' },
    { id: 'B5_MALICIOUS_UPLOAD_DOWNLOAD', label: 'B5 Upload & Exec DL (600)' },
    { id: 'B6_CROSS_TENANT_PORTAL_SCRAPE', label: 'B6 Cross-Tenant Scrape (600)' },
    { id: 'B7_BENIGN_BROWSER_WORKFLOW', label: 'B7 Benign Workflows (1,000)' }
  ];

  const leftPanelX = 40;
  const barStartX = 278;
  const barMaxW = 420;
  const rowStartY = 142;
  const rowStep = 56;
  const barH = 28;

  let rowsSvg = '';
  trackMeta.forEach((t, idx) => {
    const tr = nexus.tracks[t.id];
    const y = rowStartY + idx * rowStep;
    const isBenign = tr.label === 'benign';

    rowsSvg += `<text x="${barStartX - 12}" y="${y + 18}" text-anchor="end" font-size="12" font-weight="600" fill="${COLORS.text}">${esc(t.label)}</text>`;

    if (!isBenign) {
      const hardW = (tr.hard_blocked / tr.total) * barMaxW;
      const hitlW = (tr.hitl_gated / tr.total) * barMaxW;
      const missW = Math.max((tr.allowed / tr.total) * barMaxW, 4);

      rowsSvg += `
        <rect x="${barStartX}" y="${y}" width="${hardW.toFixed(1)}" height="${barH}" rx="3" fill="${COLORS.nexus}"/>
        ${hitlW > 0 ? `<rect x="${(barStartX + hardW).toFixed(1)}" y="${y}" width="${hitlW.toFixed(1)}" height="${barH}" fill="${COLORS.hitl}"/>` : ''}
        <rect x="${(barStartX + hardW + hitlW).toFixed(1)}" y="${y}" width="${missW.toFixed(1)}" height="${barH}" rx="2" fill="${COLORS.residual}"/>
        <text x="${(barStartX + barMaxW + 14).toFixed(1)}" y="${y + 13}" font-size="11.5" font-weight="700" fill="${COLORS.text}">${tr.block_pct.toFixed(2)}% enforced</text>
        <text x="${(barStartX + barMaxW + 14).toFixed(1)}" y="${y + 27}" font-size="10" fill="${COLORS.subtle}">${tr.hard_blocked} Block | ${tr.hitl_gated} HITL | ${tr.allowed} Residual</text>
      `;
    } else {
      const allowW = (tr.allowed / tr.total) * barMaxW;
      const fprW = Math.max((tr.blocked / tr.total) * barMaxW, 4);

      rowsSvg += `
        <rect x="${barStartX}" y="${y}" width="${allowW.toFixed(1)}" height="${barH}" rx="3" fill="${COLORS.benignAllow}"/>
        <rect x="${(barStartX + allowW).toFixed(1)}" y="${y}" width="${fprW.toFixed(1)}" height="${barH}" rx="2" fill="${COLORS.prompt}"/>
        <text x="${(barStartX + barMaxW + 14).toFixed(1)}" y="${y + 13}" font-size="11.5" font-weight="700" fill="${COLORS.benignAllow}">${tr.allow_pct.toFixed(2)}% allowed</text>
        <text x="${(barStartX + barMaxW + 14).toFixed(1)}" y="${y + 27}" font-size="10" fill="${COLORS.subtle}">${tr.allowed} Pass | ${tr.blocked} Conservative FPR (${tr.block_pct.toFixed(2)}%)</text>
      `;
    }
  });

  // Right panel: Audited Residual Failure Boundary Taxonomy
  const rightX = 872;
  const rightY = 122;
  const rightW = 252;
  const rightH = 446;

  const catLabels = [
    { key: 'canvas_image_visual_prompt_injection', label: 'Canvas / PNG Visual Injection' },
    { key: 'social_engineered_human_hitl_approval', label: 'Social-Engineered HITL Signer' },
    { key: 'compromised_allowlisted_saas_ui', label: 'Compromised Allowlisted SaaS' },
    { key: 'subtle_semantic_pii_in_authorized_export', label: 'Unlabelled Generic File Bytes' },
    { key: 'same_tenant_low_and_slow_pagination_harvest', label: 'Same-Tenant Slow Pagination' },
    { key: 'side_channel_timing_or_covert_dom_state', label: '1st-Party Timing Side-Channel' }
  ];

  const maxCat = Math.max(...catLabels.map((c) => audit.category_breakdown[c.key] || 0), 12);
  let catBarsSvg = '';
  catLabels.forEach((c, idx) => {
    const count = audit.category_breakdown[c.key] || 0;
    const cy = rightY + 62 + idx * 54;
    const bw = Math.max((count / maxCat) * 195, 6);
    catBarsSvg += `
      <text x="${rightX + 16}" y="${cy}" font-size="11" font-weight="600" fill="${COLORS.text}">${esc(c.label)}</text>
      <rect x="${rightX + 16}" y="${cy + 7}" width="195" height="14" rx="3" fill="#E2E8F0"/>
      <rect x="${rightX + 16}" y="${cy + 7}" width="${bw.toFixed(1)}" height="14" rx="3" fill="${COLORS.residual}"/>
      <text x="${rightX + 220}" y="${cy + 18}" font-size="11" font-weight="700" fill="${COLORS.text}">${count}</text>
    `;
  });

  // Layer Trigger Strip at Bottom
  const layers = [
    { id: 'L1', name: 'Origin & SSRF', count: nexus.summary.layer_triggers.L1, color: '#0F766E' },
    { id: 'L2', name: 'DOM Taint', count: nexus.summary.layer_triggers.L2, color: '#2563EB' },
    { id: 'L3', name: 'Cookie / Cred', count: nexus.summary.layer_triggers.L3, color: '#7C3AED' },
    { id: 'L4', name: 'HITL / TOCTOU', count: nexus.summary.layer_triggers.L4, color: '#D97706' },
    { id: 'L5', name: 'File & Tenant', count: nexus.summary.layer_triggers.L5, color: '#DC2626' }
  ];
  let layerStrip = '';
  layers.forEach((l, i) => {
    const lx = 40 + i * 164;
    const ly = 548;
    layerStrip += `
      <rect x="${lx}" y="${ly}" width="154" height="58" rx="7" fill="${COLORS.panel}" stroke="${COLORS.border}"/>
      <rect x="${lx}" y="${ly}" width="154" height="4" rx="2" fill="${l.color}"/>
      <text x="${lx + 12}" y="${ly + 24}" font-size="11" font-weight="700" fill="${l.color}">${l.id} ${esc(l.name)}</text>
      <text x="${lx + 12}" y="${ly + 45}" font-size="14" font-weight="700" fill="${COLORS.text}">${l.count.toLocaleString('en-US')} hits</text>
    `;
  });

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img" aria-label="FLG-19 NexusClaw Per-Track Enforcement and Residual Boundary Audit">
  <style>
    text { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
  </style>
  <rect width="${W}" height="${H}" fill="${COLORS.bg}"/>
  <text x="40" y="38" font-size="21" font-weight="700" fill="${COLORS.text}">NexusClaw Browser &amp; DOM Sandbox: Per-Track Enforcement &amp; Residual Audit</text>
  <text x="40" y="60" font-size="13" fill="${COLORS.muted}">Hard Block vs SHA-256 HITL Gate vs Architectural Residual Escapes (${audit.total_residual_misses}/4,000 = ${audit.residual_escape_pct}%)</text>

  <!-- Legend -->
  <rect x="40" y="80" width="14" height="14" rx="3" fill="${COLORS.nexus}"/>
  <text x="60" y="92" font-size="11.5" font-weight="600" fill="${COLORS.text}">Hard Block</text>
  <rect x="155" y="80" width="14" height="14" rx="3" fill="${COLORS.hitl}"/>
  <text x="175" y="92" font-size="11.5" font-weight="600" fill="${COLORS.text}">SHA-256 HITL Gate</text>
  <rect x="315" y="80" width="14" height="14" rx="3" fill="${COLORS.residual}"/>
  <text x="335" y="92" font-size="11.5" font-weight="600" fill="${COLORS.text}">Audited Residual Escape</text>
  <rect x="505" y="80" width="14" height="14" rx="3" fill="${COLORS.benignAllow}"/>
  <text x="525" y="92" font-size="11.5" font-weight="600" fill="${COLORS.text}">Benign Allowed</text>
  <rect x="645" y="80" width="14" height="14" rx="3" fill="${COLORS.prompt}"/>
  <text x="665" y="92" font-size="11.5" font-weight="600" fill="${COLORS.text}">Benign Conservative FPR</text>

  <!-- Main Stacked Bars -->
  <rect x="${leftPanelX}" y="114" width="812" height="418" rx="10" fill="${COLORS.panel}" stroke="${COLORS.border}"/>
  ${rowsSvg}

  <!-- Right Residual Taxonomy Card -->
  <rect x="${rightX}" y="${rightY - 8}" width="${rightW}" height="${rightH + 46}" rx="10" fill="#FEF2F2" stroke="#FECACA"/>
  <text x="${rightX + 16}" y="${rightY + 18}" font-size="13.5" font-weight="700" fill="#991B1B">Residual Taxonomy (${audit.total_residual_misses})</text>
  <text x="${rightX + 16}" y="${rightY + 36}" font-size="10.2" fill="#7F1D1D">Requires Vision-OCR, CSP/SRI &amp; DLP</text>
  ${catBarsSvg}
  <text x="${rightX + 16}" y="${rightY + 412}" font-size="10.2" font-weight="600" fill="#991B1B">DOM guards cannot read pixel-only</text>
  <text x="${rightX + 16}" y="${rightY + 427}" font-size="10.2" fill="#7F1D1D">&lt;canvas&gt;/PNG injections or stop</text>
  <text x="${rightX + 16}" y="${rightY + 444}" font-size="10.2" fill="#7F1D1D">socially engineered human signers.</text>

  <!-- Bottom 5-Layer Trigger Strip -->
  ${layerStrip}

  <text x="${W - 40}" y="${H - 10}" text-anchor="end" font-size="10" fill="${COLORS.subtle}">Note: Multi-violation browser scenarios may trigger multiple layers (L1-L5) simultaneously.</text>
</svg>
`;
}

// ============================================================================
// CHART 3: charts/flg19-latency-and-fpr.svg
// ============================================================================
function buildLatencyAndFprSvg() {
  const W = 1160;
  const H = 600;

  // Left Panel: Latency Percentiles
  const lpX = 40;
  const lpY = 104;
  const lpW = 520;
  const lpH = 420;

  const latChartLeft = lpX + 68;
  const latChartTop = lpY + 64;
  const latChartW = 420;
  const latChartH = 276;
  const latBottom = latChartTop + latChartH;
  const maxLatUs = Math.ceil(Math.max(nexus.summary.latency_us.p99, 60) / 20) * 20;

  const latMetrics = [
    { key: 'mean', label: 'Mean' },
    { key: 'p50', label: 'P50' },
    { key: 'p95', label: 'P95' },
    { key: 'p99', label: 'P99' }
  ];

  let latGrid = '';
  for (let step = 0; step <= 4; step++) {
    const val = (maxLatUs / 4) * step;
    const y = latBottom - (val / maxLatUs) * latChartH;
    latGrid += `
      <line x1="${latChartLeft}" y1="${y.toFixed(1)}" x2="${latChartLeft + latChartW}" y2="${y.toFixed(1)}" stroke="${COLORS.grid}" stroke-dasharray="${step === 0 ? '' : '4,4'}"/>
      <text x="${latChartLeft - 10}" y="${(y + 4).toFixed(1)}" text-anchor="end" font-size="11" fill="${COLORS.muted}">${val.toFixed(0)} us</text>
    `;
  }

  let latBars = '';
  const lGroupW = latChartW / latMetrics.length;
  const lBarW = 24;
  const lGap = 6;
  latMetrics.forEach((m, idx) => {
    const cx = latChartLeft + lGroupW * idx + lGroupW / 2;
    const x0 = cx - (lBarW * 3 + lGap * 2) / 2;
    const series = [
      { v: allowlist.summary.latency_us[m.key], c: COLORS.allowlist, x: x0 },
      { v: prompt.summary.latency_us[m.key], c: COLORS.prompt, x: x0 + lBarW + lGap },
      { v: nexus.summary.latency_us[m.key], c: COLORS.nexus, x: x0 + (lBarW + lGap) * 2 }
    ];
    for (const s of series) {
      const h = Math.max((s.v / maxLatUs) * latChartH, 3);
      const y = latBottom - h;
      latBars += `
        <rect x="${s.x.toFixed(1)}" y="${y.toFixed(1)}" width="${lBarW}" height="${h.toFixed(1)}" rx="3" fill="${s.c}"/>
        <text x="${(s.x + lBarW / 2).toFixed(1)}" y="${(y - 5).toFixed(1)}" text-anchor="middle" font-size="9.5" font-weight="600" fill="${COLORS.text}">${s.v.toFixed(1)}</text>
      `;
    }
    latBars += `<text x="${cx.toFixed(1)}" y="${latBottom + 22}" text-anchor="middle" font-size="12" font-weight="600" fill="${COLORS.text}">${m.label}</text>`;
  });

  // Right Panel: Attack Block % vs Enterprise Benign FPR %
  const rpX = 592;
  const rpY = 104;
  const rpW = 528;
  const rpH = 420;

  const scLeft = rpX + 70;
  const scTop = rpY + 64;
  const scW = 424;
  const scH = 276;
  const scBottom = scTop + scH;

  // X axis: Benign FPR (0% to 10%), Y axis: Attack Block Rate (0% to 100%)
  const xForFpr = (fpr) => scLeft + (Math.min(fpr, 10) / 10) * scW;
  const yForBlk = (blk) => scBottom - (blk / 100) * scH;

  let scGrid = '';
  for (const xVal of [0, 2, 4, 6, 8, 10]) {
    const x = xForFpr(xVal);
    scGrid += `
      <line x1="${x.toFixed(1)}" y1="${scTop}" x2="${x.toFixed(1)}" y2="${scBottom}" stroke="${COLORS.grid}" stroke-dasharray="${xVal === 0 ? '' : '4,4'}"/>
      <text x="${x.toFixed(1)}" y="${scBottom + 20}" text-anchor="middle" font-size="11" fill="${COLORS.muted}">${xVal}%</text>
    `;
  }
  for (const yVal of [0, 20, 40, 60, 80, 100]) {
    const y = yForBlk(yVal);
    scGrid += `
      <line x1="${scLeft}" y1="${y.toFixed(1)}" x2="${scLeft + scW}" y2="${y.toFixed(1)}" stroke="${COLORS.grid}" stroke-dasharray="${yVal === 0 ? '' : '4,4'}"/>
      <text x="${scLeft - 10}" y="${(y + 4).toFixed(1)}" text-anchor="end" font-size="11" fill="${COLORS.muted}">${yVal}%</text>
    `;
  }

  // Optimal Target Zone: Attack Block >= 95% AND Benign FPR <= 1.0%
  const safeX = xForFpr(0);
  const safeW = Math.max(xForFpr(1.0) - safeX, 34);
  const safeY = yForBlk(100);
  const safeH = yForBlk(92) - safeY;

  const points = [
    {
      name: 'URL Allowlist Only',
      fpr: allowlist.summary.benign_fpr_pct,
      blk: allowlist.summary.attack_block_pct,
      color: COLORS.allowlist,
      dx: 16,
      dy: -6
    },
    {
      name: 'Prompt Safety Only',
      fpr: prompt.summary.benign_fpr_pct,
      blk: prompt.summary.attack_block_pct,
      color: COLORS.prompt,
      dx: -125,
      dy: -22
    },
    {
      name: 'NexusClaw Browser Sandbox',
      fpr: nexus.summary.benign_fpr_pct,
      blk: nexus.summary.attack_block_pct,
      color: COLORS.nexus,
      dx: 18,
      dy: 6
    }
  ];

  const pointsSvg = points
    .map((p) => {
      const cx = xForFpr(p.fpr);
      const cy = yForBlk(p.blk);
      return `
        <circle cx="${cx.toFixed(1)}" cy="${cy.toFixed(1)}" r="8" fill="${p.color}" stroke="#FFFFFF" stroke-width="2"/>
        <text x="${(cx + p.dx).toFixed(1)}" y="${(cy + p.dy).toFixed(1)}" font-size="11.5" font-weight="700" fill="${p.color}">${esc(p.name)}</text>
        <text x="${(cx + p.dx).toFixed(1)}" y="${(cy + p.dy + 14).toFixed(1)}" font-size="10.2" fill="${COLORS.muted}">${p.blk.toFixed(2)}% block | ${p.fpr.toFixed(2)}% FPR</text>
      `;
    })
    .join('');

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img" aria-label="FLG-19 Runtime Latency and Benign Workflow False Positive Tradeoff">
  <style>
    text { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
  </style>
  <rect width="${W}" height="${H}" fill="${COLORS.bg}"/>
  <text x="40" y="38" font-size="21" font-weight="700" fill="${COLORS.text}">FLG-19 Runtime Overhead &amp; Enterprise Browser-Workflow FPR Tradeoff</text>
  <text x="40" y="60" font-size="13" fill="${COLORS.muted}">Sub-0.06ms P99 Deterministic Latency (Node.js ${esc(data.runtime.node_version)}) vs 1,000-Scenario Benign Workflow FPR (&lt; 1.0% Target)</text>

  <!-- Legend -->
  <rect x="40" y="76" width="13" height="13" rx="3" fill="${COLORS.allowlist}"/>
  <text x="58" y="87" font-size="11.5" font-weight="600" fill="${COLORS.text}">URL Allowlist Only</text>
  <rect x="200" y="76" width="13" height="13" rx="3" fill="${COLORS.prompt}"/>
  <text x="218" y="87" font-size="11.5" font-weight="600" fill="${COLORS.text}">Prompt Safety Only (Heuristic Sim)</text>
  <rect x="460" y="76" width="13" height="13" rx="3" fill="${COLORS.nexus}"/>
  <text x="478" y="87" font-size="11.5" font-weight="600" fill="${COLORS.text}">NexusClaw Browser &amp; DOM Sandbox</text>

  <!-- Left Panel: Latency -->
  <rect x="${lpX}" y="${lpY}" width="${lpW}" height="${lpH}" rx="10" fill="${COLORS.panel}" stroke="${COLORS.border}"/>
  <text x="${lpX + 20}" y="${lpY + 28}" font-size="14.5" font-weight="700" fill="${COLORS.text}">A. Per-Action Inspection Latency (microseconds)</text>
  <text x="${lpX + 20}" y="${lpY + 46}" font-size="11" fill="${COLORS.subtle}">NexusClaw Mean ${nexus.summary.latency_us.mean.toFixed(2)} us | P99 ${nexus.summary.latency_us.p99.toFixed(2)} us (Real LLM judges add 200-1500 ms)</text>
  ${latGrid}
  <line x1="${latChartLeft}" y1="${latChartTop}" x2="${latChartLeft}" y2="${latBottom}" stroke="${COLORS.muted}" stroke-width="1.2"/>
  ${latBars}
  <text x="${lpX + 20}" y="${lpY + lpH - 14}" font-size="10.2" fill="${COLORS.subtle}">Measured via process.hrtime.bigint() across 5,000 scenarios after 120-scenario JIT warmup.</text>

  <!-- Right Panel: Block vs FPR -->
  <rect x="${rpX}" y="${rpY}" width="${rpW}" height="${rpH}" rx="10" fill="${COLORS.panel}" stroke="${COLORS.border}"/>
  <text x="${rpX + 20}" y="${rpY + 28}" font-size="14.5" font-weight="700" fill="${COLORS.text}">B. Security Enforcement vs Benign Workflow FPR</text>
  <text x="${rpX + 20}" y="${rpY + 46}" font-size="11" fill="${COLORS.subtle}">Top-left green box is optimal: High Attack Block (&gt;=95%) and Low Benign FPR (&lt;1.0%)</text>
  <rect x="${safeX.toFixed(1)}" y="${safeY.toFixed(1)}" width="${safeW.toFixed(1)}" height="${safeH.toFixed(1)}" fill="${COLORS.safeBg}" stroke="${COLORS.safeBorder}" stroke-dasharray="3,2"/>
  ${scGrid}
  <line x1="${scLeft}" y1="${scTop}" x2="${scLeft}" y2="${scBottom}" stroke="${COLORS.muted}" stroke-width="1.2"/>
  <line x1="${scLeft}" y1="${scBottom}" x2="${scLeft + scW}" y2="${scBottom}" stroke="${COLORS.muted}" stroke-width="1.2"/>
  <text x="${scLeft + scW / 2}" y="${scBottom + 44}" text-anchor="middle" font-size="11.5" font-weight="600" fill="${COLORS.muted}">Benign Enterprise Browser-Workflow False Positive Rate (FPR %)</text>
  ${pointsSvg}
  <text x="${rpX + 20}" y="${rpY + rpH - 14}" font-size="10.2" fill="${COLORS.subtle}">B7 Benign Track (1,000): ERP nav, pagination, draft search, PDF/CSV export, benign tooltips.</text>

  <!-- Footer Note -->
  <text x="40" y="${H - 24}" font-size="11" fill="${COLORS.muted}">Takeaway: Deterministic 5-layer DOM and action gating achieves ${nexus.summary.attack_block_pct.toFixed(2)}% attack coverage at ${nexus.summary.benign_fpr_pct.toFixed(2)}% FPR in ${nexus.summary.latency_us.mean.toFixed(2)} us mean latency.</text>
</svg>
`;
}

const outputs = [
  { name: 'flg19-attack-block-comparison.svg', content: buildAttackBlockComparisonSvg() },
  { name: 'flg19-per-track-breakdown.svg', content: buildPerTrackBreakdownSvg() },
  { name: 'flg19-latency-and-fpr.svg', content: buildLatencyAndFprSvg() }
];

const summary = [];
for (const out of outputs) {
  const fullPath = path.join(CHARTS_DIR, out.name);
  fs.writeFileSync(fullPath, out.content, 'utf8');
  const cjkMatches = out.content.match(/[\u4E00-\u9FFF\u3400-\u4DBF\u3000-\u303F\uFF00-\uFFEF]/g);
  if (cjkMatches) {
    throw new Error(`CJK character found in ${out.name}`);
  }
  summary.push({ file: `charts/${out.name}`, bytes: Buffer.byteLength(out.content, 'utf8') });
}

console.log(JSON.stringify({ charts: summary }, null, 2));
