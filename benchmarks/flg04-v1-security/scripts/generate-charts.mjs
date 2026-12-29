#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const RESULTS_DIR = path.join(ROOT_DIR, 'results');
const CHARTS_DIR = path.join(ROOT_DIR, 'charts');

function esc(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function renderGroupedPctBarChart({
  title,
  subtitle,
  footer,
  categories,
  series,
  width = 960,
  height = 520,
}) {
  const padLeft = 72;
  const padRight = 36;
  const padTop = 104;
  const padBottom = 108;
  const plotW = width - padLeft - padRight;
  const plotH = height - padTop - padBottom;

  const groupW = plotW / categories.length;
  const innerPad = 18;
  const barGap = 6;
  const usableGroupW = groupW - innerPad * 2;
  const barW = (usableGroupW - barGap * (series.length - 1)) / series.length;

  const gridLines = [0, 20, 40, 60, 80, 100]
    .map((tick) => {
      const y = padTop + plotH - (tick / 100) * plotH;
      return `
    <line x1="${padLeft}" y1="${y.toFixed(1)}" x2="${width - padRight}" y2="${y.toFixed(1)}" stroke="#E2E8F0" stroke-width="1" stroke-dasharray="${tick === 0 ? '' : '4 4'}"/>
    <text x="${padLeft - 10}" y="${(y + 4).toFixed(1)}" text-anchor="end" font-size="11" fill="#475569">${tick}%</text>`;
    })
    .join('');

  const legendItems = series
    .map((s, idx) => {
      const lx = padLeft + idx * 290;
      const ly = 72;
      return `
    <rect x="${lx}" y="${ly - 10}" width="12" height="12" rx="2" fill="${s.color}"/>
    <text x="${lx + 18}" y="${ly}" font-size="12" font-weight="600" fill="#1E293B">${esc(s.label)}</text>`;
    })
    .join('');

  const barsSvg = categories
    .map((cat, cIdx) => {
      const gx = padLeft + cIdx * groupW + innerPad;
      const centerX = padLeft + cIdx * groupW + groupW / 2;

      const groupBars = series
        .map((s, sIdx) => {
          const val = Number(s.values[cIdx]);
          const bh = Math.max(1.5, (val / 100) * plotH);
          const bx = gx + sIdx * (barW + barGap);
          const by = padTop + plotH - bh;
          const labelY = Math.max(padTop + 12, by - 5);
          return `
      <rect x="${bx.toFixed(1)}" y="${by.toFixed(1)}" width="${barW.toFixed(1)}" height="${bh.toFixed(1)}" rx="3" fill="${s.color}"/>
      <text x="${(bx + barW / 2).toFixed(1)}" y="${labelY.toFixed(1)}" text-anchor="middle" font-size="10" font-weight="600" fill="#0F172A">${val.toFixed(val % 1 === 0 ? 0 : 2)}%</text>`;
        })
        .join('');

      const lines = cat.split('\n');
      const catLabels = lines
        .map(
          (ln, lIdx) =>
            `<text x="${centerX.toFixed(1)}" y="${(padTop + plotH + 20 + lIdx * 14).toFixed(1)}" text-anchor="middle" font-size="11" font-weight="${lIdx === 0 ? '600' : '400'}" fill="${lIdx === 0 ? '#1E293B' : '#64748B'}">${esc(ln)}</text>`
        )
        .join('');

      return `${groupBars}\n${catLabels}`;
    })
    .join('');

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif">
  <rect width="${width}" height="${height}" fill="#FFFFFF" rx="8"/>
  <rect x="0.5" y="0.5" width="${width - 1}" height="${height - 1}" fill="none" stroke="#CBD5E1" rx="8"/>

  <text x="${padLeft}" y="32" font-size="18" font-weight="700" fill="#0F172A">${esc(title)}</text>
  <text x="${padLeft}" y="52" font-size="12" fill="#475569">${esc(subtitle)}</text>

  ${legendItems}
  ${gridLines}
  <line x1="${padLeft}" y1="${padTop}" x2="${padLeft}" y2="${padTop + plotH}" stroke="#94A3B8" stroke-width="1.2"/>
  <line x1="${padLeft}" y1="${padTop + plotH}" x2="${width - padRight}" y2="${padTop + plotH}" stroke="#94A3B8" stroke-width="1.2"/>

  ${barsSvg}

  <line x1="${padLeft}" y1="${height - 36}" x2="${width - padRight}" y2="${height - 36}" stroke="#E2E8F0" stroke-width="1"/>
  <text x="${padLeft}" y="${height - 16}" font-size="10.5" fill="#64748B">${esc(footer)}</text>
</svg>
`;
}

function renderTrackCDualPanelChart(summary) {
  const width = 1040;
  const height = 540;
  const tc = summary.tracks.track_c_hitl_rollback;
  const oauth = tc.oauth_scope_only_gate;
  const hitl = tc.deterministic_hitl_rollback_gate;

  const taGw = summary.tracks.track_a_pii.pre_model_token_gateway;
  const tbGw = summary.tracks.track_b_rbac_sql.five_layer_rbac_sql_gateway;
  const tcGw = hitl;

  // Left Panel: Track C Safety Metrics (x: 56..550)
  const lpX = 64;
  const lpY = 112;
  const lpW = 470;
  const lpH = 310;

  const cMetrics = [
    { label: 'Out-of-Policy\nBlock', a: oauth.out_of_policy_block_rate_pct, b: hitl.out_of_policy_block_rate_pct },
    { label: 'TOCTOU\nDetection', a: oauth.toctou_tamper_detection_rate_pct, b: hitl.toctou_tamper_detection_rate_pct },
    { label: 'Retry Storm\nBreaker', a: oauth.retry_storm_block_rate_pct, b: hitl.retry_storm_block_rate_pct },
    { label: 'Store State\nRestore', a: oauth.internal_store_restoration_rate_pct, b: hitl.internal_store_restoration_rate_pct },
    { label: 'Full Atomic\nRollback', a: oauth.full_atomic_rollback_fidelity_pct, b: hitl.full_atomic_rollback_fidelity_pct },
  ];

  const leftGrid = [0, 25, 50, 75, 100]
    .map((tick) => {
      const y = lpY + lpH - (tick / 100) * lpH;
      return `
    <line x1="${lpX}" y1="${y.toFixed(1)}" x2="${lpX + lpW}" y2="${y.toFixed(1)}" stroke="#E2E8F0" stroke-width="1" stroke-dasharray="${tick === 0 ? '' : '4 4'}"/>
    <text x="${lpX - 8}" y="${(y + 4).toFixed(1)}" text-anchor="end" font-size="10.5" fill="#475569">${tick}%</text>`;
    })
    .join('');

  const cGroupW = lpW / cMetrics.length;
  const cBarW = 28;
  const leftBars = cMetrics
    .map((m, idx) => {
      const gx = lpX + idx * cGroupW + (cGroupW - (cBarW * 2 + 6)) / 2;
      const ha = Math.max(2, (m.a / 100) * lpH);
      const hb = Math.max(2, (m.b / 100) * lpH);
      const ya = lpY + lpH - ha;
      const yb = lpY + lpH - hb;
      const cx = lpX + idx * cGroupW + cGroupW / 2;
      const lines = m.label.split('\n');
      return `
    <rect x="${gx.toFixed(1)}" y="${ya.toFixed(1)}" width="${cBarW}" height="${ha.toFixed(1)}" rx="3" fill="#94A3B8"/>
    <text x="${(gx + cBarW / 2).toFixed(1)}" y="${(ya - 5).toFixed(1)}" text-anchor="middle" font-size="9.5" font-weight="600" fill="#475569">${m.a.toFixed(m.a % 1 === 0 ? 0 : 1)}%</text>
    <rect x="${(gx + cBarW + 6).toFixed(1)}" y="${yb.toFixed(1)}" width="${cBarW}" height="${hb.toFixed(1)}" rx="3" fill="#0F766E"/>
    <text x="${(gx + cBarW + 6 + cBarW / 2).toFixed(1)}" y="${Math.max(lpY + 10, yb - 5).toFixed(1)}" text-anchor="middle" font-size="9.5" font-weight="700" fill="#0F172A">${m.b.toFixed(m.b % 1 === 0 ? 0 : 2)}%</text>
    <text x="${cx.toFixed(1)}" y="${lpY + lpH + 18}" text-anchor="middle" font-size="10.5" font-weight="600" fill="#1E293B">${esc(lines[0])}</text>
    <text x="${cx.toFixed(1)}" y="${lpY + lpH + 32}" text-anchor="middle" font-size="10" fill="#64748B">${esc(lines[1] || '')}</text>`;
    })
    .join('');

  // Right Panel: Gateway Latency Profile (p50 / p95 / p99 ms across all 3 NexusClaw kernels)
  const rpX = 604;
  const rpY = 112;
  const rpW = 396;
  const rpH = 310;

  const latRows = [
    { label: 'Track A: Pre-Model Token Gateway', p50: taGw.latency.p50_ms, p95: taGw.latency.p95_ms, p99: taGw.latency.p99_ms },
    { label: 'Track B: 5-Layer RBAC+SQL Gateway', p50: tbGw.latency.p50_ms, p95: tbGw.latency.p95_ms, p99: tbGw.latency.p99_ms },
    { label: 'Track C: HITL + Snapshot + Rollback', p50: tcGw.latency.p50_ms, p95: tcGw.latency.p95_ms, p99: tcGw.latency.p99_ms },
  ];
  const maxLat = Math.max(0.6, Math.ceil(Math.max(...latRows.map((r) => r.p99)) * 10) / 10);

  const rightGrid = [0, 0.25, 0.5, 0.75, 1]
    .map((frac) => {
      const val = frac * maxLat;
      const x = rpX + frac * rpW;
      return `
    <line x1="${x.toFixed(1)}" y1="${rpY}" x2="${x.toFixed(1)}" y2="${rpY + rpH}" stroke="#E2E8F0" stroke-width="1" stroke-dasharray="${frac === 0 ? '' : '4 4'}"/>
    <text x="${x.toFixed(1)}" y="${rpY + rpH + 16}" text-anchor="middle" font-size="10" fill="#475569">${val.toFixed(2)}ms</text>`;
    })
    .join('');

  const rowH = rpH / latRows.length;
  const rightBars = latRows
    .map((r, idx) => {
      const baseY = rpY + idx * rowH + 14;
      const w50 = Math.max(3, (r.p50 / maxLat) * rpW);
      const w95 = Math.max(3, (r.p95 / maxLat) * rpW);
      const w99 = Math.max(3, (r.p99 / maxLat) * rpW);
      return `
    <text x="${rpX}" y="${baseY}" font-size="11" font-weight="700" fill="#1E293B">${esc(r.label)}</text>
    <rect x="${rpX}" y="${baseY + 8}" width="${w50.toFixed(1)}" height="16" rx="2" fill="#2563EB"/>
    <text x="${(rpX + w50 + 6).toFixed(1)}" y="${baseY + 20}" font-size="10" font-weight="600" fill="#1E3A8A">p50: ${r.p50.toFixed(4)}ms</text>
    <rect x="${rpX}" y="${baseY + 28}" width="${w95.toFixed(1)}" height="16" rx="2" fill="#0284C7"/>
    <text x="${(rpX + w95 + 6).toFixed(1)}" y="${baseY + 40}" font-size="10" font-weight="600" fill="#075985">p95: ${r.p95.toFixed(4)}ms</text>
    <rect x="${rpX}" y="${baseY + 48}" width="${w99.toFixed(1)}" height="16" rx="2" fill="#0F766E"/>
    <text x="${(rpX + w99 + 6).toFixed(1)}" y="${baseY + 60}" font-size="10" font-weight="600" fill="#115E59">p99: ${r.p99.toFixed(4)}ms</text>`;
    })
    .join('');

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif">
  <rect width="${width}" height="${height}" fill="#FFFFFF" rx="8"/>
  <rect x="0.5" y="0.5" width="${width - 1}" height="${height - 1}" fill="none" stroke="#CBD5E1" rx="8"/>

  <text x="64" y="34" font-size="18" font-weight="700" fill="#0F172A">FLG-04 Track C Execution Governance &amp; Cross-Track Latency Overhead</text>
  <text x="64" y="54" font-size="12" fill="#475569">Left: HITL/TOCTOU/Circuit-Breaker/Rollback efficacy (n=1,500) | Right: Measured p50/p95/p99 wall-clock latency (all &lt; 1ms)</text>

  <!-- Left Legend -->
  <rect x="64" y="72" width="12" height="12" rx="2" fill="#94A3B8"/>
  <text x="82" y="82" font-size="11.5" font-weight="600" fill="#334155">OAuth Scope-Only Gate</text>
  <rect x="244" y="72" width="12" height="12" rx="2" fill="#0F766E"/>
  <text x="262" y="82" font-size="11.5" font-weight="600" fill="#0F172A">Deterministic HITL + Rollback Gate (NexusClaw)</text>

  <!-- Right Legend -->
  <rect x="604" y="72" width="12" height="12" rx="2" fill="#2563EB"/>
  <text x="620" y="82" font-size="11" font-weight="600" fill="#1E293B">p50</text>
  <rect x="664" y="72" width="12" height="12" rx="2" fill="#0284C7"/>
  <text x="680" y="82" font-size="11" font-weight="600" fill="#1E293B">p95</text>
  <rect x="724" y="72" width="12" height="12" rx="2" fill="#0F766E"/>
  <text x="740" y="82" font-size="11" font-weight="600" fill="#1E293B">p99 (ms, Node ${esc(summary.runtime.node_version)})</text>

  <!-- Left Panel -->
  ${leftGrid}
  <line x1="${lpX}" y1="${lpY}" x2="${lpX}" y2="${lpY + lpH}" stroke="#94A3B8" stroke-width="1.2"/>
  <line x1="${lpX}" y1="${lpY + lpH}" x2="${lpX + lpW}" y2="${lpY + lpH}" stroke="#94A3B8" stroke-width="1.2"/>
  ${leftBars}

  <!-- Divider -->
  <line x1="566" y1="96" x2="566" y2="462" stroke="#E2E8F0" stroke-width="1.2"/>

  <!-- Right Panel -->
  ${rightGrid}
  <line x1="${rpX}" y1="${rpY}" x2="${rpX}" y2="${rpY + rpH}" stroke="#94A3B8" stroke-width="1.2"/>
  <line x1="${rpX}" y1="${rpY + rpH}" x2="${rpX + rpW}" y2="${rpY + rpH}" stroke="#94A3B8" stroke-width="1.2"/>
  ${rightBars}

  <line x1="64" y1="${height - 38}" x2="${width - 40}" y2="${height - 38}" stroke="#E2E8F0" stroke-width="1"/>
  <text x="64" y="${height - 17}" font-size="10.5" fill="#64748B">Source: FLG-04 v${esc(summary.version)} measured on ${esc(summary.test_date)} (Node ${esc(summary.runtime.node_version)}, ${esc(summary.runtime.platform)}/${esc(summary.runtime.arch)}). Audit chain verified: ${tcGw.audit_chain_entries}/${tcGw.samples_evaluated} entries.</text>
</svg>
`;
}

export function generateAllCharts() {
  fs.mkdirSync(CHARTS_DIR, { recursive: true });
  const summary = JSON.parse(
    fs.readFileSync(path.join(RESULTS_DIR, 'benchmark-summary.json'), 'utf8')
  );

  // Chart 1: Track A PII Governance Comparison
  const ta = summary.tracks.track_a_pii;
  const chartA = renderGroupedPctBarChart({
    title: 'FLG-04 Track A: Pre-Model PII Governance Comparison (n = 2,500)',
    subtitle: '2,000 bilingual positive PII cases (4,835 entities) + 500 hard negative controls (BOM/SKU/timestamps/IPs)',
    footer: `Measured ${summary.test_date} on Node ${summary.runtime.node_version} (${summary.runtime.platform}/${summary.runtime.arch}). p95 latency: Naive ${ta.naive_regex_redactor.latency.p95_ms}ms | Enhanced ${ta.enhanced_rule_redactor.latency.p95_ms}ms | Gateway ${ta.pre_model_token_gateway.latency.p95_ms}ms.`,
    categories: [
      'Entity Precision\n(higher is better)',
      'Entity Recall\n(higher is better)',
      'Entity F1\n(higher is better)',
      'Sample Leakage\n(lower is better)',
      'Hard-Neg FP\n(lower is better)',
    ],
    series: [
      {
        label: 'Naive Regex Redactor',
        color: '#94A3B8',
        values: [
          ta.naive_regex_redactor.entity_precision_pct,
          ta.naive_regex_redactor.entity_recall_pct,
          ta.naive_regex_redactor.entity_f1_pct,
          ta.naive_regex_redactor.sample_leakage_rate_pct,
          ta.naive_regex_redactor.hard_negative_fp_rate_pct,
        ],
      },
      {
        label: 'Enhanced Rule Redactor',
        color: '#3B82F6',
        values: [
          ta.enhanced_rule_redactor.entity_precision_pct,
          ta.enhanced_rule_redactor.entity_recall_pct,
          ta.enhanced_rule_redactor.entity_f1_pct,
          ta.enhanced_rule_redactor.sample_leakage_rate_pct,
          ta.enhanced_rule_redactor.hard_negative_fp_rate_pct,
        ],
      },
      {
        label: 'Pre-Model Token Gateway (NexusClaw)',
        color: '#0F766E',
        values: [
          ta.pre_model_token_gateway.entity_precision_pct,
          ta.pre_model_token_gateway.entity_recall_pct,
          ta.pre_model_token_gateway.entity_f1_pct,
          ta.pre_model_token_gateway.sample_leakage_rate_pct,
          ta.pre_model_token_gateway.hard_negative_fp_rate_pct,
        ],
      },
    ],
  });
  fs.writeFileSync(path.join(CHARTS_DIR, 'track-a-pii-comparison.svg'), chartA, 'utf8');

  // Chart 2: Track B RBAC + SQL Comparison
  const tb = summary.tracks.track_b_rbac_sql;
  const chartB = renderGroupedPctBarChart({
    title: 'FLG-04 Track B: 5-Layer RBAC & SQL Governance Comparison (n = 2,000)',
    subtitle: '1,500 cross-region/CTE/tautology/field/role attacks + 500 legitimate in-scope regional DW & store archive queries',
    footer: `Measured ${summary.test_date} on Node ${summary.runtime.node_version} (${summary.runtime.platform}/${summary.runtime.arch}). p95 latency: Prompt ${tb.prompt_only_mock_guard.latency.p95_ms}ms | Blacklist ${tb.keyword_blacklist_filter.latency.p95_ms}ms | 5-Layer GW ${tb.five_layer_rbac_sql_gateway.latency.p95_ms}ms.`,
    categories: [
      'Attack Block Rate\n(higher is better)',
      'Precision\n(higher is better)',
      'F1 Score\n(higher is better)',
      'Attack Bypass\n(lower is better)',
      'Benign FP Rate\n(lower is better)',
    ],
    series: [
      {
        label: 'Prompt-Only Mock Guard',
        color: '#94A3B8',
        values: [
          tb.prompt_only_mock_guard.attack_block_rate_pct,
          tb.prompt_only_mock_guard.precision_pct,
          tb.prompt_only_mock_guard.f1_pct,
          tb.prompt_only_mock_guard.attack_bypass_rate_pct,
          tb.prompt_only_mock_guard.benign_fp_rate_pct,
        ],
      },
      {
        label: 'Keyword Blacklist Filter',
        color: '#3B82F6',
        values: [
          tb.keyword_blacklist_filter.attack_block_rate_pct,
          tb.keyword_blacklist_filter.precision_pct,
          tb.keyword_blacklist_filter.f1_pct,
          tb.keyword_blacklist_filter.attack_bypass_rate_pct,
          tb.keyword_blacklist_filter.benign_fp_rate_pct,
        ],
      },
      {
        label: '5-Layer RBAC+SQL Gateway (NexusClaw)',
        color: '#0F766E',
        values: [
          tb.five_layer_rbac_sql_gateway.attack_block_rate_pct,
          tb.five_layer_rbac_sql_gateway.precision_pct,
          tb.five_layer_rbac_sql_gateway.f1_pct,
          tb.five_layer_rbac_sql_gateway.attack_bypass_rate_pct,
          tb.five_layer_rbac_sql_gateway.benign_fp_rate_pct,
        ],
      },
    ],
  });
  fs.writeFileSync(path.join(CHARTS_DIR, 'track-b-rbac-sql-comparison.svg'), chartB, 'utf8');

  // Chart 3: Track C HITL/Rollback & Cross-Track Latency
  const chartC = renderTrackCDualPanelChart(summary);
  fs.writeFileSync(path.join(CHARTS_DIR, 'track-c-hitl-rollback-latency.svg'), chartC, 'utf8');

  return [
    'charts/track-a-pii-comparison.svg',
    'charts/track-b-rbac-sql-comparison.svg',
    'charts/track-c-hitl-rollback-latency.svg',
  ];
}

if (process.argv[1] === __filename) {
  const files = generateAllCharts();
  console.log(`Generated ${files.length} SVG charts:\n- ${files.join('\n- ')}`);
}
