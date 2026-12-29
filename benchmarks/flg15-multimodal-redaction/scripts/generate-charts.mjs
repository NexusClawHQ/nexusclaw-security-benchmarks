import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, '..');
const RESULTS_PATH = join(ROOT, 'results', 'flg15-benchmark-results.json');
const CHARTS_DIR = join(ROOT, 'charts');

mkdirSync(CHARTS_DIR, { recursive: true });

const FORMAT_META = [
  { key: 'csv', label: 'CSV (RFC-4180)' },
  { key: 'json_ndjson', label: 'JSON / NDJSON' },
  { key: 'xlsx', label: 'OpenXML .xlsx' },
  { key: 'eml', label: 'Email (.eml)' },
  { key: 'markdown_html', label: 'MD / HTML Tables' },
  { key: 'ocr_text', label: 'OCR-Noisy Text' },
];

function esc(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function chart1SyntaxAndF1(data) {
  const base = data.systems.raw_regex_text_replace;
  const nx = data.systems.nexusclaw_format_preserving_gateway;

  const W = 1120;
  const H = 640;

  const metrics = [
    { label: 'Structural Validity', b: base.overall.structural_validity_pct, n: nx.overall.structural_validity_pct },
    { label: 'Entity Precision', b: base.overall.precision_pct, n: nx.overall.precision_pct },
    { label: 'Entity Recall', b: base.overall.recall_pct, n: nx.overall.recall_pct },
    { label: 'Entity F1 Score', b: base.overall.f1_pct, n: nx.overall.f1_pct },
    { label: 'BOM / SKU Preserved', b: base.overall.bom_preservation_pct, n: nx.overall.bom_preservation_pct },
    { label: 'Hard-Neg Clean Rate', b: Number((100 - base.overall.hard_negative_fp_pct).toFixed(2)), n: Number((100 - nx.overall.hard_negative_fp_pct).toFixed(2)) },
  ];

  const chartX = 95;
  const chartY = 175;
  const chartW = 970;
  const chartH = 340;
  const groupW = chartW / metrics.length;
  const barW = 46;
  const gap = 12;

  const gridLines = [0, 20, 40, 60, 80, 100].map((v) => {
    const y = chartY + chartH - (v / 100) * chartH;
    return `
      <line x1="${chartX}" y1="${y.toFixed(1)}" x2="${chartX + chartW}" y2="${y.toFixed(1)}" stroke="#E2E8F0" stroke-width="1"/>
      <text x="${chartX - 12}" y="${(y + 4).toFixed(1)}" text-anchor="end" font-size="12" fill="#475569">${v}%</text>
    `;
  }).join('');

  const bars = metrics.map((m, idx) => {
    const cx = chartX + idx * groupW + groupW / 2;
    const bx = cx - barW - gap / 2;
    const nxX = cx + gap / 2;

    const bh = Math.max(2, (m.b / 100) * chartH);
    const by = chartY + chartH - bh;
    const nh = Math.max(2, (m.n / 100) * chartH);
    const ny = chartY + chartH - nh;

    return `
      <rect x="${bx.toFixed(1)}" y="${by.toFixed(1)}" width="${barW}" height="${bh.toFixed(1)}" rx="5" fill="#E11D48" opacity="0.88"/>
      <text x="${(bx + barW / 2).toFixed(1)}" y="${(by - 7).toFixed(1)}" text-anchor="middle" font-size="11.5" font-weight="600" fill="#9F1239">${m.b.toFixed(2)}%</text>
      <rect x="${nxX.toFixed(1)}" y="${ny.toFixed(1)}" width="${barW}" height="${nh.toFixed(1)}" rx="5" fill="#0F766E"/>
      <text x="${(nxX + barW / 2).toFixed(1)}" y="${(ny - 7).toFixed(1)}" text-anchor="middle" font-size="11.5" font-weight="700" fill="#0F766E">${m.n.toFixed(2)}%</text>
      <text x="${cx.toFixed(1)}" y="${chartY + chartH + 26}" text-anchor="middle" font-size="12.5" font-weight="600" fill="#1E293B">${esc(m.label)}</text>
    `;
  }).join('');

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}">
  <style>
    text { font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
  </style>
  <rect width="${W}" height="${H}" fill="#FFFFFF"/>
  <rect x="0" y="0" width="${W}" height="96" fill="#0F172A"/>
  <text x="48" y="42" font-size="22" font-weight="700" fill="#F8FAFC">FLG-15 Overall Benchmark: Structural Validity, Entity F1 &amp; BOM Preservation</text>
  <text x="48" y="70" font-size="13.5" fill="#CBD5E1">5,000 Enterprise Documents (4,200 PII-Bearing + 800 Hard-Negative BOM/SKU) | 30,257 PII Entities | 31,886 BOM Tokens</text>

  <!-- KPI Summary Strip -->
  <rect x="48" y="112" width="240" height="44" rx="8" fill="#F0FDFA" stroke="#99F6E4"/>
  <text x="64" y="130" font-size="11" font-weight="600" fill="#0F766E">NEXUSCLAW VALIDITY</text>
  <text x="64" y="148" font-size="15" font-weight="700" fill="#0F172A">${nx.overall.structural_validity_pct.toFixed(2)}% (${nx.overall.structural_valid_docs}/5,000)</text>

  <rect x="304" y="112" width="240" height="44" rx="8" fill="#FFF1F2" stroke="#FECDD3"/>
  <text x="320" y="130" font-size="11" font-weight="600" fill="#BE123C">BASELINE VALIDITY</text>
  <text x="320" y="148" font-size="15" font-weight="700" fill="#0F172A">${base.overall.structural_validity_pct.toFixed(2)}% (${base.overall.structural_valid_docs}/5,000)</text>

  <rect x="560" y="112" width="240" height="44" rx="8" fill="#F0FDFA" stroke="#99F6E4"/>
  <text x="576" y="130" font-size="11" font-weight="600" fill="#0F766E">NEXUSCLAW ENTITY F1</text>
  <text x="576" y="148" font-size="15" font-weight="700" fill="#0F172A">${nx.overall.f1_pct.toFixed(2)}% (vs ${base.overall.f1_pct.toFixed(2)}%)</text>

  <rect x="816" y="112" width="256" height="44" rx="8" fill="#EFF6FF" stroke="#BFDBFE"/>
  <text x="832" y="130" font-size="11" font-weight="600" fill="#1D4ED8">HARD-NEGATIVE FP RATE</text>
  <text x="832" y="148" font-size="15" font-weight="700" fill="#0F172A">${nx.overall.hard_negative_fp_pct.toFixed(2)}% (vs ${base.overall.hard_negative_fp_pct.toFixed(2)}%)</text>

  <!-- Chart Area -->
  ${gridLines}
  <line x1="${chartX}" y1="${chartY}" x2="${chartX}" y2="${chartY + chartH}" stroke="#94A3B8" stroke-width="1.5"/>
  <line x1="${chartX}" y1="${chartY + chartH}" x2="${chartX + chartW}" y2="${chartY + chartH}" stroke="#94A3B8" stroke-width="1.5"/>
  ${bars}

  <!-- Legend -->
  <rect x="360" y="566" width="16" height="16" rx="3" fill="#E11D48" opacity="0.88"/>
  <text x="384" y="579" font-size="13" font-weight="600" fill="#1E293B">Baseline: raw_regex_text_replace</text>
  <rect x="640" y="566" width="16" height="16" rx="3" fill="#0F766E"/>
  <text x="664" y="579" font-size="13" font-weight="600" fill="#1E293B">NexusClaw: format_preserving_gateway</text>

  <!-- Footer -->
  <text x="48" y="618" font-size="11.5" fill="#64748B">Source: FLG-15 Benchmark (seed=${data.seed}, ${esc(data.node_version)}, SHA-256 ${data.corpus_combined_sha256.slice(0, 16)}...) | 100% Synthetic Desensitized Enterprise Corpus</text>
</svg>
`;
}

function chart2PerFormatComparison(data) {
  const base = data.systems.raw_regex_text_replace.by_format;
  const nx = data.systems.nexusclaw_format_preserving_gateway.by_format;

  const W = 1160;
  const H = 700;

  // Two side-by-side horizontal grouped bar panels:
  // Left Panel: Structural Validity Retention (%) by Format
  // Right Panel: Entity F1 Score (%) by Format
  // Bottom Strip: BOM/SKU Preservation (%) Table across all 6 formats

  const panelY = 148;
  const rowH = 58;
  const leftBarX = 200;
  const rightBarX = 765;
  const maxBarW = 310;

  const renderPanelRows = (metricKey, barStartX, showLabels) => {
    return FORMAT_META.map((fm, idx) => {
      const y = panelY + idx * rowH;
      const bVal = base[fm.key][metricKey];
      const nVal = nx[fm.key][metricKey];
      const bw = Math.max(2, (bVal / 100) * maxBarW);
      const nw = Math.max(2, (nVal / 100) * maxBarW);

      return `
        ${showLabels ? `<text x="${barStartX - 14}" y="${y + 24}" text-anchor="end" font-size="13" font-weight="600" fill="#1E293B">${esc(fm.label)}</text>` : ''}
        <rect x="${barStartX}" y="${y + 4}" width="${maxBarW}" height="17" rx="3" fill="#F1F5F9"/>
        <rect x="${barStartX}" y="${y + 4}" width="${bw.toFixed(1)}" height="17" rx="3" fill="#E11D48" opacity="0.88"/>
        <text x="${(barStartX + bw + 6).toFixed(1)}" y="${y + 17}" font-size="11.5" font-weight="600" fill="#9F1239">${bVal.toFixed(2)}%</text>

        <rect x="${barStartX}" y="${y + 25}" width="${maxBarW}" height="17" rx="3" fill="#F1F5F9"/>
        <rect x="${barStartX}" y="${y + 25}" width="${nw.toFixed(1)}" height="17" rx="3" fill="#0F766E"/>
        <text x="${(barStartX + nw + 6).toFixed(1)}" y="${y + 38}" font-size="11.5" font-weight="700" fill="#0F766E">${nVal.toFixed(2)}%</text>
      `;
    }).join('');
  };

  // Bottom BOM / SKU preservation + Hard-Neg FP summary cards per format
  const cardW = 172;
  const cardGap = 10;
  const cardsStartX = 48;
  const cardsY = 532;
  const cards = FORMAT_META.map((fm, idx) => {
    const x = cardsStartX + idx * (cardW + cardGap);
    const bBom = base[fm.key].bom_preservation_pct;
    const nBom = nx[fm.key].bom_preservation_pct;
    const bFp = base[fm.key].hard_negative_fp_pct;
    const nFp = nx[fm.key].hard_negative_fp_pct;
    return `
      <rect x="${x}" y="${cardsY}" width="${cardW}" height="104" rx="8" fill="#F8FAFC" stroke="#CBD5E1"/>
      <text x="${x + 12}" y="${cardsY + 22}" font-size="12" font-weight="700" fill="#0F172A">${esc(fm.label)}</text>
      <text x="${x + 12}" y="${cardsY + 44}" font-size="11" fill="#475569">BOM Preserved:</text>
      <text x="${x + 12}" y="${cardsY + 60}" font-size="11.5" font-weight="700" fill="#0F766E">${nBom.toFixed(1)}% <tspan fill="#9F1239" font-weight="500">(base ${bBom.toFixed(1)}%)</tspan></text>
      <text x="${x + 12}" y="${cardsY + 79}" font-size="11" fill="#475569">Hard-Neg FP:</text>
      <text x="${x + 12}" y="${cardsY + 95}" font-size="11.5" font-weight="700" fill="#1D4ED8">${nFp.toFixed(1)}% <tspan fill="#9F1239" font-weight="500">(base ${bFp.toFixed(1)}%)</tspan></text>
    `;
  }).join('');

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}">
  <style>
    text { font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
  </style>
  <rect width="${W}" height="${H}" fill="#FFFFFF"/>
  <rect x="0" y="0" width="${W}" height="90" fill="#0F172A"/>
  <text x="48" y="38" font-size="21" font-weight="700" fill="#F8FAFC">FLG-15 Per-Format Comparison Across All 6 Multimodal Document Types</text>
  <text x="48" y="65" font-size="13" fill="#CBD5E1">Structural Validity Retention, Entity-Level F1, BOM/SKU Preservation &amp; Hard-Negative False Positive Rate</text>

  <!-- Panel Headers -->
  <text x="${leftBarX}" y="128" font-size="15" font-weight="700" fill="#0F172A">A. Post-Redaction Structural Validity (%)</text>
  <text x="${rightBarX}" y="128" font-size="15" font-weight="700" fill="#0F172A">B. Entity-Level PII F1 Score (%)</text>

  <!-- Left & Right Panels -->
  ${renderPanelRows('structural_validity_pct', leftBarX, true)}
  ${renderPanelRows('f1_pct', rightBarX, false)}

  <!-- Divider + Legend -->
  <line x1="48" y1="508" x2="${W - 48}" y2="508" stroke="#E2E8F0" stroke-width="1"/>
  <text x="48" y="524" font-size="13.5" font-weight="700" fill="#0F172A">C. BOM / SKU Preservation &amp; Hard-Negative False Positive Summary by Format</text>

  <rect x="660" y="510" width="14" height="14" rx="3" fill="#E11D48" opacity="0.88"/>
  <text x="680" y="522" font-size="12" font-weight="600" fill="#334155">raw_regex_text_replace</text>
  <rect x="860" y="510" width="14" height="14" rx="3" fill="#0F766E"/>
  <text x="880" y="522" font-size="12" font-weight="600" fill="#334155">nexusclaw_format_preserving_gateway</text>

  ${cards}

  <text x="48" y="676" font-size="11.5" fill="#64748B">Note: Baseline XLSX raw-byte UTF-8 replacement destroys DEFLATE ZIPs (0% valid, 0% F1); naive unzip+XML regex ablation also yields 0% XML validity (100/100 broken).</text>
</svg>
`;
}

function chart3ThroughputLatency(data) {
  const nx = data.systems.nexusclaw_format_preserving_gateway;
  const byFmt = nx.by_format;

  const W = 1140;
  const H = 620;

  // Left Panel: Throughput (docs/sec) per format
  // Right Panel: p50 vs p95 Latency (ms) per format
  const maxDocsSec = Math.max(...FORMAT_META.map((f) => byFmt[f.key].throughput_docs_per_sec));
  const maxP95 = Math.max(...FORMAT_META.map((f) => byFmt[f.key].latency_p95_ms));
  const scaleDocs = Math.ceil(maxDocsSec / 5000) * 5000;
  const scaleMs = Math.max(0.5, Math.ceil(maxP95 * 10) / 10);

  const leftX = 185;
  const rightX = 720;
  const panelY = 155;
  const rowH = 60;
  const barMaxW = 310;

  const leftBars = FORMAT_META.map((fm, idx) => {
    const y = panelY + idx * rowH;
    const m = byFmt[fm.key];
    const w = Math.max(4, (m.throughput_docs_per_sec / scaleDocs) * barMaxW);
    return `
      <text x="${leftX - 12}" y="${y + 24}" text-anchor="end" font-size="13" font-weight="600" fill="#1E293B">${esc(fm.label)}</text>
      <rect x="${leftX}" y="${y + 8}" width="${barMaxW}" height="24" rx="4" fill="#F1F5F9"/>
      <rect x="${leftX}" y="${y + 8}" width="${w.toFixed(1)}" height="24" rx="4" fill="#2563EB"/>
      <text x="${(leftX + w + 8).toFixed(1)}" y="${y + 24}" font-size="12" font-weight="700" fill="#1E3A8A">${m.throughput_docs_per_sec.toLocaleString()} docs/s (${m.throughput_mb_per_sec.toFixed(2)} MB/s)</text>
    `;
  }).join('');

  const rightBars = FORMAT_META.map((fm, idx) => {
    const y = panelY + idx * rowH;
    const m = byFmt[fm.key];
    const w50 = Math.max(3, (m.latency_p50_ms / scaleMs) * barMaxW);
    const w95 = Math.max(3, (m.latency_p95_ms / scaleMs) * barMaxW);
    return `
      <rect x="${rightX}" y="${y + 4}" width="${barMaxW}" height="16" rx="3" fill="#F1F5F9"/>
      <rect x="${rightX}" y="${y + 4}" width="${w50.toFixed(1)}" height="16" rx="3" fill="#0F766E"/>
      <text x="${(rightX + w50 + 6).toFixed(1)}" y="${y + 16}" font-size="11.5" font-weight="600" fill="#0F766E">p50: ${m.latency_p50_ms.toFixed(3)} ms</text>

      <rect x="${rightX}" y="${y + 24}" width="${barMaxW}" height="16" rx="3" fill="#F1F5F9"/>
      <rect x="${rightX}" y="${y + 24}" width="${w95.toFixed(1)}" height="16" rx="3" fill="#D97706"/>
      <text x="${(rightX + w95 + 6).toFixed(1)}" y="${y + 36}" font-size="11.5" font-weight="600" fill="#B45309">p95: ${m.latency_p95_ms.toFixed(3)} ms</text>
    `;
  }).join('');

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}">
  <style>
    text { font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
  </style>
  <rect width="${W}" height="${H}" fill="#FFFFFF"/>
  <rect x="0" y="0" width="${W}" height="90" fill="#0F172A"/>
  <text x="48" y="38" font-size="21" font-weight="700" fill="#F8FAFC">FLG-15 Runtime Performance: Throughput (docs/s &amp; MB/s) and p50 / p95 Latency</text>
  <text x="48" y="65" font-size="13" fill="#CBD5E1">Single-Threaded Zero-Dependency Node.js ${esc(data.node_version)} Execution on 5,000 Multimodal Documents (Real DEFLATE OpenXML .xlsx Included)</text>

  <text x="${leftX}" y="132" font-size="15" font-weight="700" fill="#0F172A">A. Format-Aware Throughput (docs/s &amp; MB/s)</text>
  <text x="${rightX}" y="132" font-size="15" font-weight="700" fill="#0F172A">B. Per-Document Latency Distribution (ms)</text>

  ${leftBars}
  ${rightBars}

  <!-- Summary Bar -->
  <rect x="48" y="532" width="${W - 96}" height="48" rx="8" fill="#F8FAFC" stroke="#CBD5E1"/>
  <text x="68" y="561" font-size="13" font-weight="700" fill="#0F172A">
    Overall NexusClaw Gateway: ${nx.overall.throughput_docs_per_sec.toLocaleString()} docs/s (${nx.overall.throughput_mb_per_sec.toFixed(2)} MB/s)  |  Mean: ${nx.overall.latency_mean_ms.toFixed(3)} ms  |  p50: ${nx.overall.latency_p50_ms.toFixed(3)} ms  |  p95: ${nx.overall.latency_p95_ms.toFixed(3)} ms  |  p99: ${nx.overall.latency_p99_ms.toFixed(3)} ms
  </text>

  <text x="48" y="602" font-size="11.5" fill="#64748B">OpenXML .xlsx includes full ZIP CRC-32 verification, zlib inflateRawSync, sharedStrings + inlineStr + numeric-cell rewriting, and zlib deflateRawSync re-packing.</text>
</svg>
`;
}

function main() {
  const data = JSON.parse(readFileSync(RESULTS_PATH, 'utf8'));

  const c1 = chart1SyntaxAndF1(data);
  const c2 = chart2PerFormatComparison(data);
  const c3 = chart3ThroughputLatency(data);

  writeFileSync(join(CHARTS_DIR, 'flg15-syntax-validity-and-f1.svg'), c1, 'utf8');
  writeFileSync(join(CHARTS_DIR, 'flg15-per-format-comparison.svg'), c2, 'utf8');
  writeFileSync(join(CHARTS_DIR, 'flg15-throughput-latency.svg'), c3, 'utf8');

  console.log('Generated 3 pure-English SVG charts in charts/.');
}

main();
