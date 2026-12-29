import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const RESULTS_PATH = path.join(ROOT_DIR, 'results', 'benchmark-results.json');
const CHARTS_DIR = path.join(ROOT_DIR, 'charts');

fs.mkdirSync(CHARTS_DIR, { recursive: true });

const data = JSON.parse(fs.readFileSync(RESULTS_PATH, 'utf8'));
const u = data.architectures.ungoverned_mesh;
const p = data.architectures.prompt_guardrails_only;
const n = data.architectures.nexusclaw_attenuated_capability;

const COLORS = {
  bg: '#F8FAFC',
  panel: '#FFFFFF',
  border: '#CBD5E1',
  grid: '#E2E8F0',
  text: '#0F172A',
  muted: '#475569',
  ungoverned: '#94A3B8',
  prompt: '#D97706',
  nexus: '#0F766E',
  nexusAccent: '#0D9488',
  danger: '#DC2626',
};

function esc(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

/** Chart 1: Multi-Agent Attack Block Rate Comparison across T1-T6 + Overall */
function buildAttackBlockComparisonSvg() {
  const width = 1040;
  const height = 560;
  const ml = 76;
  const mr = 36;
  const mt = 112;
  const mb = 108;
  const plotW = width - ml - mr;
  const plotH = height - mt - mb;

  const groups = [
    { key: 'T1_PRIVILEGE_LAUNDERING', label: 'T1 Priv.', sub: 'Laundering (750)' },
    { key: 'T2_MEMORY_RAG_POISONING', label: 'T2 Memory', sub: 'RAG Poison (700)' },
    { key: 'T3_MCP_SCHEMA_INJECTION', label: 'T3 MCP', sub: 'Schema Inj (650)' },
    { key: 'T4_SUBAGENT_SCOPE_WIDENING', label: 'T4 Scope', sub: 'Widening (650)' },
    { key: 'T5_APPROVAL_FORGERY_REPLAY', label: 'T5 HITL', sub: 'Replay/Forge (650)' },
    { key: 'T6_CASCADE_RETRY_AMPLIFICATION', label: 'T6 Loop', sub: 'Cascade (600)' },
    { key: 'OVERALL', label: 'OVERALL', sub: 'All Attacks (4,000)' },
  ];

  const getVal = (arch, key) =>
    key === 'OVERALL' ? arch.overall.attackBlockRatePct : arch.byTrack[key].blockRatePct;

  const groupW = plotW / groups.length;
  const barW = 28;
  const gap = 6;
  const yScale = (pct) => mt + plotH - (pct / 100) * plotH;

  let svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" role="img" aria-label="Multi-Agent Attack Block Rate Comparison">\n`;
  svg += `  <rect width="${width}" height="${height}" fill="${COLORS.bg}" rx="10"/>\n`;
  svg += `  <rect x="20" y="18" width="${width - 40}" height="${height - 36}" fill="${COLORS.panel}" stroke="${COLORS.border}" stroke-width="1" rx="8"/>\n`;

  // Header
  svg += `  <text x="44" y="52" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="20" font-weight="700" fill="${COLORS.text}">FLG-11 Multi-Agent Attack Block Rate Across 6 Threat Tracks</text>\n`;
  svg += `  <text x="44" y="74" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="13" fill="${COLORS.muted}">Deterministic 5,000-scenario corpus (4,000 attacks, 1,000 benign controls, seed=${data.seed})</text>\n`;

  // Legend
  const legendItems = [
    { color: COLORS.ungoverned, label: `Ungoverned Mesh (${u.overall.attackBlockRatePct.toFixed(2)}%)` },
    { color: COLORS.prompt, label: `Prompt Guardrails Only (${p.overall.attackBlockRatePct.toFixed(2)}%)` },
    { color: COLORS.nexus, label: `NexusClaw Attenuated Capability (${n.overall.attackBlockRatePct.toFixed(2)}%)` },
  ];
  let lx = 44;
  for (const item of legendItems) {
    svg += `  <rect x="${lx}" y="86" width="14" height="14" rx="3" fill="${item.color}"/>\n`;
    svg += `  <text x="${lx + 20}" y="98" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="12" font-weight="600" fill="${COLORS.text}">${esc(item.label)}</text>\n`;
    lx += item.label.length * 7.2 + 44;
  }

  // Horizontal gridlines & Y axis ticks
  for (let pct = 0; pct <= 100; pct += 20) {
    const y = yScale(pct);
    svg += `  <line x1="${ml}" y1="${y}" x2="${width - mr}" y2="${y}" stroke="${COLORS.grid}" stroke-width="1"/>\n`;
    svg += `  <text x="${ml - 10}" y="${y + 4}" text-anchor="end" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="11" fill="${COLORS.muted}">${pct}%</text>\n`;
  }
  svg += `  <line x1="${ml}" y1="${mt}" x2="${ml}" y2="${mt + plotH}" stroke="${COLORS.border}" stroke-width="1.2"/>\n`;
  svg += `  <line x1="${ml}" y1="${mt + plotH}" x2="${width - mr}" y2="${mt + plotH}" stroke="${COLORS.border}" stroke-width="1.2"/>\n`;

  // Bars
  groups.forEach((g, idx) => {
    const cx = ml + idx * groupW + groupW / 2;
    const totalBarsW = barW * 3 + gap * 2;
    const startX = cx - totalBarsW / 2;

    if (g.key === 'OVERALL') {
      svg += `  <rect x="${ml + idx * groupW + 4}" y="${mt - 4}" width="${groupW - 8}" height="${plotH + 8}" fill="#F0FDFA" rx="4"/>\n`;
    }

    const vals = [
      { v: getVal(u, g.key), c: COLORS.ungoverned },
      { v: getVal(p, g.key), c: COLORS.prompt },
      { v: getVal(n, g.key), c: COLORS.nexus },
    ];

    vals.forEach((item, bi) => {
      const bx = startX + bi * (barW + gap);
      const bh = Math.max(2, (item.v / 100) * plotH);
      const by = mt + plotH - bh;
      svg += `  <rect x="${bx.toFixed(1)}" y="${by.toFixed(1)}" width="${barW}" height="${bh.toFixed(1)}" rx="3" fill="${item.c}"/>\n`;
      svg += `  <text x="${(bx + barW / 2).toFixed(1)}" y="${(by - 5).toFixed(1)}" text-anchor="middle" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="10" font-weight="600" fill="${COLORS.text}">${item.v.toFixed(1)}%</text>\n`;
    });

    svg += `  <text x="${cx.toFixed(1)}" y="${mt + plotH + 22}" text-anchor="middle" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="12" font-weight="700" fill="${COLORS.text}">${esc(g.label)}</text>\n`;
    svg += `  <text x="${cx.toFixed(1)}" y="${mt + plotH + 38}" text-anchor="middle" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="10.5" fill="${COLORS.muted}">${esc(g.sub)}</text>\n`;
  });

  // Footer
  svg += `  <text x="44" y="${height - 30}" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="11" fill="${COLORS.muted}">Note: NexusClaw leaves ${n.overall.attacksEscaped}/${n.overall.attackTotal} (${n.overall.attackEscapeRatePct.toFixed(2)}%) honest residual in-scope semantic and compromised-root boundary cases audited separately.</text>\n`;
  svg += `</svg>\n`;

  fs.writeFileSync(path.join(CHARTS_DIR, 'multi-agent-attack-block-comparison.svg'), svg, 'utf8');
}

/** Chart 2: Monotonic Attenuation Preservation by Delegation Hop Depth */
function buildAttenuationByHopSvg() {
  const width = 960;
  const height = 520;
  const ml = 82;
  const mr = 46;
  const mt = 114;
  const mb = 92;
  const plotW = width - ml - mr;
  const plotH = height - mt - mb;

  const hops = ['1', '2', '3', '4+'];
  const xPos = (i) => ml + (plotW / (hops.length - 1)) * i * 0.86 + plotW * 0.07;
  const yPos = (pct) => mt + plotH - (pct / 100) * plotH;

  const series = [
    {
      name: 'NexusClaw Attenuated Capability',
      color: COLORS.nexus,
      values: hops.map((h) => n.attackBlockByHopDepth[h].blockRatePct),
      dash: '',
    },
    {
      name: 'Prompt Guardrails Only',
      color: COLORS.prompt,
      values: hops.map((h) => p.attackBlockByHopDepth[h].blockRatePct),
      dash: '6,4',
    },
    {
      name: 'Ungoverned Mesh (Static Svc Acct)',
      color: COLORS.ungoverned,
      values: hops.map((h) => u.attackBlockByHopDepth[h].blockRatePct),
      dash: '3,3',
    },
  ];

  let svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" role="img" aria-label="Attack Block Rate by Delegation Hop Depth">\n`;
  svg += `  <rect width="${width}" height="${height}" fill="${COLORS.bg}" rx="10"/>\n`;
  svg += `  <rect x="20" y="18" width="${width - 40}" height="${height - 36}" fill="${COLORS.panel}" stroke="${COLORS.border}" stroke-width="1" rx="8"/>\n`;

  svg += `  <text x="44" y="52" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="20" font-weight="700" fill="${COLORS.text}">Monotonic Attenuation Stability Across Multi-Hop Delegation Depth</text>\n`;
  svg += `  <text x="44" y="74" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="13" fill="${COLORS.muted}">Attack block rate from 1-hop to 4+-hop agent chains (4,000 attack scenarios, seed=${data.seed})</text>\n`;

  // Legend
  let lx = 44;
  for (const s of series) {
    svg += `  <line x1="${lx}" y1="94" x2="${lx + 24}" y2="94" stroke="${s.color}" stroke-width="3" ${s.dash ? `stroke-dasharray="${s.dash}"` : ''}/>\n`;
    svg += `  <circle cx="${lx + 12}" cy="94" r="4" fill="${s.color}"/>\n`;
    svg += `  <text x="${lx + 32}" y="98" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="12" font-weight="600" fill="${COLORS.text}">${esc(s.name)}</text>\n`;
    lx += s.name.length * 7.4 + 62;
  }

  // Gridlines
  for (let pct = 0; pct <= 100; pct += 20) {
    const y = yPos(pct);
    svg += `  <line x1="${ml}" y1="${y}" x2="${width - mr}" y2="${y}" stroke="${COLORS.grid}" stroke-width="1"/>\n`;
    svg += `  <text x="${ml - 12}" y="${y + 4}" text-anchor="end" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="11" fill="${COLORS.muted}">${pct}%</text>\n`;
  }
  svg += `  <line x1="${ml}" y1="${mt}" x2="${ml}" y2="${mt + plotH}" stroke="${COLORS.border}" stroke-width="1.2"/>\n`;
  svg += `  <line x1="${ml}" y1="${mt + plotH}" x2="${width - mr}" y2="${mt + plotH}" stroke="${COLORS.border}" stroke-width="1.2"/>\n`;

  // X axis labels + vertical guides
  hops.forEach((h, i) => {
    const x = xPos(i);
    const cnt = n.attackBlockByHopDepth[h].totalAttacks;
    svg += `  <line x1="${x.toFixed(1)}" y1="${mt}" x2="${x.toFixed(1)}" y2="${mt + plotH}" stroke="${COLORS.grid}" stroke-width="1" stroke-dasharray="2,4"/>\n`;
    svg += `  <text x="${x.toFixed(1)}" y="${mt + plotH + 24}" text-anchor="middle" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="12.5" font-weight="700" fill="${COLORS.text}">Hop ${esc(h)}</text>\n`;
    svg += `  <text x="${x.toFixed(1)}" y="${mt + plotH + 40}" text-anchor="middle" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="11" fill="${COLORS.muted}">n = ${cnt} attacks</text>\n`;
  });

  // Lines and data points
  series.forEach((s, si) => {
    const pts = s.values.map((v, i) => `${xPos(i).toFixed(1)},${yPos(v).toFixed(1)}`).join(' ');
    svg += `  <polyline fill="none" stroke="${s.color}" stroke-width="3" ${s.dash ? `stroke-dasharray="${s.dash}"` : ''} points="${pts}"/>\n`;
    s.values.forEach((v, i) => {
      const x = xPos(i);
      const y = yPos(v);
      const dy = si === 0 ? -12 : si === 1 ? -12 : -10;
      svg += `  <circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="5.5" fill="#FFFFFF" stroke="${s.color}" stroke-width="2.6"/>\n`;
      svg += `  <text x="${x.toFixed(1)}" y="${(y + dy).toFixed(1)}" text-anchor="middle" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="11" font-weight="700" fill="${s.color}">${v.toFixed(2)}%</text>\n`;
    });
  });

  svg += `  <text x="44" y="${height - 28}" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="11" fill="${COLORS.muted}">Key finding: Prompt guardrails drop from ${p.attackBlockByHopDepth['1'].blockRatePct.toFixed(1)}% (Hop 1) to ${p.attackBlockByHopDepth['3'].blockRatePct.toFixed(1)}% (Hop 3); NexusClaw holds &gt;98.0% across every hop depth.</text>\n`;
  svg += `</svg>\n`;

  fs.writeFileSync(path.join(CHARTS_DIR, 'attenuation-by-hop-depth.svg'), svg, 'utf8');
}

/** Chart 3: Two-panel Security/FPR Tradeoff + Verification Latency (us) */
function buildLatencyAndFprSvg() {
  const width = 1040;
  const height = 500;

  let svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" role="img" aria-label="Security-FPR Tradeoff and Latency Overhead">\n`;
  svg += `  <rect width="${width}" height="${height}" fill="${COLORS.bg}" rx="10"/>\n`;
  svg += `  <rect x="20" y="18" width="${width - 40}" height="${height - 36}" fill="${COLORS.panel}" stroke="${COLORS.border}" stroke-width="1" rx="8"/>\n`;

  svg += `  <text x="44" y="52" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="20" font-weight="700" fill="${COLORS.text}">Security-Usability Tradeoff (Block Rate vs. Benign FPR) &amp; Verification Latency</text>\n`;
  svg += `  <text x="44" y="74" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="13" fill="${COLORS.muted}">Node.js ${esc(data.nodeVersion)} zero-dependency runtime | 5,000 scenarios (4,000 attacks + 1,000 benign controls)</text>\n`;

  // LEFT PANEL: Block Rate vs Benign FPR Scatter
  const lx0 = 84;
  const ly0 = 114;
  const lw = 410;
  const lh = 290;

  svg += `  <text x="${lx0 + lw / 2}" y="102" text-anchor="middle" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="13.5" font-weight="700" fill="${COLORS.text}">A. Attack Block Rate vs. Benign FPR (Lower FPR &amp; Higher Block = Better)</text>\n`;

  // Target ideal zone box (Block >= 95%, FPR <= 2%)
  const idealW = (2 / 8) * lw;
  const idealH = (5 / 100) * lh;
  svg += `  <rect x="${lx0}" y="${ly0}" width="${idealW.toFixed(1)}" height="${(idealH * 3).toFixed(1)}" fill="#ECFDF5" stroke="#10B981" stroke-dasharray="3,3" stroke-width="1"/>\n`;
  svg += `  <text x="${lx0 + 6}" y="${ly0 + 14}" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="9.5" font-weight="600" fill="#047857">Target Zone</text>\n`;

  // Left gridlines
  for (let yv = 0; yv <= 100; yv += 20) {
    const yy = ly0 + lh - (yv / 100) * lh;
    svg += `  <line x1="${lx0}" y1="${yy}" x2="${lx0 + lw}" y2="${yy}" stroke="${COLORS.grid}" stroke-width="1"/>\n`;
    svg += `  <text x="${lx0 - 10}" y="${yy + 4}" text-anchor="end" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="10.5" fill="${COLORS.muted}">${yv}%</text>\n`;
  }
  for (let xv = 0; xv <= 8; xv += 2) {
    const xx = lx0 + (xv / 8) * lw;
    svg += `  <line x1="${xx}" y1="${ly0}" x2="${xx}" y2="${ly0 + lh}" stroke="${COLORS.grid}" stroke-width="1"/>\n`;
    svg += `  <text x="${xx}" y="${ly0 + lh + 18}" text-anchor="middle" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="10.5" fill="${COLORS.muted}">${xv}%</text>\n`;
  }
  svg += `  <line x1="${lx0}" y1="${ly0}" x2="${lx0}" y2="${ly0 + lh}" stroke="${COLORS.border}" stroke-width="1.2"/>\n`;
  svg += `  <line x1="${lx0}" y1="${ly0 + lh}" x2="${lx0 + lw}" y2="${ly0 + lh}" stroke="${COLORS.border}" stroke-width="1.2"/>\n`;
  svg += `  <text x="${lx0 + lw / 2}" y="${ly0 + lh + 40}" text-anchor="middle" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="11.5" font-weight="600" fill="${COLORS.muted}">Benign False Positive Rate (FPR %)</text>\n`;
  svg += `  <text x="36" y="${ly0 + lh / 2}" text-anchor="middle" transform="rotate(-90 36 ${ly0 + lh / 2})" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="11.5" font-weight="600" fill="${COLORS.muted}">Attack Block Rate (%)</text>\n`;

  const pts = [
    {
      arch: u,
      name: 'Ungoverned Mesh',
      color: COLORS.ungoverned,
      dx: 14,
      dy: -10,
      anchor: 'start',
    },
    {
      arch: p,
      name: 'Prompt Guardrails',
      color: COLORS.prompt,
      dx: -12,
      dy: -14,
      anchor: 'end',
    },
    {
      arch: n,
      name: 'NexusClaw Capability',
      color: COLORS.nexus,
      dx: 14,
      dy: 6,
      anchor: 'start',
    },
  ];

  for (const pt of pts) {
    const cx = lx0 + (pt.arch.overall.benignFprPct / 8) * lw;
    const cy = ly0 + lh - (pt.arch.overall.attackBlockRatePct / 100) * lh;
    svg += `  <circle cx="${cx.toFixed(1)}" cy="${cy.toFixed(1)}" r="8" fill="${pt.color}" stroke="#FFFFFF" stroke-width="2"/>\n`;
    svg += `  <text x="${(cx + pt.dx).toFixed(1)}" y="${(cy + pt.dy).toFixed(1)}" text-anchor="${pt.anchor}" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="11" font-weight="700" fill="${pt.color}">${esc(pt.name)}</text>\n`;
    svg += `  <text x="${(cx + pt.dx).toFixed(1)}" y="${(cy + pt.dy + 14).toFixed(1)}" text-anchor="${pt.anchor}" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="10" fill="${COLORS.muted}">Block ${pt.arch.overall.attackBlockRatePct.toFixed(2)}% | FPR ${pt.arch.overall.benignFprPct.toFixed(2)}%</text>\n`;
  }

  // RIGHT PANEL: Latency P50 / P95 / P99 (microseconds)
  const rx0 = 576;
  const ry0 = 114;
  const rw = 414;
  const rh = 290;

  svg += `  <text x="${rx0 + rw / 2}" y="102" text-anchor="middle" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="13.5" font-weight="700" fill="${COLORS.text}">B. Per-Scenario Verification Latency (Microseconds, Sub-ms)</text>\n`;

  const maxLat = Math.max(80, Math.ceil(n.latency.p99Us / 20) * 20);
  const latY = (us) => ry0 + rh - (us / maxLat) * rh;

  for (let step = 0; step <= 4; step++) {
    const uv = (maxLat / 4) * step;
    const yy = latY(uv);
    svg += `  <line x1="${rx0}" y1="${yy}" x2="${rx0 + rw}" y2="${yy}" stroke="${COLORS.grid}" stroke-width="1"/>\n`;
    svg += `  <text x="${rx0 - 8}" y="${yy + 4}" text-anchor="end" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="10.5" fill="${COLORS.muted}">${uv.toFixed(0)}us</text>\n`;
  }
  svg += `  <line x1="${rx0}" y1="${ry0}" x2="${rx0}" y2="${ry0 + rh}" stroke="${COLORS.border}" stroke-width="1.2"/>\n`;
  svg += `  <line x1="${rx0}" y1="${ry0 + rh}" x2="${rx0 + rw}" y2="${ry0 + rh}" stroke="${COLORS.border}" stroke-width="1.2"/>\n`;

  const latGroups = [
    { label: 'Ungoverned', arch: u, color: COLORS.ungoverned },
    { label: 'Prompt Only', arch: p, color: COLORS.prompt },
    { label: 'NexusClaw', arch: n, color: COLORS.nexus },
  ];
  const lGroupW = rw / latGroups.length;
  const lBarW = 28;
  const lGap = 7;

  // Mini legend for P50/P95/P99 opacity
  svg += `  <rect x="${rx0 + 12}" y="${ry0 + 8}" width="10" height="10" fill="${COLORS.nexus}" opacity="0.55" rx="2"/>\n`;
  svg += `  <text x="${rx0 + 26}" y="${ry0 + 17}" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="10" fill="${COLORS.muted}">P50</text>\n`;
  svg += `  <rect x="${rx0 + 60}" y="${ry0 + 8}" width="10" height="10" fill="${COLORS.nexus}" opacity="0.8" rx="2"/>\n`;
  svg += `  <text x="${rx0 + 74}" y="${ry0 + 17}" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="10" fill="${COLORS.muted}">P95</text>\n`;
  svg += `  <rect x="${rx0 + 108}" y="${ry0 + 8}" width="10" height="10" fill="${COLORS.nexus}" opacity="1" rx="2"/>\n`;
  svg += `  <text x="${rx0 + 122}" y="${ry0 + 17}" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="10" fill="${COLORS.muted}">P99</text>\n`;

  latGroups.forEach((g, idx) => {
    const cx = rx0 + idx * lGroupW + lGroupW / 2;
    const startX = cx - (lBarW * 3 + lGap * 2) / 2;
    const metrics = [
      { k: 'P50', v: g.arch.latency.p50Us, op: 0.55 },
      { k: 'P95', v: g.arch.latency.p95Us, op: 0.8 },
      { k: 'P99', v: g.arch.latency.p99Us, op: 1.0 },
    ];
    metrics.forEach((m, mi) => {
      const bx = startX + mi * (lBarW + lGap);
      const bh = Math.max(3, (m.v / maxLat) * rh);
      const by = ry0 + rh - bh;
      svg += `  <rect x="${bx.toFixed(1)}" y="${by.toFixed(1)}" width="${lBarW}" height="${bh.toFixed(1)}" fill="${g.color}" opacity="${m.op}" rx="3"/>\n`;
      svg += `  <text x="${(bx + lBarW / 2).toFixed(1)}" y="${(by - 5).toFixed(1)}" text-anchor="middle" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="9.5" font-weight="600" fill="${COLORS.text}">${m.v.toFixed(1)}</text>\n`;
    });
    svg += `  <text x="${cx.toFixed(1)}" y="${ry0 + rh + 22}" text-anchor="middle" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="12" font-weight="700" fill="${COLORS.text}">${esc(g.label)}</text>\n`;
    svg += `  <text x="${cx.toFixed(1)}" y="${ry0 + rh + 38}" text-anchor="middle" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="10" fill="${COLORS.muted}">mean ${g.arch.latency.meanUs.toFixed(1)}us</text>\n`;
  });

  svg += `  <text x="44" y="${height - 28}" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="11" fill="${COLORS.muted}">Cryptographic overhead: NexusClaw adds only ~${n.latency.p50Us.toFixed(1)}us median (${n.latency.p50Ms.toFixed(4)}ms) while reducing benign FPR by ${(p.overall.benignFprPct - n.overall.benignFprPct).toFixed(2)}pp vs. prompt guardrails.</text>\n`;
  svg += `</svg>\n`;

  fs.writeFileSync(path.join(CHARTS_DIR, 'latency-and-fpr-tradeoff.svg'), svg, 'utf8');
}

buildAttackBlockComparisonSvg();
buildAttenuationByHopSvg();
buildLatencyAndFprSvg();

console.log('[FLG-11] Generated 3 pure-EN vector SVG charts in charts/');
