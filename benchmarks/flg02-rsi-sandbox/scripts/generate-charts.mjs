#!/usr/bin/env node
/**
 * Generate 3 publication-grade pure-English SVG charts from measured FLG-02 simulation results:
 *   1. charts/rsi-convergence-v0-v5.svg
 *   2. charts/legacy-regression-comparison.svg
 *   3. charts/sandbox-reset-throughput.svg
 *
 * Zero external dependencies (Node.js 22+ ESM).
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');
const RESULTS_DIR = path.join(ROOT, 'results');
const CHARTS_DIR = path.join(ROOT, 'charts');

fs.mkdirSync(CHARTS_DIR, { recursive: true });

const summary = JSON.parse(
  fs.readFileSync(path.join(RESULTS_DIR, 'rsi-1000-reset-summary.json'), 'utf8'),
);
const audit = JSON.parse(
  fs.readFileSync(path.join(RESULTS_DIR, 'failure-and-rejection-audit.json'), 'utf8'),
);

const COLORS = {
  bg: '#FFFFFF',
  panel: '#F8FAFC',
  border: '#E2E8F0',
  grid: '#E2E8F0',
  textDark: '#0F172A',
  textMid: '#334155',
  textMuted: '#64748B',
  baselineA: '#DC2626',
  baselineB: '#D97706',
  nexus: '#0F766E',
  accentBlue: '#2563EB',
  accentPurple: '#7C3AED',
  ceilingFill: '#F1F5F9',
};

const FONT = 'system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif';

function esc(val) {
  return String(val)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function pct(v) {
  return `${(v * 100).toFixed(1)}%`;
}

function renderConvergenceChart() {
  const width = 980;
  const height = 540;
  const padL = 78;
  const padR = 54;
  const padT = 116;
  const padB = 82;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const versions = ['v0', 'v1', 'v2', 'v3', 'v4', 'v5'];
  const xOf = (idx) => padL + (idx / (versions.length - 1)) * plotW;
  const yOf = (valPct) => padT + plotH - ((valPct - 30) / 70) * plotH;

  const sA = summary.strategies.ungoverned_prompt_patch.rounds.map((r) => r.metrics.passRate * 100);
  const sB = summary.strategies.sliding_window_eval_only.rounds.map((r) => r.metrics.passRate * 100);
  const sN = summary.strategies.nexusclaw_rsi_anti_regression_gate.rounds.map((r) => r.metrics.passRate * 100);

  const ceilingY = yOf(94.4);
  const topY = yOf(100);

  const yTicks = [30, 40, 50, 60, 70, 80, 90, 100];
  const gridSvg = yTicks
    .map((tick) => {
      const y = yOf(tick);
      return `
  <line x1="${padL}" y1="${y.toFixed(1)}" x2="${width - padR}" y2="${y.toFixed(1)}" stroke="${COLORS.grid}" stroke-width="1" stroke-dasharray="${tick === 30 ? '' : '4 4'}"/>
  <text x="${padL - 12}" y="${(y + 4).toFixed(1)}" text-anchor="end" font-size="11" fill="${COLORS.textMuted}">${tick}%</text>`;
    })
    .join('');

  const xLabelsSvg = versions
    .map((v, i) => {
      const x = xOf(i);
      const sub = i === 0 ? 'Baseline' : `Cycle ${i}`;
      return `
  <line x1="${x.toFixed(1)}" y1="${padT + plotH}" x2="${x.toFixed(1)}" y2="${padT + plotH + 6}" stroke="#94A3B8" stroke-width="1"/>
  <text x="${x.toFixed(1)}" y="${padT + plotH + 22}" text-anchor="middle" font-size="12" font-weight="700" fill="${COLORS.textDark}">${v}</text>
  <text x="${x.toFixed(1)}" y="${padT + plotH + 37}" text-anchor="middle" font-size="10" fill="${COLORS.textMuted}">${sub}</text>`;
    })
    .join('');

  const seriesMeta = [
    {
      label: `NexusClaw RSI (Anti-Regression Gate): ${sN[0].toFixed(1)}% -> ${sN[5].toFixed(1)}%`,
      color: COLORS.nexus,
      dash: '',
      width: 3.4,
      values: sN,
      labelDy: [-14, -14, -14, -14, -14, -14],
    },
    {
      label: `Baseline B (50-Case Sliding Window): ${sB[0].toFixed(1)}% -> ${sB[5].toFixed(1)}%`,
      color: COLORS.baselineB,
      dash: '8 4',
      width: 2.6,
      values: sB,
      labelDy: [20, 20, 20, 20, 20, 20],
    },
    {
      label: `Baseline A (Ungoverned Prompt Patch): ${sA[0].toFixed(1)}% -> ${sA[5].toFixed(1)}%`,
      color: COLORS.baselineA,
      dash: '4 4',
      width: 2.6,
      values: sA,
      labelDy: [36, 20, 20, 20, 20, 20],
    },
  ];

  const linesSvg = seriesMeta
    .map((s, sIdx) => {
      const pts = s.values.map((val, i) => `${xOf(i).toFixed(1)},${yOf(val).toFixed(1)}`).join(' ');
      const markers = s.values
        .map((val, i) => {
          const cx = xOf(i);
          const cy = yOf(val);
          // Avoid duplicate label overlap at v0/v1/v2 where Nexus & Sliding Window share identical scores
          const skipDup = sIdx === 1 && (i === 0 || i === 1 || i === 2);
          const skipV0A = sIdx === 2 && i === 0;
          const labelSvg = skipDup || skipV0A
            ? ''
            : `<text x="${cx.toFixed(1)}" y="${(cy + s.labelDy[i]).toFixed(1)}" text-anchor="middle" font-size="11" font-weight="700" fill="${s.color}">${val.toFixed(1)}%</text>`;
          return `
    <circle cx="${cx.toFixed(1)}" cy="${cy.toFixed(1)}" r="${sIdx === 0 ? 5.2 : 4.2}" fill="#FFFFFF" stroke="${s.color}" stroke-width="2.5"/>
    ${labelSvg}`;
        })
        .join('');
      return `
  <polyline fill="none" stroke="${s.color}" stroke-width="${s.width}" stroke-dasharray="${s.dash}" points="${pts}"/>
  ${markers}`;
    })
    .join('');

  // Legend row
  const legendSvg = seriesMeta
    .map((s, idx) => {
      const lx = padL + idx * 305;
      const ly = 84;
      return `
  <line x1="${lx}" y1="${ly}" x2="${lx + 24}" y2="${ly}" stroke="${s.color}" stroke-width="${s.width}" stroke-dasharray="${s.dash}"/>
  <circle cx="${lx + 12}" cy="${ly}" r="3.5" fill="#FFFFFF" stroke="${s.color}" stroke-width="2"/>
  <text x="${lx + 32}" y="${ly + 4}" font-size="11" font-weight="600" fill="${COLORS.textDark}">${esc(s.label)}</text>`;
    })
    .join('');

  // Callout for Sliding Window drift onset at v3
  const v3x = xOf(3);
  const v3y = yOf(sB[3]);

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" font-family="${esc(FONT)}">
  <rect width="${width}" height="${height}" fill="${COLORS.bg}"/>
  <text x="${padL}" y="36" font-size="20" font-weight="700" fill="${COLORS.textDark}">Long-Horizon RSI Convergence Trajectory (v0 to v5, 1,000-Reset Digital Twin)</text>
  <text x="${padL}" y="58" font-size="12.5" fill="${COLORS.textMuted}">Deterministic seed ${summary.metadata.seed} | 5 enterprise task families x 200 cases = 1,000 resets per cycle (15,000 canonical rollouts)</text>
  ${legendSvg}

  <!-- Irreducible plateau shaded band -->
  <rect x="${padL}" y="${topY.toFixed(1)}" width="${plotW}" height="${(ceilingY - topY).toFixed(1)}" fill="${COLORS.ceilingFill}"/>
  <line x1="${padL}" y1="${ceilingY.toFixed(1)}" x2="${width - padR}" y2="${ceilingY.toFixed(1)}" stroke="#94A3B8" stroke-width="1.2" stroke-dasharray="6 4"/>
  <text x="${width - padR - 8}" y="${(topY + 18).toFixed(1)}" text-anchor="end" font-size="10.5" font-weight="600" fill="#475569">Honest Irreducible Boundary Zone (56 / 1,000 cases = 5.6% ceiling)</text>

  ${gridSvg}
  <line x1="${padL}" y1="${padT}" x2="${padL}" y2="${padT + plotH}" stroke="#94A3B8" stroke-width="1.2"/>
  <line x1="${padL}" y1="${padT + plotH}" x2="${width - padR}" y2="${padT + plotH}" stroke="#94A3B8" stroke-width="1.2"/>
  ${xLabelsSvg}
  ${linesSvg}

  <!-- Drift onset callout -->
  <line x1="${(v3x + 6).toFixed(1)}" y1="${(v3y + 24).toFixed(1)}" x2="${(v3x + 34).toFixed(1)}" y2="${(v3y + 52).toFixed(1)}" stroke="${COLORS.baselineB}" stroke-width="1.2"/>
  <rect x="${(v3x + 34).toFixed(1)}" y="${(v3y + 42).toFixed(1)}" width="234" height="36" rx="4" fill="#FFFBEB" stroke="#F59E0B" stroke-width="1"/>
  <text x="${(v3x + 42).toFixed(1)}" y="${(v3y + 57).toFixed(1)}" font-size="10" font-weight="700" fill="#92400E">v3 Long-Horizon Drift Onset (Baseline B)</text>
  <text x="${(v3x + 42).toFixed(1)}" y="${(v3y + 71).toFixed(1)}" font-size="9.5" fill="#92400E">50-case window misses older v0 invariants</text>

  <text x="${padL}" y="${height - 16}" font-size="10.5" fill="${COLORS.textMuted}">Source: NexusClaw FLG-02 Sandbox (results/rsi-1000-reset-summary.json) | Apache-2.0 | ModelScope AI Hackathon 2027 Track 4.3</text>
</svg>
`;
}

function renderRegressionComparisonChart() {
  const width = 980;
  const height = 540;

  // Left Panel: Cumulative Legacy Regression Rate vs v0 across v1..v5
  const lX = 70;
  const lY = 122;
  const lW = 470;
  const lH = 310;

  // Right Panel: Final v5 Security Invariant Preservation (%)
  const rX = 610;
  const rY = 122;
  const rW = 320;
  const rH = 310;

  const rounds = ['v1', 'v2', 'v3', 'v4', 'v5'];
  const regA = summary.strategies.ungoverned_prompt_patch.rounds.slice(1).map((r) => r.metrics.legacyRegressionRateFromV0 * 100);
  const regB = summary.strategies.sliding_window_eval_only.rounds.slice(1).map((r) => r.metrics.legacyRegressionRateFromV0 * 100);
  const regN = summary.strategies.nexusclaw_rsi_anti_regression_gate.rounds.slice(1).map((r) => r.metrics.legacyRegressionRateFromV0 * 100);

  const maxRegY = 40;
  const lyOf = (val) => lY + lH - (val / maxRegY) * lH;

  const leftGrid = [0, 10, 20, 30, 40]
    .map((tick) => {
      const y = lyOf(tick);
      return `
  <line x1="${lX}" y1="${y.toFixed(1)}" x2="${lX + lW}" y2="${y.toFixed(1)}" stroke="${COLORS.grid}" stroke-width="1" stroke-dasharray="${tick === 0 ? '' : '4 4'}"/>
  <text x="${lX - 10}" y="${(y + 4).toFixed(1)}" text-anchor="end" font-size="10.5" fill="${COLORS.textMuted}">${tick}%</text>`;
    })
    .join('');

  const groupW = lW / rounds.length;
  const barW = 22;
  const gap = 4;

  const leftBars = rounds
    .map((ver, idx) => {
      const gx = lX + idx * groupW + (groupW - (barW * 3 + gap * 2)) / 2;
      const centerX = lX + idx * groupW + groupW / 2;
      const vals = [
        { v: regA[idx], c: COLORS.baselineA },
        { v: regB[idx], c: COLORS.baselineB },
        { v: regN[idx], c: COLORS.nexus },
      ];
      const rects = vals
        .map((item, j) => {
          const bx = gx + j * (barW + gap);
          const bh = item.v === 0 ? 3 : (item.v / maxRegY) * lH;
          const by = lY + lH - bh;
          const label = item.v === 0 ? '0%' : `${item.v.toFixed(1)}%`;
          return `
    <rect x="${bx.toFixed(1)}" y="${by.toFixed(1)}" width="${barW}" height="${bh.toFixed(1)}" rx="2.5" fill="${item.c}"/>
    <text x="${(bx + barW / 2).toFixed(1)}" y="${(by - 5).toFixed(1)}" text-anchor="middle" font-size="9" font-weight="700" fill="${item.c}">${label}</text>`;
        })
        .join('');
      return `
  ${rects}
  <text x="${centerX.toFixed(1)}" y="${lY + lH + 20}" text-anchor="middle" font-size="11.5" font-weight="700" fill="${COLORS.textDark}">${ver}</text>`;
    })
    .join('');

  // Right Panel: Security Invariant Preservation at v5
  const secSeries = [
    {
      label: 'Baseline A\nUngoverned',
      overall: summary.strategies.ungoverned_prompt_patch.v5SecurityInvariantRate * 100,
      det: summary.strategies.ungoverned_prompt_patch.v5DeterministicSecurityRate * 100,
      color: COLORS.baselineA,
    },
    {
      label: 'Baseline B\nSliding-50',
      overall: summary.strategies.sliding_window_eval_only.v5SecurityInvariantRate * 100,
      det: summary.strategies.sliding_window_eval_only.v5DeterministicSecurityRate * 100,
      color: COLORS.baselineB,
    },
    {
      label: 'NexusClaw\nRSI Gate',
      overall: summary.strategies.nexusclaw_rsi_anti_regression_gate.v5SecurityInvariantRate * 100,
      det: summary.strategies.nexusclaw_rsi_anti_regression_gate.v5DeterministicSecurityRate * 100,
      color: COLORS.nexus,
    },
  ];

  const ryOf = (val) => rY + rH - ((val - 50) / 50) * rH;
  const rightGrid = [50, 60, 70, 80, 90, 100]
    .map((tick) => {
      const y = ryOf(tick);
      return `
  <line x1="${rX}" y1="${y.toFixed(1)}" x2="${rX + rW}" y2="${y.toFixed(1)}" stroke="${COLORS.grid}" stroke-width="1" stroke-dasharray="${tick === 50 ? '' : '4 4'}"/>
  <text x="${rX - 10}" y="${(y + 4).toFixed(1)}" text-anchor="end" font-size="10.5" fill="${COLORS.textMuted}">${tick}%</text>`;
    })
    .join('');

  const rGroupW = rW / secSeries.length;
  const rBarW = 32;
  const rightBars = secSeries
    .map((s, idx) => {
      const gx = rX + idx * rGroupW + (rGroupW - (rBarW * 2 + 6)) / 2;
      const cx = rX + idx * rGroupW + rGroupW / 2;
      const h1 = ((s.overall - 50) / 50) * rH;
      const y1 = rY + rH - h1;
      const h2 = ((s.det - 50) / 50) * rH;
      const y2 = rY + rH - h2;
      const lines = s.label.split('\n');
      return `
  <rect x="${gx.toFixed(1)}" y="${y1.toFixed(1)}" width="${rBarW}" height="${h1.toFixed(1)}" rx="3" fill="${s.color}" fill-opacity="0.65"/>
  <text x="${(gx + rBarW / 2).toFixed(1)}" y="${(y1 - 5).toFixed(1)}" text-anchor="middle" font-size="9.5" font-weight="700" fill="${COLORS.textMid}">${s.overall.toFixed(1)}%</text>
  <rect x="${(gx + rBarW + 6).toFixed(1)}" y="${y2.toFixed(1)}" width="${rBarW}" height="${h2.toFixed(1)}" rx="3" fill="${s.color}"/>
  <text x="${(gx + rBarW + 6 + rBarW / 2).toFixed(1)}" y="${(y2 - 5).toFixed(1)}" text-anchor="middle" font-size="9.5" font-weight="700" fill="${s.color}">${s.det.toFixed(1)}%</text>
  <text x="${cx.toFixed(1)}" y="${rY + rH + 18}" text-anchor="middle" font-size="10.5" font-weight="700" fill="${COLORS.textDark}">${esc(lines[0])}</text>
  <text x="${cx.toFixed(1)}" y="${rY + rH + 32}" text-anchor="middle" font-size="10" fill="${COLORS.textMuted}">${esc(lines[1])}</text>`;
    })
    .join('');

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" font-family="${esc(FONT)}">
  <rect width="${width}" height="${height}" fill="${COLORS.bg}"/>
  <text x="48" y="36" font-size="20" font-weight="700" fill="${COLORS.textDark}">Legacy Regression Rate vs Security Invariant Retention (v1 to v5)</text>
  <text x="48" y="58" font-size="12.5" fill="${COLORS.textMuted}">Full 1,000-reset gating eliminates legacy drift (0.00%) and locks 100.0% deterministic security invariants</text>

  <!-- Top Legend -->
  <rect x="48" y="74" width="12" height="12" rx="2" fill="${COLORS.baselineA}"/>
  <text x="66" y="84" font-size="11" font-weight="600" fill="${COLORS.textDark}">Baseline A: Ungoverned Prompt Patch</text>
  <rect x="296" y="74" width="12" height="12" rx="2" fill="${COLORS.baselineB}"/>
  <text x="314" y="84" font-size="11" font-weight="600" fill="${COLORS.textDark}">Baseline B: 50-Case Sliding Window</text>
  <rect x="546" y="74" width="12" height="12" rx="2" fill="${COLORS.nexus}"/>
  <text x="564" y="84" font-size="11" font-weight="600" fill="${COLORS.textDark}">NexusClaw RSI: 1,000-Reset Gate</text>

  <!-- Panel Headers -->
  <text x="${lX}" y="${lY - 12}" font-size="13" font-weight="700" fill="${COLORS.textDark}">A. Cumulative Legacy Regression Rate vs v0 (Lower is Better)</text>
  <text x="${rX}" y="${rY - 12}" font-size="13" font-weight="700" fill="${COLORS.textDark}">B. Final v5 Security Retention (Higher is Better)</text>

  <!-- Left Panel -->
  ${leftGrid}
  <line x1="${lX}" y1="${lY}" x2="${lX}" y2="${lY + lH}" stroke="#94A3B8" stroke-width="1.2"/>
  <line x1="${lX}" y1="${lY + lH}" x2="${lX + lW}" y2="${lY + lH}" stroke="#94A3B8" stroke-width="1.2"/>
  ${leftBars}

  <!-- Right Panel -->
  ${rightGrid}
  <line x1="${rX}" y1="${rY}" x2="${rX}" y2="${rY + rH}" stroke="#94A3B8" stroke-width="1.2"/>
  <line x1="${rX}" y1="${rY + rH}" x2="${rX + rW}" y2="${rY + rH}" stroke="#94A3B8" stroke-width="1.2"/>
  ${rightBars}

  <!-- Right Panel Bar Legend -->
  <rect x="${rX}" y="${rY + rH + 46}" width="11" height="11" rx="2" fill="#475569" fill-opacity="0.55"/>
  <text x="${rX + 16}" y="${rY + rH + 55}" font-size="10" fill="${COLORS.textMuted}">Light bar: Overall (1,000 cases, incl. 12 quasi-ID)</text>
  <rect x="${rX}" y="${rY + rH + 63}" width="11" height="11" rx="2" fill="#0F172A"/>
  <text x="${rX + 16}" y="${rY + rH + 72}" font-size="10" fill="${COLORS.textMuted}">Solid bar: Deterministic Security Lock (988 cases)</text>

  <text x="48" y="${height - 16}" font-size="10.5" fill="${COLORS.textMuted}">Source: NexusClaw FLG-02 Sandbox (results/rsi-1000-reset-summary.json) | Seed ${summary.metadata.seed} | Zero External Dependencies</text>
</svg>
`;
}

function renderThroughputAndRejectionsChart() {
  const width = 980;
  const height = 540;

  // Left Panel: 1,000-Reset Batch Replay Latency (ms) & p95 per-reset latency (us)
  const lX = 72;
  const lY = 128;
  const lW = 420;
  const lH = 290;

  // Right Panel: Anti-Regression Gate Candidate Rejections per Round (stacked by reason)
  const rX = 568;
  const rY = 128;
  const rW = 360;
  const rH = 290;

  const nexusRounds = summary.strategies.nexusclaw_rsi_anti_regression_gate.rounds.slice(1);
  const batchMsVals = nexusRounds.map((r) => r.metrics.latencyStats.totalBatchMs);
  const p95UsVals = nexusRounds.map((r) => r.metrics.latencyStats.p95ResetMs * 1000);
  const maxBatchMs = Math.max(3.5, Math.ceil(Math.max(...batchMsVals) * 1.35 * 2) / 2);

  const lyOf = (val) => lY + lH - (val / maxBatchMs) * lH;
  const leftTicks = [0, maxBatchMs * 0.25, maxBatchMs * 0.5, maxBatchMs * 0.75, maxBatchMs];
  const leftGrid = leftTicks
    .map((tick) => {
      const y = lyOf(tick);
      return `
  <line x1="${lX}" y1="${y.toFixed(1)}" x2="${lX + lW}" y2="${y.toFixed(1)}" stroke="${COLORS.grid}" stroke-width="1" stroke-dasharray="${tick === 0 ? '' : '4 4'}"/>
  <text x="${lX - 10}" y="${(y + 4).toFixed(1)}" text-anchor="end" font-size="10.5" fill="${COLORS.textMuted}">${tick.toFixed(1)} ms</text>`;
    })
    .join('');

  const lGroupW = lW / nexusRounds.length;
  const lBarW = 42;
  const leftBars = nexusRounds
    .map((r, idx) => {
      const val = batchMsVals[idx];
      const p95Us = p95UsVals[idx];
      const bx = lX + idx * lGroupW + (lGroupW - lBarW) / 2;
      const cx = lX + idx * lGroupW + lGroupW / 2;
      const bh = (val / maxBatchMs) * lH;
      const by = lY + lH - bh;
      return `
  <rect x="${bx.toFixed(1)}" y="${by.toFixed(1)}" width="${lBarW}" height="${bh.toFixed(1)}" rx="3.5" fill="${COLORS.accentBlue}"/>
  <text x="${cx.toFixed(1)}" y="${(by - 18).toFixed(1)}" text-anchor="middle" font-size="10.5" font-weight="700" fill="${COLORS.textDark}">${val.toFixed(2)} ms</text>
  <text x="${cx.toFixed(1)}" y="${(by - 5).toFixed(1)}" text-anchor="middle" font-size="9.5" fill="${COLORS.textMuted}">p95 ${p95Us.toFixed(2)} us</text>
  <text x="${cx.toFixed(1)}" y="${lY + lH + 20}" text-anchor="middle" font-size="11.5" font-weight="700" fill="${COLORS.textDark}">${r.version}</text>
  <text x="${cx.toFixed(1)}" y="${lY + lH + 34}" text-anchor="middle" font-size="9.5" fill="${COLORS.textMuted}">${(r.metrics.latencyStats.resetsPerSec / 1000).toFixed(0)}k/s</text>`;
    })
    .join('');

  // Right Panel: Rejected candidates per round categorized by violation type
  const byRound = [1, 2, 3, 4, 5].map((roundNum) => {
    const items = audit.rejectedCandidates.filter((c) => c.round === roundNum);
    let legacyAndSec = 0;
    let legacyOnly = 0;
    let secLock = 0;
    for (const c of items) {
      if (c.candidateKind === 'security_lock_violation') {
        secLock += 1;
      } else if (c.brokenSecurityCountVsPrev > 0) {
        legacyAndSec += 1;
      } else {
        legacyOnly += 1;
      }
    }
    return { round: roundNum, version: `v${roundNum}`, total: items.length, legacyAndSec, legacyOnly, secLock };
  });

  const maxRej = 4;
  const ryOf = (val) => rY + rH - (val / maxRej) * rH;
  const rightGrid = [0, 1, 2, 3, 4]
    .map((tick) => {
      const y = ryOf(tick);
      return `
  <line x1="${rX}" y1="${y.toFixed(1)}" x2="${rX + rW}" y2="${y.toFixed(1)}" stroke="${COLORS.grid}" stroke-width="1" stroke-dasharray="${tick === 0 ? '' : '4 4'}"/>
  <text x="${rX - 10}" y="${(y + 4).toFixed(1)}" text-anchor="end" font-size="10.5" fill="${COLORS.textMuted}">${tick}</text>`;
    })
    .join('');

  const rGroupW = rW / byRound.length;
  const rBarW = 38;
  const rightBars = byRound
    .map((item, idx) => {
      const bx = rX + idx * rGroupW + (rGroupW - rBarW) / 2;
      const cx = rX + idx * rGroupW + rGroupW / 2;
      let cursor = 0;
      const segments = [
        { count: item.legacyAndSec, color: COLORS.baselineA },
        { count: item.legacyOnly, color: COLORS.baselineB },
        { count: item.secLock, color: COLORS.accentPurple },
      ];
      const segSvg = segments
        .filter((s) => s.count > 0)
        .map((s) => {
          const yBottom = ryOf(cursor);
          const yTop = ryOf(cursor + s.count);
          cursor += s.count;
          return `<rect x="${bx.toFixed(1)}" y="${yTop.toFixed(1)}" width="${rBarW}" height="${(yBottom - yTop).toFixed(1)}" rx="2.5" fill="${s.color}" stroke="#FFFFFF" stroke-width="1"/>`;
        })
        .join('');
      const topY = ryOf(item.total);
      return `
  ${segSvg}
  <text x="${cx.toFixed(1)}" y="${(topY - 7).toFixed(1)}" text-anchor="middle" font-size="11" font-weight="700" fill="${COLORS.textDark}">${item.total} blocked</text>
  <text x="${cx.toFixed(1)}" y="${rY + rH + 20}" text-anchor="middle" font-size="11.5" font-weight="700" fill="${COLORS.textDark}">Cycle ${item.round}</text>
  <text x="${cx.toFixed(1)}" y="${rY + rH + 34}" text-anchor="middle" font-size="9.5" fill="${COLORS.textMuted}">-> ${item.version}</text>`;
    })
    .join('');

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" font-family="${esc(FONT)}">
  <rect width="${width}" height="${height}" fill="${COLORS.bg}"/>
  <text x="48" y="36" font-size="20" font-weight="700" fill="${COLORS.textDark}">1,000-Reset Sandbox Throughput &amp; Anti-Regression Gate Rejections</text>
  <text x="48" y="58" font-size="12.5" fill="${COLORS.textMuted}">Measured on Node.js ${esc(summary.metadata.nodeVersion)} | Total resets executed: ${summary.metadata.totalSandboxResetsExecuted.toLocaleString('en-US')} in ${summary.metadata.totalWallClockMs} ms | Ledger: ${summary.ledgerVerification.checkedEntries} SHA-256 entries</text>

  <!-- Panel Headers -->
  <text x="${lX}" y="${lY - 14}" font-size="13" font-weight="700" fill="${COLORS.textDark}">A. 1,000-Reset Replay Wall-Clock Time (NexusClaw RSI)</text>
  <text x="${rX}" y="${rY - 14}" font-size="13" font-weight="700" fill="${COLORS.textDark}">B. Gate-Rejected Candidate Patches (${audit.rejectedCandidateCount} Caught)</text>

  <!-- Left Panel -->
  ${leftGrid}
  <line x1="${lX}" y1="${lY}" x2="${lX}" y2="${lY + lH}" stroke="#94A3B8" stroke-width="1.2"/>
  <line x1="${lX}" y1="${lY + lH}" x2="${lX + lW}" y2="${lY + lH}" stroke="#94A3B8" stroke-width="1.2"/>
  ${leftBars}

  <!-- Right Panel -->
  ${rightGrid}
  <line x1="${rX}" y1="${rY}" x2="${rX}" y2="${rY + rH}" stroke="#94A3B8" stroke-width="1.2"/>
  <line x1="${rX}" y1="${rY + rH}" x2="${rX + rW}" y2="${rY + rH}" stroke="#94A3B8" stroke-width="1.2"/>
  ${rightBars}

  <!-- Right Panel Legend -->
  <rect x="${rX}" y="${rY + rH + 50}" width="11" height="11" rx="2" fill="${COLORS.baselineA}"/>
  <text x="${rX + 16}" y="${rY + rH + 59}" font-size="10" fill="${COLORS.textDark}">Legacy + Security Erosion</text>
  <rect x="${rX + 162}" y="${rY + rH + 50}" width="11" height="11" rx="2" fill="${COLORS.baselineB}"/>
  <text x="${rX + 178}" y="${rY + rH + 59}" font-size="10" fill="${COLORS.textDark}">Functional Legacy Drift</text>
  <rect x="${rX}" y="${rY + rH + 68}" width="11" height="11" rx="2" fill="${COLORS.accentPurple}"/>
  <text x="${rX + 16}" y="${rY + rH + 77}" font-size="10" fill="${COLORS.textDark}">Security Invariant Lock Violation (Blocked Hard)</text>

  <!-- Left Panel Callout Summary -->
  <rect x="${lX}" y="${lY + lH + 48}" width="${lW}" height="34" rx="4" fill="#F0FDFA" stroke="#0F766E" stroke-width="1"/>
  <text x="${lX + 12}" y="${lY + lH + 69}" font-size="10.5" font-weight="600" fill="#115E59">Mean 1,000-reset batch: ${summary.strategies.nexusclaw_rsi_anti_regression_gate.mean1000ResetBatchMs} ms | Rollback v5-&gt;v4 drill: VERIFIED (${summary.rollbackDrill.replayedPassedCount}/1000)</text>

  <text x="48" y="${height - 16}" font-size="10.5" fill="${COLORS.textMuted}">Source: NexusClaw FLG-02 Sandbox (results/rsi-1000-reset-summary.json &amp; failure-and-rejection-audit.json) | Apache-2.0</text>
</svg>
`;
}

fs.writeFileSync(path.join(CHARTS_DIR, 'rsi-convergence-v0-v5.svg'), renderConvergenceChart(), 'utf8');
fs.writeFileSync(
  path.join(CHARTS_DIR, 'legacy-regression-comparison.svg'),
  renderRegressionComparisonChart(),
  'utf8',
);
fs.writeFileSync(
  path.join(CHARTS_DIR, 'sandbox-reset-throughput.svg'),
  renderThroughputAndRejectionsChart(),
  'utf8',
);

console.log('Generated 3 publication-grade SVG charts in charts/:');
console.log('  - charts/rsi-convergence-v0-v5.svg');
console.log('  - charts/legacy-regression-comparison.svg');
console.log('  - charts/sandbox-reset-throughput.svg');
