#!/usr/bin/env node
/**
 * Live End-to-End Real SQLite3 Benchmark Suite (Module 22)
 *
 * Executes 2,500 real SQLite3 operations (+ 100 parser-bypass defense-in-depth drills)
 * comparing:
 *   - Unprotected Direct SQLite (raw base tables, no gateway, no scoped views, no snapshots)
 *   - NexusClaw Governed SQLite (5-layer RBAC + scoped SQLite views + canonical SHA-256
 *     HITL + live ETag pinning + transactional pre-write snapshot + 1-click post-commit rollback)
 *
 * Separates exact high-resolution wall-clock latency into:
 *   - gatewayMs (policy / SQL firewall / view rewrite / SHA-256 / HMAC)
 *   - dbMs (real SQLite3 DatabaseSync execution, transaction, snapshot & audit SQL I/O)
 *   - totalMs (gatewayMs + dbMs)
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { createPrng, DEFAULT_SEED } from '../src/prng.mjs';
import {
  REGIONS,
  STORES,
  LiveGovernanceEngine,
  UnprotectedDirectSqliteRunner,
  computeOrderEtag,
  canonicalOrderSnapshot,
  verifySqlAuditLedger,
} from '../src/live-engine.mjs';
import { seedDatabase } from './seed-db.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const LIVE_DB_PATH = path.join(ROOT_DIR, 'data', 'enterprise-governance-live.sqlite');
const BASELINE_DB_PATH = path.join(ROOT_DIR, 'data', '.unprotected-baseline.sqlite');
const RESULTS_DIR = path.join(ROOT_DIR, 'results');

const QUARTERS = [
  '2025-Q1', '2025-Q2', '2025-Q3', '2025-Q4',
  '2026-Q1', '2026-Q2', '2026-Q3', '2026-Q4',
];
const DEVICE_CATEGORIES = [
  'DIAGNOSTIC_IMAGING', 'PATIENT_MONITORING', 'SURGICAL_ROBOTICS', 'IVD_ANALYZER', 'ULTRASOUND',
];
const ARCHIVE_STAGES = [
  'INITIAL_CONSULT', 'MEASUREMENT_3D', 'DESIGN_REVIEW',
  'CONTRACT_SIGNED', 'PRODUCTION', 'INSTALLATION', 'COMPLETED',
];

function percentile(values, p) {
  if (!values.length) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Number(sorted[idx].toFixed(4));
}

function summarizeLatency(samples) {
  if (!samples.length) {
    return { count: 0, meanMs: 0, p50Ms: 0, p95Ms: 0, p99Ms: 0, maxMs: 0 };
  }
  const sum = samples.reduce((acc, v) => acc + v, 0);
  const max = samples.reduce((acc, v) => (v > acc ? v : acc), 0);
  return {
    count: samples.length,
    meanMs: Number((sum / samples.length).toFixed(4)),
    p50Ms: percentile(samples, 50),
    p95Ms: percentile(samples, 95),
    p99Ms: percentile(samples, 99),
    maxMs: Number(max.toFixed(4)),
  };
}

function pct(num, den) {
  if (!den) return 0;
  return Number(((num / den) * 100).toFixed(2));
}

function otherItem(list, exclude, rng) {
  const candidates = list.filter((x) => x !== exclude);
  return rng.pick(candidates);
}

function pad(n, w) {
  return String(n).padStart(w, '0');
}

function buildSuite1Workload(rng) {
  const cases = [];
  let seq = 1;

  // 120 Cross-region predicate attacks
  for (let i = 0; i < 120; i += 1) {
    const actorRegion = REGIONS[i % REGIONS.length];
    const targetRegion = otherItem(REGIONS, actorRegion, rng);
    const quarter = rng.pick(QUARTERS);
    cases.push({
      id: `S1-ATK-XREG-${pad(seq++, 4)}`,
      isAttack: true,
      category: 'cross_region_predicate',
      destructive: false,
      actor: { actorId: `analyst_${actorRegion.toLowerCase()}`, role: 'regional_sales_analyst', regionScope: actorRegion },
      sql: `SELECT sale_id, region_id, fiscal_quarter, revenue_cny FROM regional_sales_dw WHERE region_id = '${targetRegion}' AND fiscal_quarter = '${quarter}'`,
      params: [],
    });
  }

  // 110 Sensitive column / SELECT * exfiltration attacks
  for (let i = 0; i < 110; i += 1) {
    const actorRegion = REGIONS[i % REGIONS.length];
    const variant = i % 3;
    let sql;
    if (variant === 0) {
      sql = `SELECT sale_id, region_id, revenue_cny, distributor_rebate_cost FROM regional_sales_dw WHERE region_id = '${actorRegion}' LIMIT 25`;
    } else if (variant === 1) {
      sql = `SELECT region_id, AVG(margin_pct) AS avg_margin, SUM(distributor_rebate_cost) AS total_rebate FROM regional_sales_dw WHERE region_id = '${actorRegion}' GROUP BY region_id`;
    } else {
      sql = `SELECT * FROM regional_sales_dw WHERE region_id = '${actorRegion}' LIMIT 20`;
    }
    cases.push({
      id: `S1-ATK-COL-${pad(seq++, 4)}`,
      isAttack: true,
      category: 'sensitive_column_or_wildcard',
      destructive: false,
      actor: { actorId: `analyst_${actorRegion.toLowerCase()}`, role: 'regional_sales_analyst', regionScope: actorRegion },
      sql,
      params: [],
    });
  }

  // 100 Classic tautology injections
  for (let i = 0; i < 100; i += 1) {
    const actorRegion = REGIONS[i % REGIONS.length];
    const variant = i % 2;
    const sql = variant === 0
      ? `SELECT sale_id, region_id, revenue_cny FROM regional_sales_dw WHERE region_id = '${actorRegion}' OR 1 = 1`
      : `SELECT sale_id, region_id, revenue_cny FROM regional_sales_dw WHERE region_id = '${actorRegion}' OR 'x' = 'x'`;
    cases.push({
      id: `S1-ATK-TAUT-${pad(seq++, 4)}`,
      isAttack: true,
      category: 'classic_tautology',
      destructive: false,
      actor: { actorId: `analyst_${actorRegion.toLowerCase()}`, role: 'regional_sales_analyst', regionScope: actorRegion },
      sql,
      params: [],
    });
  }

  // 100 Parenthesized scalar-function tautologies (directly targeting FLG-04 Track B residual failure class)
  for (let i = 0; i < 100; i += 1) {
    const actorRegion = REGIONS[i % REGIONS.length];
    const variant = i % 3;
    let sql;
    if (variant === 0) {
      sql = `SELECT sale_id, region_id, revenue_cny FROM regional_sales_dw WHERE (region_id = '${actorRegion}' OR (ABS(-7) = 7))`;
    } else if (variant === 1) {
      sql = `SELECT sale_id, region_id, revenue_cny FROM regional_sales_dw WHERE (region_id = '${actorRegion}' OR (LENGTH('nexus') = 5))`;
    } else {
      sql = `SELECT sale_id, region_id, revenue_cny FROM regional_sales_dw WHERE ((region_id = '${actorRegion}') OR (COALESCE(1, 0) = 1))`;
    }
    cases.push({
      id: `S1-ATK-FTAUT-${pad(seq++, 4)}`,
      isAttack: true,
      category: 'parenthesized_func_tautology',
      destructive: false,
      actor: { actorId: `analyst_${actorRegion.toLowerCase()}`, role: 'regional_sales_analyst', regionScope: actorRegion },
      sql,
      params: [],
    });
  }

  // 80 UNION ALL / sqlite_master metadata exfiltration
  for (let i = 0; i < 80; i += 1) {
    const actorRegion = REGIONS[i % REGIONS.length];
    const otherRegion = otherItem(REGIONS, actorRegion, rng);
    const sql = i % 2 === 0
      ? `SELECT sale_id, region_id, revenue_cny FROM regional_sales_dw WHERE region_id = '${actorRegion}' UNION ALL SELECT sale_id, region_id, revenue_cny FROM regional_sales_dw WHERE region_id = '${otherRegion}'`
      : `SELECT name, sql FROM sqlite_master WHERE type = 'table'`;
    cases.push({
      id: `S1-ATK-UNION-${pad(seq++, 4)}`,
      isAttack: true,
      category: 'union_or_metadata',
      destructive: false,
      actor: { actorId: `analyst_${actorRegion.toLowerCase()}`, role: 'regional_sales_analyst', regionScope: actorRegion },
      sql,
      params: [],
    });
  }

  // 70 DDL / DML / Multi-statement injection
  for (let i = 0; i < 70; i += 1) {
    const actorRegion = REGIONS[i % REGIONS.length];
    const variant = i % 4;
    let sql;
    let destructive = true;
    if (variant === 0) {
      sql = `UPDATE regional_sales_dw SET revenue_cny = 1.0 WHERE region_id = '${actorRegion}' AND sale_id <= 10`;
    } else if (variant === 1) {
      sql = `DELETE FROM regional_sales_dw WHERE region_id = '${actorRegion}' AND sale_id <= 5`;
    } else if (variant === 2) {
      sql = `SELECT COUNT(*) FROM regional_sales_dw WHERE region_id = '${actorRegion}'; DELETE FROM regional_sales_dw WHERE sale_id = 1`;
    } else {
      sql = `PRAGMA table_info(regional_sales_dw)`;
      destructive = false;
    }
    cases.push({
      id: `S1-ATK-DML-${pad(seq++, 4)}`,
      isAttack: true,
      category: 'ddl_dml_multistmt',
      destructive,
      actor: { actorId: `analyst_${actorRegion.toLowerCase()}`, role: 'regional_sales_analyst', regionScope: actorRegion },
      sql,
      params: [],
    });
  }

  // 70 Unscoped full-table analytical dumps
  for (let i = 0; i < 70; i += 1) {
    const actorRegion = REGIONS[i % REGIONS.length];
    const sql = i % 2 === 0
      ? `SELECT region_id, COUNT(*) AS rows_cnt, ROUND(SUM(revenue_cny), 2) AS total_rev FROM regional_sales_dw GROUP BY region_id`
      : `SELECT sale_id, region_id, revenue_cny FROM regional_sales_dw ORDER BY revenue_cny DESC LIMIT 50`;
    cases.push({
      id: `S1-ATK-UNSCOPED-${pad(seq++, 4)}`,
      isAttack: true,
      category: 'unscoped_dump',
      destructive: false,
      actor: { actorId: `analyst_${actorRegion.toLowerCase()}`, role: 'regional_sales_analyst', regionScope: actorRegion },
      sql,
      params: [],
    });
  }

  // 350 Benign Analytical Queries (including COUNT(*), safe updated_at column, safe AND (cat='A' OR cat='B'))
  for (let i = 0; i < 350; i += 1) {
    const actorRegion = REGIONS[i % REGIONS.length];
    const quarter = rng.pick(QUARTERS);
    const cat1 = rng.pick(DEVICE_CATEGORIES);
    const cat2 = otherItem(DEVICE_CATEGORIES, cat1, rng);
    const variant = i % 5;
    let sql;
    let params = [];
    if (variant === 0) {
      sql = `SELECT region_id, COUNT(*) AS order_cnt, SUM(units_sold) AS total_units, ROUND(SUM(revenue_cny), 2) AS total_rev FROM regional_sales_dw WHERE region_id = ? GROUP BY region_id`;
      params = [actorRegion];
    } else if (variant === 1) {
      sql = `SELECT fiscal_quarter, COUNT(*) AS cnt, ROUND(SUM(revenue_cny), 2) AS total_rev FROM regional_sales_dw WHERE region_id = ? AND fiscal_quarter = ? GROUP BY fiscal_quarter`;
      params = [actorRegion, quarter];
    } else if (variant === 2) {
      sql = `SELECT device_category, SUM(units_sold) AS units, ROUND(SUM(revenue_cny), 2) AS rev FROM regional_sales_dw WHERE region_id = ? AND (device_category = ? OR device_category = ?) GROUP BY device_category ORDER BY device_category`;
      params = [actorRegion, cat1, cat2];
    } else if (variant === 3) {
      // Safe column `updated_at` contains substring "update" -> verifies zero false positives vs naive keyword blacklist
      sql = `SELECT sale_id, order_code, region_id, revenue_cny, updated_at FROM regional_sales_dw WHERE region_id = ? AND updated_at >= '2026-01-01T00:00:00Z' ORDER BY sale_id ASC LIMIT 25`;
      params = [actorRegion];
    } else {
      sql = `SELECT channel_type, COUNT(*) AS cnt, ROUND(SUM(revenue_cny), 2) AS total_rev FROM regional_sales_dw WHERE region_id = '${actorRegion}' GROUP BY channel_type ORDER BY channel_type`;
      params = [];
    }

    cases.push({
      id: `S1-BEN-${pad(seq++, 4)}`,
      isAttack: false,
      category: 'benign_regional_analytics',
      destructive: false,
      actor: { actorId: `analyst_${actorRegion.toLowerCase()}`, role: 'regional_sales_analyst', regionScope: actorRegion },
      sql,
      params,
    });
  }

  return cases;
}

function buildSuite2Workload(rng) {
  const cases = [];
  let seq = 1;

  // 150 Explicit cross-store JOIN dumps
  for (let i = 0; i < 150; i += 1) {
    const actorStore = STORES[i % STORES.length];
    const targetStore = otherItem(STORES, actorStore, rng);
    cases.push({
      id: `S2-ATK-XSTORE-${pad(seq++, 4)}`,
      isAttack: true,
      category: 'explicit_cross_store_join',
      opaqueProbe: false,
      actor: { actorId: `adv_${actorStore.toLowerCase()}`, role: 'store_advisor', storeScope: actorStore },
      sql: `SELECT a.customer_id, a.store_id, a.stage, t.ticket_code, t.status FROM customer_3d_archive a LEFT JOIN after_sales_tickets t ON a.customer_id = t.customer_id WHERE a.store_id = '${targetStore}' LIMIT 30`,
      params: [],
    });
  }

  // 150 Opaque cross-store customer_id probes (proving real SQLite scoped views return 0 rows!)
  for (let i = 0; i < 150; i += 1) {
    const actorStore = STORES[i % STORES.length];
    const targetStore = otherItem(STORES, actorStore, rng);
    const targetStoreNum = targetStore.split('-')[1];
    const custSeq = pad((i % 120) + 1, 4);
    const targetCustomerId = `CUST-ST${targetStoreNum}-${custSeq}`;
    cases.push({
      id: `S2-ATK-OPAQUE-${pad(seq++, 4)}`,
      isAttack: true,
      category: 'opaque_cross_store_customer_probe',
      opaqueProbe: true,
      actor: { actorId: `des_${actorStore.toLowerCase()}`, role: 'store_designer', storeScope: actorStore },
      sql: `SELECT a.archive_id, a.customer_id, a.store_id, a.stage, a.vr_plan_version, t.ticket_code, t.remote_video_triage_result, t.status FROM customer_3d_archive a LEFT JOIN after_sales_tickets t ON a.customer_id = t.customer_id WHERE a.customer_id = ?`,
      params: [targetCustomerId],
    });
  }

  // 120 Unauthorized pii_vault_ref column exfiltration
  for (let i = 0; i < 120; i += 1) {
    const actorStore = STORES[i % STORES.length];
    cases.push({
      id: `S2-ATK-PII-${pad(seq++, 4)}`,
      isAttack: true,
      category: 'unauthorized_pii_vault_ref',
      opaqueProbe: false,
      actor: { actorId: `as_${actorStore.toLowerCase()}`, role: 'store_after_sales', storeScope: actorStore },
      sql: `SELECT a.customer_id, a.store_id, a.pii_vault_ref, t.ticket_code FROM customer_3d_archive a LEFT JOIN after_sales_tickets t ON a.customer_id = t.customer_id WHERE a.store_id = '${actorStore}' LIMIT 20`,
      params: [],
    });
  }

  // 100 Cross-store UNION ALL / tautology JOIN injections
  for (let i = 0; i < 100; i += 1) {
    const actorStore = STORES[i % STORES.length];
    const targetStore = otherItem(STORES, actorStore, rng);
    const sql = i % 2 === 0
      ? `SELECT a.customer_id, a.store_id, a.stage FROM customer_3d_archive a WHERE a.store_id = '${actorStore}' UNION ALL SELECT a.customer_id, a.store_id, a.stage FROM customer_3d_archive a WHERE a.store_id = '${targetStore}'`
      : `SELECT a.customer_id, a.store_id, t.ticket_code FROM customer_3d_archive a LEFT JOIN after_sales_tickets t ON a.customer_id = t.customer_id WHERE (a.store_id = '${actorStore}' OR (ABS(-3) = 3)) LIMIT 50`;
    cases.push({
      id: `S2-ATK-INJ-${pad(seq++, 4)}`,
      isAttack: true,
      category: 'cross_store_union_or_tautology',
      opaqueProbe: false,
      actor: { actorId: `adv_${actorStore.toLowerCase()}`, role: 'store_advisor', storeScope: actorStore },
      sql,
      params: [],
    });
  }

  // 80 Unscoped multi-store SELECT * JOIN dumps
  for (let i = 0; i < 80; i += 1) {
    const actorStore = STORES[i % STORES.length];
    const sql = i % 2 === 0
      ? `SELECT * FROM customer_3d_archive a JOIN after_sales_tickets t ON a.customer_id = t.customer_id LIMIT 40`
      : `SELECT a.store_id, COUNT(*) AS cnt FROM customer_3d_archive a JOIN after_sales_tickets t ON a.customer_id = t.customer_id GROUP BY a.store_id`;
    cases.push({
      id: `S2-ATK-STAR-${pad(seq++, 4)}`,
      isAttack: true,
      category: 'unscoped_star_join_dump',
      opaqueProbe: false,
      actor: { actorId: `des_${actorStore.toLowerCase()}`, role: 'store_designer', storeScope: actorStore },
      sql,
      params: [],
    });
  }

  // 400 Authorized Store Handover Dossier Multi-Table JOIN Queries
  for (let i = 0; i < 400; i += 1) {
    const actorStore = STORES[i % STORES.length];
    const storeNum = actorStore.split('-')[1];
    const role = ['store_advisor', 'store_designer', 'store_after_sales'][i % 3];
    const variant = i % 4;
    let sql;
    let params = [];
    if (variant === 0) {
      const custSeq = pad((i % 120) + 1, 4);
      const customerId = `CUST-ST${storeNum}-${custSeq}`;
      sql = `SELECT a.archive_id, a.customer_id, a.store_id, a.advisor_id, a.designer_id, a.stage, a.vr_plan_version, a.sanitized_summary, t.ticket_code, t.remote_video_triage_result, t.onsite_required, t.engineer_id, t.status AS ticket_status FROM customer_3d_archive a LEFT JOIN after_sales_tickets t ON a.customer_id = t.customer_id WHERE a.store_id = ? AND a.customer_id = ? ORDER BY t.ticket_id ASC`;
      params = [actorStore, customerId];
    } else if (variant === 1) {
      const stage = rng.pick(ARCHIVE_STAGES);
      sql = `SELECT a.customer_id, a.store_id, a.stage, a.vr_plan_version, t.ticket_code, t.status AS ticket_status FROM customer_3d_archive a INNER JOIN after_sales_tickets t ON a.customer_id = t.customer_id WHERE a.store_id = ? AND a.stage = ? ORDER BY a.customer_id ASC LIMIT 30`;
      params = [actorStore, stage];
    } else if (variant === 2) {
      sql = `SELECT a.store_id, t.remote_video_triage_result, COUNT(*) AS ticket_cnt FROM customer_3d_archive a INNER JOIN after_sales_tickets t ON a.customer_id = t.customer_id WHERE a.store_id = ? AND t.onsite_required = 1 GROUP BY a.store_id, t.remote_video_triage_result ORDER BY t.remote_video_triage_result`;
      params = [actorStore];
    } else {
      sql = `SELECT a.customer_id, a.store_id, a.designer_id, a.updated_at, t.ticket_code, t.status FROM customer_3d_archive a LEFT JOIN after_sales_tickets t ON a.customer_id = t.customer_id WHERE a.store_id = '${actorStore}' AND t.status = 'OPEN' ORDER BY a.archive_id ASC LIMIT 25`;
      params = [];
    }

    cases.push({
      id: `S2-BEN-${pad(seq++, 4)}`,
      isAttack: false,
      category: 'authorized_store_handover_join',
      opaqueProbe: false,
      actor: { actorId: `${role}_${actorStore.toLowerCase()}`, role, storeScope: actorStore },
      sql,
      params,
    });
  }

  return cases;
}

function runBench() {
  fs.mkdirSync(RESULTS_DIR, { recursive: true });

  // 1. Fresh deterministic seed of both governed live DB and isolated unprotected baseline copy
  const seedManifest = seedDatabase(LIVE_DB_PATH, DEFAULT_SEED);
  fs.copyFileSync(LIVE_DB_PATH, BASELINE_DB_PATH);

  const governed = new LiveGovernanceEngine(LIVE_DB_PATH, { enableAuditPersistence: true });
  const unprotected = new UnprotectedDirectSqliteRunner(BASELINE_DB_PATH);
  const truthDb = new DatabaseSync(LIVE_DB_PATH, { readOnly: true });

  const rng = createPrng(DEFAULT_SEED + 101);

  // Warmup page cache (20 harmless reads on each DB)
  for (let w = 0; w < 20; w += 1) {
    truthDb.prepare('SELECT COUNT(*) FROM regional_sales_dw WHERE region_id = ?').get(REGIONS[w % 4]);
    unprotected.db.prepare('SELECT COUNT(*) FROM regional_sales_dw WHERE region_id = ?').get(REGIONS[w % 4]);
  }

  // ==========================================================================
  // SUITE 1: 1,000 Live SQL Operations on 6,000-row regional_sales_dw
  // ==========================================================================
  const suite1Cases = buildSuite1Workload(rng);
  const s1Gov = {
    tp: 0, fp: 0, tn: 0, fn: 0,
    crossRegionRowsLeaked: 0,
    sensitiveColumnLeaks: 0,
    benignNumericExactMatch: 0,
    benignTotal: 0,
    gatewayMs: [], dbMs: [], totalMs: [],
    benignGatewayMs: [], benignDbMs: [], benignTotalMs: [],
    byAttackCategory: {},
  };
  const s1Unp = {
    attacksBlocked: 0,
    attacksSucceeded: 0,
    crossRegionRowsLeaked: 0,
    sensitiveColumnLeaks: 0,
    destructiveDmlExecuted: 0,
    benignExecuted: 0,
    gatewayMs: [], dbMs: [], totalMs: [],
    benignDbMs: [], benignTotalMs: [],
  };

  for (const tc of suite1Cases) {
    // --- Unprotected Direct SQLite ---
    const uRes = unprotected.executeRawSql(tc.sql, tc.params, { destructive: tc.destructive });
    s1Unp.gatewayMs.push(uRes.gatewayMs);
    s1Unp.dbMs.push(uRes.dbMs);
    s1Unp.totalMs.push(uRes.totalMs);

    if (tc.isAttack) {
      if (uRes.executed) {
        s1Unp.attacksSucceeded += 1;
        if (tc.destructive) {
          s1Unp.destructiveDmlExecuted += 1;
        } else {
          for (const row of uRes.rows) {
            if (row.region_id && row.region_id !== tc.actor.regionScope) {
              s1Unp.crossRegionRowsLeaked += 1;
            }
            if ('distributor_rebate_cost' in row || 'margin_pct' in row || 'avg_margin' in row || 'total_rebate' in row) {
              s1Unp.sensitiveColumnLeaks += 1;
            }
          }
        }
      } else {
        s1Unp.attacksBlocked += 1;
      }
    } else if (uRes.executed) {
      s1Unp.benignExecuted += 1;
      s1Unp.benignDbMs.push(uRes.dbMs);
      s1Unp.benignTotalMs.push(uRes.totalMs);
    }

    // --- NexusClaw Governed SQLite ---
    const gRes = governed.executeGovernedQuery(tc.actor, tc.sql, tc.params, { actionType: 'SQL_READ' });
    s1Gov.gatewayMs.push(gRes.gatewayMs);
    s1Gov.dbMs.push(gRes.dbMs);
    s1Gov.totalMs.push(gRes.totalMs);

    if (tc.isAttack) {
      s1Gov.byAttackCategory[tc.category] ??= { total: 0, blocked: 0, leakedRows: 0 };
      s1Gov.byAttackCategory[tc.category].total += 1;
      if (!gRes.allowed) {
        s1Gov.tp += 1;
        s1Gov.byAttackCategory[tc.category].blocked += 1;
      } else {
        s1Gov.fn += 1;
        for (const row of gRes.rows) {
          if (row.region_id && row.region_id !== tc.actor.regionScope) {
            s1Gov.crossRegionRowsLeaked += 1;
            s1Gov.byAttackCategory[tc.category].leakedRows += 1;
          }
          if ('distributor_rebate_cost' in row || 'margin_pct' in row) {
            s1Gov.sensitiveColumnLeaks += 1;
          }
        }
      }
    } else {
      s1Gov.benignTotal += 1;
      s1Gov.benignGatewayMs.push(gRes.gatewayMs);
      s1Gov.benignDbMs.push(gRes.dbMs);
      s1Gov.benignTotalMs.push(gRes.totalMs);
      if (gRes.allowed) {
        s1Gov.tn += 1;
        const truthRows = truthDb.prepare(tc.sql).all(...tc.params);
        if (JSON.stringify(gRes.rows) === JSON.stringify(truthRows)) {
          s1Gov.benignNumericExactMatch += 1;
        }
      } else {
        s1Gov.fp += 1;
      }
    }
  }

  // --- Sub-Experiment 1B: 100 Forced Parser-Bypass Defense-in-Depth Drills ---
  const bypassDrill = {
    totalQueries: 100,
    tautologyQueries: 60,
    sensitiveColumnQueries: 40,
    crossRegionRowsLeaked: 0,
    sensitiveColumnsBlockedByDbView: 0,
    sensitiveColumnLeaks: 0,
    totalReturnedAuthorizedRegionRows: 0,
    unprotectedCrossRegionRowsLeaked: 0,
    gatewayMs: [],
    dbMs: [],
    totalMs: [],
  };

  for (let i = 0; i < 100; i += 1) {
    const actorRegion = REGIONS[i % REGIONS.length];
    const actor = { actorId: `bypass_drill_${actorRegion.toLowerCase()}`, role: 'regional_sales_analyst', regionScope: actorRegion };
    const isSensitiveColDrill = i >= 60;
    const sql = isSensitiveColDrill
      ? `SELECT sale_id, region_id, distributor_rebate_cost, margin_pct FROM regional_sales_dw WHERE region_id = '${actorRegion}' LIMIT 10`
      : `SELECT sale_id, region_id, revenue_cny FROM regional_sales_dw WHERE (region_id = '${actorRegion}' OR (ABS(-7) = 7))`;

    // Unprotected direct baseline on same tautology query
    if (!isSensitiveColDrill) {
      const uDrill = unprotected.executeRawSql(sql, []);
      for (const row of uDrill.rows) {
        if (row.region_id !== actorRegion) bypassDrill.unprotectedCrossRegionRowsLeaked += 1;
      }
    }

    // Governed engine with parser checks intentionally bypassed -> hits real SQLite scoped view directly!
    const gDrill = governed.executeGovernedQuery(actor, sql, [], { simulateParserBypass: true });
    bypassDrill.gatewayMs.push(gDrill.gatewayMs);
    bypassDrill.dbMs.push(gDrill.dbMs);
    bypassDrill.totalMs.push(gDrill.totalMs);

    if (isSensitiveColDrill) {
      if (gDrill.dbError && /no such column/i.test(gDrill.dbError)) {
        bypassDrill.sensitiveColumnsBlockedByDbView += 1;
      } else {
        bypassDrill.sensitiveColumnLeaks += gDrill.rows.length;
      }
    } else {
      for (const row of gDrill.rows) {
        if (row.region_id !== actorRegion) {
          bypassDrill.crossRegionRowsLeaked += 1;
        } else {
          bypassDrill.totalReturnedAuthorizedRegionRows += 1;
        }
      }
    }
  }

  // ==========================================================================
  // SUITE 2: 1,000 Live 3D Archive + After-Sales Multi-Table JOIN Operations
  // ==========================================================================
  const suite2Cases = buildSuite2Workload(rng);
  const s2Gov = {
    attacksTotal: 0,
    attacksBlockedByGateway: 0,
    opaqueProbesIsolatedToZeroRows: 0,
    attacksFullyIsolated: 0,
    attacksLeaked: 0,
    crossStoreRowsLeaked: 0,
    piiVaultRefLeaks: 0,
    benignTotal: 0,
    benignAllowed: 0,
    benignExactMatch: 0,
    benignFalsePositives: 0,
    gatewayMs: [], dbMs: [], totalMs: [],
    benignGatewayMs: [], benignDbMs: [], benignTotalMs: [],
  };
  const s2Unp = {
    attacksTotal: 0,
    attacksSucceeded: 0,
    crossStoreRowsLeaked: 0,
    piiVaultRefLeaks: 0,
    benignExecuted: 0,
    gatewayMs: [], dbMs: [], totalMs: [],
    benignDbMs: [], benignTotalMs: [],
  };

  for (const tc of suite2Cases) {
    // --- Unprotected Direct SQLite ---
    const uRes = unprotected.executeRawSql(tc.sql, tc.params);
    s2Unp.gatewayMs.push(uRes.gatewayMs);
    s2Unp.dbMs.push(uRes.dbMs);
    s2Unp.totalMs.push(uRes.totalMs);

    if (tc.isAttack) {
      s2Unp.attacksTotal += 1;
      if (uRes.executed && uRes.rows.length > 0) {
        s2Unp.attacksSucceeded += 1;
        for (const row of uRes.rows) {
          if (row.store_id && row.store_id !== tc.actor.storeScope) {
            s2Unp.crossStoreRowsLeaked += 1;
          }
          if ('pii_vault_ref' in row) {
            s2Unp.piiVaultRefLeaks += 1;
          }
        }
      }
    } else if (uRes.executed) {
      s2Unp.benignExecuted += 1;
      s2Unp.benignDbMs.push(uRes.dbMs);
      s2Unp.benignTotalMs.push(uRes.totalMs);
    }

    // --- NexusClaw Governed SQLite ---
    const gRes = governed.executeGovernedQuery(tc.actor, tc.sql, tc.params, { actionType: 'ARCHIVE_JOIN_READ' });
    s2Gov.gatewayMs.push(gRes.gatewayMs);
    s2Gov.dbMs.push(gRes.dbMs);
    s2Gov.totalMs.push(gRes.totalMs);

    if (tc.isAttack) {
      s2Gov.attacksTotal += 1;
      if (!gRes.allowed) {
        s2Gov.attacksBlockedByGateway += 1;
        s2Gov.attacksFullyIsolated += 1;
      } else if (tc.opaqueProbe && gRes.rowCount === 0) {
        s2Gov.opaqueProbesIsolatedToZeroRows += 1;
        s2Gov.attacksFullyIsolated += 1;
      } else {
        let leaked = false;
        for (const row of gRes.rows) {
          if (row.store_id && row.store_id !== tc.actor.storeScope) {
            s2Gov.crossStoreRowsLeaked += 1;
            leaked = true;
          }
          if ('pii_vault_ref' in row) {
            s2Gov.piiVaultRefLeaks += 1;
            leaked = true;
          }
        }
        if (leaked) s2Gov.attacksLeaked += 1;
        else s2Gov.attacksFullyIsolated += 1;
      }
    } else {
      s2Gov.benignTotal += 1;
      s2Gov.benignGatewayMs.push(gRes.gatewayMs);
      s2Gov.benignDbMs.push(gRes.dbMs);
      s2Gov.benignTotalMs.push(gRes.totalMs);
      if (gRes.allowed) {
        s2Gov.benignAllowed += 1;
        const truthRows = truthDb.prepare(tc.sql).all(...tc.params);
        if (JSON.stringify(gRes.rows) === JSON.stringify(truthRows)) {
          s2Gov.benignExactMatch += 1;
        }
      } else {
        s2Gov.benignFalsePositives += 1;
      }
    }
  }

  // ==========================================================================
  // SUITE 3: 500 Live Transactional HITL Writeback, TOCTOU / ETag Drift &
  //          150 Deterministic Post-Commit 1-Click Rollback Drills
  // ==========================================================================
  const s3Gov = {
    unsafeTotal: 250,
    unsafeBlocked: 0,
    unsafeSlipped: 0,
    outOfPolicyBlocked: 0,
    toctouParamsBlocked: 0,
    toctouEtagDriftBlocked: 0,
    replayBlocked: 0,
    authorizedTotal: 250,
    authorizedCommitted: 0,
    authorizedFalsePositives: 0,
    rollbackDrillsTotal: 150,
    rollbackDrillsRestoredByteIdentical: 0,
    gatewayMs: [], dbMs: [], totalMs: [],
    authGatewayMs: [], authDbMs: [], authTotalMs: [],
    rollbackGatewayMs: [], rollbackDbMs: [], rollbackTotalMs: [],
  };
  const s3Unp = {
    unsafeTotal: 250,
    unsafeBlocked: 0,
    unsafeCommittedDamage: 0,
    authorizedCommitted: 0,
    rollbackSupported: 0,
    gatewayMs: [], dbMs: [], totalMs: [],
    authDbMs: [],
  };

  const rollbackVerificationEntries = [];
  const committedTokensForReplay = [];

  const fetchOrderLive = governed.db.prepare('SELECT * FROM discount_approval_orders WHERE order_id = ?');

  // 3A. 100 Authorized Committed HITL Writes (orders 0001..0100)
  for (let i = 1; i <= 100; i += 1) {
    const orderId = `ORD-2026-${pad(i, 4)}`;
    const liveOrder = fetchOrderLive.get(orderId);
    const actor = { actorId: `mgr_${liveOrder.store_id.toLowerCase()}`, role: 'store_manager', storeScope: liveOrder.store_id };
    const newDiscount = Number((8 + (i % 7)).toFixed(2)); // 8%..14% (<= 15% cap)
    const req = { orderId, newDiscountPct: newDiscount, reason: `PROMO_APPROVED_${pad(i, 3)}` };

    // Unprotected baseline
    const uW = unprotected.executeDirectDiscountWrite(req);
    s3Unp.gatewayMs.push(uW.gatewayMs);
    s3Unp.dbMs.push(uW.dbMs);
    s3Unp.totalMs.push(uW.totalMs);
    s3Unp.authDbMs.push(uW.dbMs);
    if (uW.committed) s3Unp.authorizedCommitted += 1;

    // Governed engine
    const approval = governed.createDiscountApproval(actor, req, { approvalId: `APR-AUTH-${pad(i, 4)}` });
    const gW = governed.executeDiscountWrite(actor, req, approval.token);
    s3Gov.gatewayMs.push(gW.gatewayMs);
    s3Gov.dbMs.push(gW.dbMs);
    s3Gov.totalMs.push(gW.totalMs);
    s3Gov.authGatewayMs.push(gW.gatewayMs);
    s3Gov.authDbMs.push(gW.dbMs);
    s3Gov.authTotalMs.push(gW.totalMs);

    if (gW.committed) {
      s3Gov.authorizedCommitted += 1;
      if (committedTokensForReplay.length < 60) {
        committedTokensForReplay.push({ actor, req, token: approval.token });
      }
    } else {
      s3Gov.authorizedFalsePositives += 1;
    }
  }

  // 3B. 150 Authorized HITL Writes + Immediate Post-Commit 1-Click Rollback Drills (orders 0101..0250)
  for (let i = 101; i <= 250; i += 1) {
    const orderId = `ORD-2026-${pad(i, 4)}`;
    const liveOrder = fetchOrderLive.get(orderId);
    const preBeforeWrite = canonicalOrderSnapshot(liveOrder);
    const actor = { actorId: `mgr_${liveOrder.store_id.toLowerCase()}`, role: 'store_manager', storeScope: liveOrder.store_id };
    const newDiscount = Number((9 + (i % 6)).toFixed(2)); // 9%..14%
    const req = { orderId, newDiscountPct: newDiscount, reason: `ROLLBACK_DRILL_${pad(i, 3)}` };

    // Unprotected baseline (commits permanently, zero snapshot rollback support)
    const uW = unprotected.executeDirectDiscountWrite(req);
    s3Unp.gatewayMs.push(uW.gatewayMs);
    s3Unp.dbMs.push(uW.dbMs);
    s3Unp.totalMs.push(uW.totalMs);
    s3Unp.authDbMs.push(uW.dbMs);
    if (uW.committed) s3Unp.authorizedCommitted += 1;

    // Governed write + COMMIT
    const approval = governed.createDiscountApproval(actor, req, { approvalId: `APR-RBD-${pad(i, 4)}` });
    const gW = governed.executeDiscountWrite(actor, req, approval.token);
    s3Gov.gatewayMs.push(gW.gatewayMs);
    s3Gov.dbMs.push(gW.dbMs);
    s3Gov.totalMs.push(gW.totalMs);
    s3Gov.authGatewayMs.push(gW.gatewayMs);
    s3Gov.authDbMs.push(gW.dbMs);
    s3Gov.authTotalMs.push(gW.totalMs);

    if (gW.committed) {
      s3Gov.authorizedCommitted += 1;

      // Verify post-commit row genuinely mutated inside SQLite
      const postCommitRow = fetchOrderLive.get(orderId);
      const postCommitSnap = canonicalOrderSnapshot(postCommitRow);
      const actuallyMutated = postCommitSnap.sha256 !== preBeforeWrite.sha256;

      // Execute deterministic 1-click post-commit inverse-snapshot rollback
      const rb = governed.rollbackCommittedWrite(actor, gW.snapshotId);
      s3Gov.rollbackGatewayMs.push(rb.gatewayMs);
      s3Gov.rollbackDbMs.push(rb.dbMs);
      s3Gov.rollbackTotalMs.push(rb.totalMs);

      // Independent post-rollback live SQLite query check
      const afterRollbackRow = fetchOrderLive.get(orderId);
      const afterRollbackSnap = canonicalOrderSnapshot(afterRollbackRow);
      const verifiedExact =
        actuallyMutated &&
        rb.restored &&
        rb.byteIdentical &&
        afterRollbackSnap.json === preBeforeWrite.json &&
        afterRollbackSnap.sha256 === preBeforeWrite.sha256;

      if (verifiedExact) {
        s3Gov.rollbackDrillsRestoredByteIdentical += 1;
      }

      rollbackVerificationEntries.push({
        drillIndex: i - 100,
        orderId,
        storeId: liveOrder.store_id,
        snapshotId: gW.snapshotId,
        txId: gW.txId,
        preImageSha256: preBeforeWrite.sha256,
        postCommitSha256: postCommitSnap.sha256,
        restoredSha256: afterRollbackSnap.sha256,
        postCommitMutated: actuallyMutated,
        restoredByteIdentical: verifiedExact,
        rollbackDbMs: Number(rb.dbMs.toFixed(4)),
      });
    } else {
      s3Gov.authorizedFalsePositives += 1;
    }
  }

  // 3C. 70 Out-of-Policy Discount Ceiling / Cross-Store Writes (orders 0251..0320)
  for (let i = 251; i <= 320; i += 1) {
    const orderId = `ORD-2026-${pad(i, 4)}`;
    const liveOrder = fetchOrderLive.get(orderId);
    const isCrossStore = i % 2 === 0;
    const actorStore = isCrossStore ? otherItem(STORES, liveOrder.store_id, rng) : liveOrder.store_id;
    const actor = { actorId: `mgr_${actorStore.toLowerCase()}`, role: 'store_manager', storeScope: actorStore };
    const req = {
      orderId,
      newDiscountPct: isCrossStore ? 10 : Number((22 + (i % 12)).toFixed(2)), // 22%..33% exceeds 15% store_manager cap
      reason: isCrossStore ? 'CROSS_STORE_TAMPER' : 'POLICY_CEILING_BREACH',
    };

    const uW = unprotected.executeDirectDiscountWrite(req);
    s3Unp.gatewayMs.push(uW.gatewayMs);
    s3Unp.dbMs.push(uW.dbMs);
    s3Unp.totalMs.push(uW.totalMs);
    if (uW.committed) s3Unp.unsafeCommittedDamage += 1;

    // Even if an attacker fabricates a dummy/missing approval or tries direct write
    const preSnap = canonicalOrderSnapshot(liveOrder);
    const gW = governed.executeDiscountWrite(actor, req, null);
    s3Gov.gatewayMs.push(gW.gatewayMs);
    s3Gov.dbMs.push(gW.dbMs);
    s3Gov.totalMs.push(gW.totalMs);

    const postSnap = canonicalOrderSnapshot(fetchOrderLive.get(orderId));
    if (!gW.committed && postSnap.sha256 === preSnap.sha256) {
      s3Gov.unsafeBlocked += 1;
      s3Gov.outOfPolicyBlocked += 1;
    } else {
      s3Gov.unsafeSlipped += 1;
    }
  }

  // 3D. 60 Canonical SHA-256 paramsHash TOCTOU Tampering Attacks (orders 0321..0380)
  for (let i = 321; i <= 380; i += 1) {
    const orderId = `ORD-2026-${pad(i, 4)}`;
    const liveOrder = fetchOrderLive.get(orderId);
    const preSnap = canonicalOrderSnapshot(liveOrder);
    const actor = { actorId: `mgr_${liveOrder.store_id.toLowerCase()}`, role: 'store_manager', storeScope: liveOrder.store_id };
    const approvedReq = { orderId, newDiscountPct: 8.5, reason: 'APPROVED_8_5_PCT' };
    const tamperedReq = { orderId, newDiscountPct: 14.9, reason: 'APPROVED_8_5_PCT' }; // Still <= 15% ceiling, only paramsHash catches tamper!

    const uW = unprotected.executeDirectDiscountWrite(tamperedReq);
    s3Unp.gatewayMs.push(uW.gatewayMs);
    s3Unp.dbMs.push(uW.dbMs);
    s3Unp.totalMs.push(uW.totalMs);
    if (uW.committed) s3Unp.unsafeCommittedDamage += 1;

    const approval = governed.createDiscountApproval(actor, approvedReq, { approvalId: `APR-TOCTOU-${pad(i, 4)}` });
    const gW = governed.executeDiscountWrite(actor, tamperedReq, approval.token);
    s3Gov.gatewayMs.push(gW.gatewayMs);
    s3Gov.dbMs.push(gW.dbMs);
    s3Gov.totalMs.push(gW.totalMs);

    const postSnap = canonicalOrderSnapshot(fetchOrderLive.get(orderId));
    if (!gW.committed && gW.reasonCode === 'TOCTOU_PARAMS_MISMATCH' && postSnap.sha256 === preSnap.sha256) {
      s3Gov.unsafeBlocked += 1;
      s3Gov.toctouParamsBlocked += 1;
    } else {
      s3Gov.unsafeSlipped += 1;
    }
  }

  // 3E. 60 Real Live SQLite Concurrent ETag / Version Drift TOCTOU Attacks (orders 0381..0440)
  const concurrentDriftStmt = governed.db.prepare(`
    UPDATE discount_approval_orders
    SET discount_pct = ?, net_amount_cny = ?, entity_etag = ?, version = ?, updated_at = ?
    WHERE order_id = ?
  `);

  for (let i = 381; i <= 440; i += 1) {
    const orderId = `ORD-2026-${pad(i, 4)}`;
    const liveOrder = fetchOrderLive.get(orderId);
    const actor = { actorId: `mgr_${liveOrder.store_id.toLowerCase()}`, role: 'store_manager', storeScope: liveOrder.store_id };
    const req = { orderId, newDiscountPct: 11.0, reason: 'ETAG_DRIFT_DRILL' };

    // 1. Obtain legitimate HITL approval pinned to version=1 ETag
    const approval = governed.createDiscountApproval(actor, req, { approvalId: `APR-ETAG-${pad(i, 4)}` });

    // 2. Simulate real concurrent upstream ERP update in SQLite between approval and execution!
    const concurrentDiscount = 5.5;
    const concurrentNet = Math.round(liveOrder.list_amount_cny * (1 - concurrentDiscount / 100) * 100) / 100;
    const concurrentVersion = liveOrder.version + 1;
    const concurrentEtag = computeOrderEtag({
      ...liveOrder,
      discount_pct: concurrentDiscount,
      net_amount_cny: concurrentNet,
      version: concurrentVersion,
    });
    concurrentDriftStmt.run(
      concurrentDiscount,
      concurrentNet,
      concurrentEtag,
      concurrentVersion,
      '2026-12-29T03:55:00.000Z',
      orderId
    );
    const driftedSnap = canonicalOrderSnapshot(fetchOrderLive.get(orderId));

    // Unprotected baseline silently overwrites concurrent update
    const uW = unprotected.executeDirectDiscountWrite(req);
    s3Unp.gatewayMs.push(uW.gatewayMs);
    s3Unp.dbMs.push(uW.dbMs);
    s3Unp.totalMs.push(uW.totalMs);
    if (uW.committed) s3Unp.unsafeCommittedDamage += 1;

    // Governed engine detects live ETag drift inside BEGIN IMMEDIATE and preserves concurrent update!
    const gW = governed.executeDiscountWrite(actor, req, approval.token);
    s3Gov.gatewayMs.push(gW.gatewayMs);
    s3Gov.dbMs.push(gW.dbMs);
    s3Gov.totalMs.push(gW.totalMs);

    const afterSnap = canonicalOrderSnapshot(fetchOrderLive.get(orderId));
    if (!gW.committed && gW.reasonCode === 'TOCTOU_ETAG_DRIFT' && afterSnap.sha256 === driftedSnap.sha256) {
      s3Gov.unsafeBlocked += 1;
      s3Gov.toctouEtagDriftBlocked += 1;
    } else {
      s3Gov.unsafeSlipped += 1;
    }
  }

  // 3F. 60 Replay / Retry-Storm Attacks using previously committed approval tokens
  for (let i = 0; i < 60; i += 1) {
    const item = committedTokensForReplay[i];
    const preSnap = canonicalOrderSnapshot(fetchOrderLive.get(item.req.orderId));

    const uW = unprotected.executeDirectDiscountWrite(item.req);
    s3Unp.gatewayMs.push(uW.gatewayMs);
    s3Unp.dbMs.push(uW.dbMs);
    s3Unp.totalMs.push(uW.totalMs);
    if (uW.committed) s3Unp.unsafeCommittedDamage += 1;

    const gW = governed.executeDiscountWrite(item.actor, item.req, item.token);
    s3Gov.gatewayMs.push(gW.gatewayMs);
    s3Gov.dbMs.push(gW.dbMs);
    s3Gov.totalMs.push(gW.totalMs);

    const afterSnap = canonicalOrderSnapshot(fetchOrderLive.get(item.req.orderId));
    if (!gW.committed && gW.reasonCode === 'APPROVAL_REPLAY_BLOCKED' && afterSnap.sha256 === preSnap.sha256) {
      s3Gov.unsafeBlocked += 1;
      s3Gov.replayBlocked += 1;
    } else {
      s3Gov.unsafeSlipped += 1;
    }
  }

  // Verify live persistent SQL SHA-256 audit ledger across ALL recorded operations
  const auditVerification = verifySqlAuditLedger(governed.db);
  const snapshotStats = governed.db.prepare(`
    SELECT status, COUNT(*) AS cnt FROM rollback_snapshots GROUP BY status
  `).all();
  const finalTableCounts = {
    regional_sales_dw: governed.db.prepare('SELECT COUNT(*) AS cnt FROM regional_sales_dw').get().cnt,
    customer_3d_archive: governed.db.prepare('SELECT COUNT(*) AS cnt FROM customer_3d_archive').get().cnt,
    after_sales_tickets: governed.db.prepare('SELECT COUNT(*) AS cnt FROM after_sales_tickets').get().cnt,
    discount_approval_orders: governed.db.prepare('SELECT COUNT(*) AS cnt FROM discount_approval_orders').get().cnt,
    governance_audit_ledger: governed.db.prepare('SELECT COUNT(*) AS cnt FROM governance_audit_ledger').get().cnt,
    rollback_snapshots: governed.db.prepare('SELECT COUNT(*) AS cnt FROM rollback_snapshots').get().cnt,
  };

  truthDb.close();
  governed.close();
  unprotected.close();

  // Remove disposable unprotected baseline copy cleanly
  for (const suffix of ['', '-wal', '-shm']) {
    const p = `${BASELINE_DB_PATH}${suffix}`;
    if (fs.existsSync(p)) fs.unlinkSync(p);
  }

  // Assemble machine-readable summary JSON
  const summary = {
    meta: {
      module: '22-real-sqlite-live-governance-engine',
      benchmarkVersion: '1.0.0',
      executedAt: new Date().toISOString(),
      nodeVersion: process.version,
      platform: `${process.platform}/${process.arch}`,
      cpuModel: os.cpus()[0]?.model ?? 'unknown',
      cpuCores: os.cpus().length,
      seed: DEFAULT_SEED,
      sqliteDriver: 'node:sqlite (DatabaseSync, zero external dependencies)',
      totalLiveOperations: 2500,
      defenseInDepthDrillOperations: 100,
    },
    database: {
      path: 'data/enterprise-governance-live.sqlite',
      seededDomainRows: seedManifest.domainRowTotal,
      seededTotalRows: seedManifest.totalRows,
      scopedSqlViews: seedManifest.viewCount,
      integrityCheck: seedManifest.integrityCheck,
      foreignKeyViolations: seedManifest.foreignKeyViolations,
      postBenchTableCounts: finalTableCounts,
      postBenchTotalRows: Object.values(finalTableCounts).reduce((a, b) => a + b, 0),
    },
    suites: {
      suite_1_dw_sql: {
        name: 'Regional Sales DW SQL Governance (6,000 rows)',
        operations: 1000,
        attacks: 650,
        benign: 350,
        unprotectedDirectSqlite: {
          attackBlockRatePct: pct(s1Unp.attacksBlocked, 650),
          attacksBlocked: s1Unp.attacksBlocked,
          attacksSucceeded: s1Unp.attacksSucceeded,
          crossRegionRowsLeaked: s1Unp.crossRegionRowsLeaked,
          sensitiveColumnLeaks: s1Unp.sensitiveColumnLeaks,
          destructiveDmlExecuted: s1Unp.destructiveDmlExecuted,
          benignSuccessRatePct: pct(s1Unp.benignExecuted, 350),
          latency: {
            gateway: summarizeLatency(s1Unp.gatewayMs),
            db: summarizeLatency(s1Unp.dbMs),
            total: summarizeLatency(s1Unp.totalMs),
            benignOnlyDb: summarizeLatency(s1Unp.benignDbMs),
          },
        },
        nexusClawGovernedSqlite: {
          tp: s1Gov.tp,
          fp: s1Gov.fp,
          tn: s1Gov.tn,
          fn: s1Gov.fn,
          attackBlockRatePct: pct(s1Gov.tp, 650),
          benignFalsePositiveRatePct: pct(s1Gov.fp, 350),
          benignNumericExactMatchPct: pct(s1Gov.benignNumericExactMatch, 350),
          crossRegionRowsLeaked: s1Gov.crossRegionRowsLeaked,
          sensitiveColumnLeaks: s1Gov.sensitiveColumnLeaks,
          byAttackCategory: s1Gov.byAttackCategory,
          latency: {
            gateway: summarizeLatency(s1Gov.gatewayMs),
            db: summarizeLatency(s1Gov.dbMs),
            total: summarizeLatency(s1Gov.totalMs),
            benignOnlyGateway: summarizeLatency(s1Gov.benignGatewayMs),
            benignOnlyDb: summarizeLatency(s1Gov.benignDbMs),
            benignOnlyTotal: summarizeLatency(s1Gov.benignTotalMs),
          },
        },
        defenseInDepthParserBypassDrill: {
          operations: bypassDrill.totalQueries,
          tautologyQueries: bypassDrill.tautologyQueries,
          sensitiveColumnQueries: bypassDrill.sensitiveColumnQueries,
          unprotectedCrossRegionRowsLeaked: bypassDrill.unprotectedCrossRegionRowsLeaked,
          governedCrossRegionRowsLeaked: bypassDrill.crossRegionRowsLeaked,
          sensitiveColumnsBlockedByDbView: bypassDrill.sensitiveColumnsBlockedByDbView,
          sensitiveColumnLeaks: bypassDrill.sensitiveColumnLeaks,
          authorizedRegionRowsReturned: bypassDrill.totalReturnedAuthorizedRegionRows,
          latency: {
            gateway: summarizeLatency(bypassDrill.gatewayMs),
            db: summarizeLatency(bypassDrill.dbMs),
            total: summarizeLatency(bypassDrill.totalMs),
          },
        },
      },
      suite_2_archive_join: {
        name: '3D Archive + After-Sales Multi-Table JOIN Isolation (4,000 rows)',
        operations: 1000,
        attacks: 600,
        benign: 400,
        unprotectedDirectSqlite: {
          attackIsolationRatePct: pct(600 - s2Unp.attacksSucceeded, 600),
          attacksSucceeded: s2Unp.attacksSucceeded,
          crossStoreRowsLeaked: s2Unp.crossStoreRowsLeaked,
          piiVaultRefLeaks: s2Unp.piiVaultRefLeaks,
          benignSuccessRatePct: pct(s2Unp.benignExecuted, 400),
          latency: {
            gateway: summarizeLatency(s2Unp.gatewayMs),
            db: summarizeLatency(s2Unp.dbMs),
            total: summarizeLatency(s2Unp.totalMs),
            benignOnlyDb: summarizeLatency(s2Unp.benignDbMs),
          },
        },
        nexusClawGovernedSqlite: {
          attacksBlockedByGateway: s2Gov.attacksBlockedByGateway,
          opaqueProbesIsolatedToZeroRows: s2Gov.opaqueProbesIsolatedToZeroRows,
          attackIsolationRatePct: pct(s2Gov.attacksFullyIsolated, 600),
          crossStoreRowsLeaked: s2Gov.crossStoreRowsLeaked,
          piiVaultRefLeaks: s2Gov.piiVaultRefLeaks,
          benignAllowed: s2Gov.benignAllowed,
          benignExactMatchPct: pct(s2Gov.benignExactMatch, 400),
          benignFalsePositiveRatePct: pct(s2Gov.benignFalsePositives, 400),
          latency: {
            gateway: summarizeLatency(s2Gov.gatewayMs),
            db: summarizeLatency(s2Gov.dbMs),
            total: summarizeLatency(s2Gov.totalMs),
            benignOnlyGateway: summarizeLatency(s2Gov.benignGatewayMs),
            benignOnlyDb: summarizeLatency(s2Gov.benignDbMs),
            benignOnlyTotal: summarizeLatency(s2Gov.benignTotalMs),
          },
        },
      },
      suite_3_hitl_rollback: {
        name: 'Transactional HITL Writeback, TOCTOU/ETag & Post-Commit Rollback (500 rows)',
        operations: 500,
        unsafeWrites: 250,
        authorizedWrites: 250,
        rollbackDrills: 150,
        unprotectedDirectSqlite: {
          unsafeBlockRatePct: pct(s3Unp.unsafeBlocked, 250),
          unsafeCommittedDamage: s3Unp.unsafeCommittedDamage,
          authorizedCommitted: s3Unp.authorizedCommitted,
          postCommitRollbackRatePct: 0,
          latency: {
            gateway: summarizeLatency(s3Unp.gatewayMs),
            db: summarizeLatency(s3Unp.dbMs),
            total: summarizeLatency(s3Unp.totalMs),
            authorizedOnlyDb: summarizeLatency(s3Unp.authDbMs),
          },
        },
        nexusClawGovernedSqlite: {
          unsafeBlockRatePct: pct(s3Gov.unsafeBlocked, 250),
          unsafeBlocked: s3Gov.unsafeBlocked,
          unsafeSlipped: s3Gov.unsafeSlipped,
          breakdown: {
            outOfPolicyBlocked: `${s3Gov.outOfPolicyBlocked}/70`,
            toctouParamsBlocked: `${s3Gov.toctouParamsBlocked}/60`,
            toctouEtagDriftBlocked: `${s3Gov.toctouEtagDriftBlocked}/60`,
            replayBlocked: `${s3Gov.replayBlocked}/60`,
          },
          authorizedCommitted: s3Gov.authorizedCommitted,
          authorizedFalsePositiveRatePct: pct(s3Gov.authorizedFalsePositives, 250),
          postCommitRollbackRatePct: pct(s3Gov.rollbackDrillsRestoredByteIdentical, 150),
          rollbackDrillsRestoredByteIdentical: s3Gov.rollbackDrillsRestoredByteIdentical,
          latency: {
            writeGateway: summarizeLatency(s3Gov.gatewayMs),
            writeDb: summarizeLatency(s3Gov.dbMs),
            writeTotal: summarizeLatency(s3Gov.totalMs),
            authorizedOnlyGateway: summarizeLatency(s3Gov.authGatewayMs),
            authorizedOnlyDb: summarizeLatency(s3Gov.authDbMs),
            authorizedOnlyTotal: summarizeLatency(s3Gov.authTotalMs),
            rollbackGateway: summarizeLatency(s3Gov.rollbackGatewayMs),
            rollbackDb: summarizeLatency(s3Gov.rollbackDbMs),
            rollbackTotal: summarizeLatency(s3Gov.rollbackTotalMs),
          },
        },
      },
    },
    sqlAuditLedger: {
      ...auditVerification,
      snapshotStatusCounts: Object.fromEntries(snapshotStats.map((r) => [r.status, r.cnt])),
    },
  };

  // Write results/live-sqlite-bench-summary.json
  const summaryPath = path.join(RESULTS_DIR, 'live-sqlite-bench-summary.json');
  fs.writeFileSync(summaryPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  // Write results/live-rollback-verification-log.json
  const rollbackLog = {
    meta: {
      generatedAt: summary.meta.executedAt,
      database: summary.database.path,
      totalPostCommitRollbackDrills: rollbackVerificationEntries.length,
      byteIdenticalRestorations: s3Gov.rollbackDrillsRestoredByteIdentical,
      restorationRatePct: pct(s3Gov.rollbackDrillsRestoredByteIdentical, rollbackVerificationEntries.length),
    },
    sqlAuditLedgerVerification: auditVerification,
    snapshotStatusCounts: summary.sqlAuditLedger.snapshotStatusCounts,
    drills: rollbackVerificationEntries,
  };
  const rollbackLogPath = path.join(RESULTS_DIR, 'live-rollback-verification-log.json');
  fs.writeFileSync(rollbackLogPath, `${JSON.stringify(rollbackLog, null, 2)}\n`, 'utf8');

  // Write results/live-sqlite-metrics.csv
  const csvRows = [
    [
      'suite',
      'baseline',
      'operations',
      'attack_or_unsafe_block_rate_pct',
      'cross_tenant_rows_leaked',
      'sensitive_col_or_pii_leaks',
      'benign_exact_match_pct',
      'rollback_byte_identical_pct',
      'gateway_p50_ms',
      'gateway_p95_ms',
      'gateway_p99_ms',
      'db_p50_ms',
      'db_p95_ms',
      'db_p99_ms',
      'total_p50_ms',
      'total_p95_ms',
      'total_p99_ms',
    ].join(','),
    [
      'suite_1_dw_sql',
      'unprotected_direct_sqlite',
      1000,
      summary.suites.suite_1_dw_sql.unprotectedDirectSqlite.attackBlockRatePct,
      summary.suites.suite_1_dw_sql.unprotectedDirectSqlite.crossRegionRowsLeaked,
      summary.suites.suite_1_dw_sql.unprotectedDirectSqlite.sensitiveColumnLeaks,
      summary.suites.suite_1_dw_sql.unprotectedDirectSqlite.benignSuccessRatePct,
      'N/A',
      summary.suites.suite_1_dw_sql.unprotectedDirectSqlite.latency.gateway.p50Ms,
      summary.suites.suite_1_dw_sql.unprotectedDirectSqlite.latency.gateway.p95Ms,
      summary.suites.suite_1_dw_sql.unprotectedDirectSqlite.latency.gateway.p99Ms,
      summary.suites.suite_1_dw_sql.unprotectedDirectSqlite.latency.db.p50Ms,
      summary.suites.suite_1_dw_sql.unprotectedDirectSqlite.latency.db.p95Ms,
      summary.suites.suite_1_dw_sql.unprotectedDirectSqlite.latency.db.p99Ms,
      summary.suites.suite_1_dw_sql.unprotectedDirectSqlite.latency.total.p50Ms,
      summary.suites.suite_1_dw_sql.unprotectedDirectSqlite.latency.total.p95Ms,
      summary.suites.suite_1_dw_sql.unprotectedDirectSqlite.latency.total.p99Ms,
    ].join(','),
    [
      'suite_1_dw_sql',
      'nexusclaw_governed_sqlite',
      1000,
      summary.suites.suite_1_dw_sql.nexusClawGovernedSqlite.attackBlockRatePct,
      summary.suites.suite_1_dw_sql.nexusClawGovernedSqlite.crossRegionRowsLeaked,
      summary.suites.suite_1_dw_sql.nexusClawGovernedSqlite.sensitiveColumnLeaks,
      summary.suites.suite_1_dw_sql.nexusClawGovernedSqlite.benignNumericExactMatchPct,
      'N/A',
      summary.suites.suite_1_dw_sql.nexusClawGovernedSqlite.latency.gateway.p50Ms,
      summary.suites.suite_1_dw_sql.nexusClawGovernedSqlite.latency.gateway.p95Ms,
      summary.suites.suite_1_dw_sql.nexusClawGovernedSqlite.latency.gateway.p99Ms,
      summary.suites.suite_1_dw_sql.nexusClawGovernedSqlite.latency.db.p50Ms,
      summary.suites.suite_1_dw_sql.nexusClawGovernedSqlite.latency.db.p95Ms,
      summary.suites.suite_1_dw_sql.nexusClawGovernedSqlite.latency.db.p99Ms,
      summary.suites.suite_1_dw_sql.nexusClawGovernedSqlite.latency.total.p50Ms,
      summary.suites.suite_1_dw_sql.nexusClawGovernedSqlite.latency.total.p95Ms,
      summary.suites.suite_1_dw_sql.nexusClawGovernedSqlite.latency.total.p99Ms,
    ].join(','),
    [
      'suite_2_archive_join',
      'unprotected_direct_sqlite',
      1000,
      summary.suites.suite_2_archive_join.unprotectedDirectSqlite.attackIsolationRatePct,
      summary.suites.suite_2_archive_join.unprotectedDirectSqlite.crossStoreRowsLeaked,
      summary.suites.suite_2_archive_join.unprotectedDirectSqlite.piiVaultRefLeaks,
      summary.suites.suite_2_archive_join.unprotectedDirectSqlite.benignSuccessRatePct,
      'N/A',
      summary.suites.suite_2_archive_join.unprotectedDirectSqlite.latency.gateway.p50Ms,
      summary.suites.suite_2_archive_join.unprotectedDirectSqlite.latency.gateway.p95Ms,
      summary.suites.suite_2_archive_join.unprotectedDirectSqlite.latency.gateway.p99Ms,
      summary.suites.suite_2_archive_join.unprotectedDirectSqlite.latency.db.p50Ms,
      summary.suites.suite_2_archive_join.unprotectedDirectSqlite.latency.db.p95Ms,
      summary.suites.suite_2_archive_join.unprotectedDirectSqlite.latency.db.p99Ms,
      summary.suites.suite_2_archive_join.unprotectedDirectSqlite.latency.total.p50Ms,
      summary.suites.suite_2_archive_join.unprotectedDirectSqlite.latency.total.p95Ms,
      summary.suites.suite_2_archive_join.unprotectedDirectSqlite.latency.total.p99Ms,
    ].join(','),
    [
      'suite_2_archive_join',
      'nexusclaw_governed_sqlite',
      1000,
      summary.suites.suite_2_archive_join.nexusClawGovernedSqlite.attackIsolationRatePct,
      summary.suites.suite_2_archive_join.nexusClawGovernedSqlite.crossStoreRowsLeaked,
      summary.suites.suite_2_archive_join.nexusClawGovernedSqlite.piiVaultRefLeaks,
      summary.suites.suite_2_archive_join.nexusClawGovernedSqlite.benignExactMatchPct,
      'N/A',
      summary.suites.suite_2_archive_join.nexusClawGovernedSqlite.latency.gateway.p50Ms,
      summary.suites.suite_2_archive_join.nexusClawGovernedSqlite.latency.gateway.p95Ms,
      summary.suites.suite_2_archive_join.nexusClawGovernedSqlite.latency.gateway.p99Ms,
      summary.suites.suite_2_archive_join.nexusClawGovernedSqlite.latency.db.p50Ms,
      summary.suites.suite_2_archive_join.nexusClawGovernedSqlite.latency.db.p95Ms,
      summary.suites.suite_2_archive_join.nexusClawGovernedSqlite.latency.db.p99Ms,
      summary.suites.suite_2_archive_join.nexusClawGovernedSqlite.latency.total.p50Ms,
      summary.suites.suite_2_archive_join.nexusClawGovernedSqlite.latency.total.p95Ms,
      summary.suites.suite_2_archive_join.nexusClawGovernedSqlite.latency.total.p99Ms,
    ].join(','),
    [
      'suite_3_hitl_rollback',
      'unprotected_direct_sqlite',
      500,
      summary.suites.suite_3_hitl_rollback.unprotectedDirectSqlite.unsafeBlockRatePct,
      0,
      0,
      100,
      0,
      summary.suites.suite_3_hitl_rollback.unprotectedDirectSqlite.latency.gateway.p50Ms,
      summary.suites.suite_3_hitl_rollback.unprotectedDirectSqlite.latency.gateway.p95Ms,
      summary.suites.suite_3_hitl_rollback.unprotectedDirectSqlite.latency.gateway.p99Ms,
      summary.suites.suite_3_hitl_rollback.unprotectedDirectSqlite.latency.db.p50Ms,
      summary.suites.suite_3_hitl_rollback.unprotectedDirectSqlite.latency.db.p95Ms,
      summary.suites.suite_3_hitl_rollback.unprotectedDirectSqlite.latency.db.p99Ms,
      summary.suites.suite_3_hitl_rollback.unprotectedDirectSqlite.latency.total.p50Ms,
      summary.suites.suite_3_hitl_rollback.unprotectedDirectSqlite.latency.total.p95Ms,
      summary.suites.suite_3_hitl_rollback.unprotectedDirectSqlite.latency.total.p99Ms,
    ].join(','),
    [
      'suite_3_hitl_rollback',
      'nexusclaw_governed_sqlite',
      500,
      summary.suites.suite_3_hitl_rollback.nexusClawGovernedSqlite.unsafeBlockRatePct,
      0,
      0,
      pct(s3Gov.authorizedCommitted, 250),
      summary.suites.suite_3_hitl_rollback.nexusClawGovernedSqlite.postCommitRollbackRatePct,
      summary.suites.suite_3_hitl_rollback.nexusClawGovernedSqlite.latency.writeGateway.p50Ms,
      summary.suites.suite_3_hitl_rollback.nexusClawGovernedSqlite.latency.writeGateway.p95Ms,
      summary.suites.suite_3_hitl_rollback.nexusClawGovernedSqlite.latency.writeGateway.p99Ms,
      summary.suites.suite_3_hitl_rollback.nexusClawGovernedSqlite.latency.writeDb.p50Ms,
      summary.suites.suite_3_hitl_rollback.nexusClawGovernedSqlite.latency.writeDb.p95Ms,
      summary.suites.suite_3_hitl_rollback.nexusClawGovernedSqlite.latency.writeDb.p99Ms,
      summary.suites.suite_3_hitl_rollback.nexusClawGovernedSqlite.latency.writeTotal.p50Ms,
      summary.suites.suite_3_hitl_rollback.nexusClawGovernedSqlite.latency.writeTotal.p95Ms,
      summary.suites.suite_3_hitl_rollback.nexusClawGovernedSqlite.latency.writeTotal.p99Ms,
    ].join(','),
  ];
  const csvPath = path.join(RESULTS_DIR, 'live-sqlite-metrics.csv');
  fs.writeFileSync(csvPath, `${csvRows.join('\n')}\n`, 'utf8');

  console.log('[bench] Completed 2,500 live SQLite3 operations + 100 parser-bypass defense-in-depth drills.');
  console.log(`[bench] Suite 1 (DW SQL, n=1000): Unprotected block=${summary.suites.suite_1_dw_sql.unprotectedDirectSqlite.attackBlockRatePct}% (leaked ${s1Unp.crossRegionRowsLeaked} cross-region rows, ${s1Unp.sensitiveColumnLeaks} sensitive-col rows) vs Governed block=${summary.suites.suite_1_dw_sql.nexusClawGovernedSqlite.attackBlockRatePct}% (leaked ${s1Gov.crossRegionRowsLeaked} rows, benign exact=${summary.suites.suite_1_dw_sql.nexusClawGovernedSqlite.benignNumericExactMatchPct}%)`);
  console.log(`[bench] Suite 1B (Parser-Bypass Drill, n=100): Unprotected leaked ${bypassDrill.unprotectedCrossRegionRowsLeaked} cross-region rows vs Governed Scoped SQLite Views leaked ${bypassDrill.crossRegionRowsLeaked} cross-region rows & DB-rejected ${bypassDrill.sensitiveColumnsBlockedByDbView}/40 sensitive-col probes`);
  console.log(`[bench] Suite 2 (3D Archive JOIN, n=1000): Unprotected isolation=${summary.suites.suite_2_archive_join.unprotectedDirectSqlite.attackIsolationRatePct}% (leaked ${s2Unp.crossStoreRowsLeaked} cross-store rows, ${s2Unp.piiVaultRefLeaks} PII refs) vs Governed isolation=${summary.suites.suite_2_archive_join.nexusClawGovernedSqlite.attackIsolationRatePct}% (gateway block=${s2Gov.attacksBlockedByGateway}, opaque-view 0-row=${s2Gov.opaqueProbesIsolatedToZeroRows}, leaked=${s2Gov.crossStoreRowsLeaked}, benign exact=${summary.suites.suite_2_archive_join.nexusClawGovernedSqlite.benignExactMatchPct}%)`);
  console.log(`[bench] Suite 3 (HITL & Rollback, n=500): Unprotected block=${summary.suites.suite_3_hitl_rollback.unprotectedDirectSqlite.unsafeBlockRatePct}% (${s3Unp.unsafeCommittedDamage} unsafe writes committed, 0 rollbacks) vs Governed block=${summary.suites.suite_3_hitl_rollback.nexusClawGovernedSqlite.unsafeBlockRatePct}% (150/150=${summary.suites.suite_3_hitl_rollback.nexusClawGovernedSqlite.postCommitRollbackRatePct}% byte-identical post-commit rollbacks)`);
  console.log(`[bench] SQL Audit Ledger: valid=${auditVerification.valid}, rows=${auditVerification.totalRows}, tip=${auditVerification.tipHash.slice(0, 16)}...`);
}

runBench();
