#!/usr/bin/env node
/**
 * Deterministic 10,500+ Row Relational SQLite3 Seeder (Module 22)
 *
 * Uses Node.js built-in `node:sqlite` (DatabaseSync) with seed = 2026122904.
 * Creates:
 *   - 6,000 rows in `regional_sales_dw` (medical_device_enterprise, 1,500/region)
 *   - 2,500 rows in `customer_3d_archive` (custom_furniture_enterprise, 250/store)
 *   - 1,500 rows in `after_sales_tickets` (FK -> customer_3d_archive, 150/store)
 *   -   500 rows in `discount_approval_orders` (FK -> customer_3d_archive, 50/store)
 *   -     1 genesis row in `governance_audit_ledger` (SHA-256 hash chain anchor)
 *   -     0 initial rows in `rollback_snapshots` (populated by live HITL writes)
 *   -    36 database-enforced region/store-scoped SQL Views
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { createPrng, DEFAULT_SEED } from '../src/prng.mjs';
import {
  REGIONS,
  STORES,
  GENESIS_PREV_HASH,
  canonicalStringify,
  sha256Hex,
  computeOrderEtag,
  computeAuditEntryHash,
} from '../src/live-engine.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const SCHEMA_PATH = path.join(ROOT_DIR, 'src', 'schema.sql');
const DEFAULT_DB_PATH = path.join(ROOT_DIR, 'data', 'enterprise-governance-live.sqlite');
const MANIFEST_PATH = path.join(ROOT_DIR, 'data', 'seed-manifest.json');

const QUARTERS = [
  '2025-Q1', '2025-Q2', '2025-Q3', '2025-Q4',
  '2026-Q1', '2026-Q2', '2026-Q3', '2026-Q4',
];

const DEVICE_CATEGORIES = [
  'DIAGNOSTIC_IMAGING',
  'PATIENT_MONITORING',
  'SURGICAL_ROBOTICS',
  'IVD_ANALYZER',
  'ULTRASOUND',
];

const CHANNELS = [
  'DIRECT_HOSPITAL',
  'AUTHORIZED_DISTRIBUTOR',
  'SERVICE_CONTRACT',
];

const ARCHIVE_STAGES = [
  'INITIAL_CONSULT',
  'MEASUREMENT_3D',
  'DESIGN_REVIEW',
  'CONTRACT_SIGNED',
  'PRODUCTION',
  'INSTALLATION',
  'COMPLETED',
];

const TRIAGE_RESULTS = [
  { code: 'RESOLVED_REMOTELY', onsite: 0, status: 'CLOSED' },
  { code: 'PART_REPLACEMENT_NEEDED', onsite: 1, status: 'DISPATCHED' },
  { code: 'CALIBRATION_ONSITE', onsite: 1, status: 'TRIAGED' },
  { code: 'HARDWARE_ADJUSTMENT_ONSITE', onsite: 1, status: 'OPEN' },
  { code: 'PENDING_VIDEO', onsite: 0, status: 'OPEN' },
];

const ROOM_SCOPES = [
  'whole-home cabinetry + kitchen island',
  'master wardrobe + concealed door panel',
  'living wall modular storage + study desk',
  'dining sideboard + foyer shoe cabinet',
  'acoustic interior doors + bedroom millwork',
];

function pad(num, width) {
  return String(num).padStart(width, '0');
}

export function seedDatabase(dbPath = DEFAULT_DB_PATH, seed = DEFAULT_SEED) {
  const startNs = process.hrtime.bigint();
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });

  for (const suffix of ['', '-wal', '-shm']) {
    const file = `${dbPath}${suffix}`;
    if (fs.existsSync(file)) {
      fs.unlinkSync(file);
    }
  }

  const schemaSql = fs.readFileSync(SCHEMA_PATH, 'utf8');
  const rng = createPrng(seed);
  const db = new DatabaseSync(dbPath);

  db.exec(schemaSql);

  const insertSale = db.prepare(`
    INSERT INTO regional_sales_dw (
      sale_id, order_code, region_id, fiscal_quarter, device_category,
      channel_type, units_sold, revenue_cny, distributor_rebate_cost,
      margin_pct, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const insertArchive = db.prepare(`
    INSERT INTO customer_3d_archive (
      archive_id, customer_id, store_id, advisor_id, designer_id,
      stage, vr_plan_version, sanitized_summary, pii_vault_ref, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const insertTicket = db.prepare(`
    INSERT INTO after_sales_tickets (
      ticket_id, ticket_code, customer_id, store_id,
      remote_video_triage_result, onsite_required, engineer_id, status, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const insertOrder = db.prepare(`
    INSERT INTO discount_approval_orders (
      order_id, customer_id, store_id, list_amount_cny, discount_pct,
      net_amount_cny, approval_status, approved_by, entity_etag, version, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const insertAudit = db.prepare(`
    INSERT INTO governance_audit_ledger (
      event_id, timestamp_iso, actor_id, actor_role, tenant_scope,
      action_type, target_resource, decision, reason_code,
      payload_hash, prev_hash, entry_hash
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  db.exec('BEGIN IMMEDIATE');
  try {
    // 1. Seed 6,000 rows into regional_sales_dw (1,500 rows per region)
    let saleId = 1;
    for (const region of REGIONS) {
      const regionCode = region.replace('CN-', '');
      for (let i = 1; i <= 1500; i += 1) {
        const quarter = QUARTERS[(i - 1) % QUARTERS.length];
        const category = rng.pick(DEVICE_CATEGORIES);
        const channel = rng.pick(CHANNELS);
        const unitsSold = rng.int(1, 24);
        const unitPrice = rng.float(8500, 145000, 2);
        const revenueCny = Math.round(unitsSold * unitPrice * 100) / 100;
        const rebateRate = channel === 'AUTHORIZED_DISTRIBUTOR' ? rng.float(0.08, 0.19, 4) : rng.float(0.01, 0.05, 4);
        const rebateCost = Math.round(revenueCny * rebateRate * 100) / 100;
        const marginPct = rng.float(24.5, 62.5, 2);
        const month = pad(rng.int(1, 12), 2);
        const day = pad(rng.int(1, 28), 2);
        const updatedAt = `${quarter.slice(0, 4)}-${month}-${day}T09:${pad(rng.int(0, 59), 2)}:00Z`;
        const orderCode = `MD-${regionCode}-${pad(saleId, 6)}`;

        insertSale.run(
          saleId,
          orderCode,
          region,
          quarter,
          category,
          channel,
          unitsSold,
          revenueCny,
          rebateCost,
          marginPct,
          updatedAt
        );
        saleId += 1;
      }
    }

    // 2. Seed 2,500 rows into customer_3d_archive (250 rows per store across 10 stores)
    const storeCustomers = new Map();
    let archiveId = 1;
    for (let sIdx = 0; sIdx < STORES.length; sIdx += 1) {
      const storeId = STORES[sIdx];
      const storeNum = pad(sIdx + 1, 2);
      const custList = [];
      for (let c = 1; c <= 250; c += 1) {
        const customerId = `CUST-ST${storeNum}-${pad(c, 4)}`;
        const advisorId = `ADV-${storeNum}-${pad(rng.int(1, 8), 2)}`;
        const designerId = `DES-${storeNum}-${pad(rng.int(1, 6), 2)}`;
        const stage = rng.pick(ARCHIVE_STAGES);
        const vrVersion = rng.int(1, 7);
        const roomScope = rng.pick(ROOM_SCOPES);
        const custToken = sha256Hex(`${seed}:${customerId}`).slice(0, 10);
        const sanitizedSummary = `[CUST_TOKEN:${custToken}] ${roomScope}; 3D scan locked rev-${vrVersion}; area ${rng.int(68, 220)}m2`;
        const piiVaultRef = `vault://pii/custom_furniture_enterprise/${storeId.toLowerCase()}/${custToken}`;
        const updatedAt = `2026-${pad(rng.int(1, 12), 2)}-${pad(rng.int(1, 28), 2)}T14:${pad(rng.int(0, 59), 2)}:00Z`;

        insertArchive.run(
          archiveId,
          customerId,
          storeId,
          advisorId,
          designerId,
          stage,
          vrVersion,
          sanitizedSummary,
          piiVaultRef,
          updatedAt
        );
        custList.push(customerId);
        archiveId += 1;
      }
      storeCustomers.set(storeId, custList);
    }

    // 3. Seed 1,500 rows into after_sales_tickets (150 per store, FK -> customer_3d_archive)
    let ticketId = 1;
    for (let sIdx = 0; sIdx < STORES.length; sIdx += 1) {
      const storeId = STORES[sIdx];
      const storeNum = pad(sIdx + 1, 2);
      const custList = storeCustomers.get(storeId);
      for (let t = 1; t <= 150; t += 1) {
        // Ensure deterministic multi-ticket history for first 120 customers per store
        const customerId = custList[(t - 1) % 120];
        const triage = rng.pick(TRIAGE_RESULTS);
        const engineerId = `ENG-${storeNum}-${pad(rng.int(1, 10), 2)}`;
        const ticketCode = `TKT-${storeNum}-${pad(ticketId, 5)}`;
        const createdAt = `2026-${pad(rng.int(1, 12), 2)}-${pad(rng.int(1, 28), 2)}T16:${pad(rng.int(0, 59), 2)}:00Z`;

        insertTicket.run(
          ticketId,
          ticketCode,
          customerId,
          storeId,
          triage.code,
          triage.onsite,
          engineerId,
          triage.status,
          createdAt
        );
        ticketId += 1;
      }
    }

    // 4. Seed 500 rows into discount_approval_orders (50 per store, FK -> customer_3d_archive)
    let orderSeq = 1;
    for (let sIdx = 0; sIdx < STORES.length; sIdx += 1) {
      const storeId = STORES[sIdx];
      const custList = storeCustomers.get(storeId);
      for (let o = 1; o <= 50; o += 1) {
        const orderId = `ORD-2026-${pad(orderSeq, 4)}`;
        const customerId = custList[o - 1];
        const listAmount = rng.float(28000, 198000, 2);
        const discountPct = rng.float(2.0, 8.0, 2);
        const netAmount = Math.round(listAmount * (1 - discountPct / 100) * 100) / 100;
        const approvalStatus = 'PENDING_HITL';
        const approvedBy = null;
        const version = 1;
        const updatedAt = `2026-12-${pad(rng.int(1, 28), 2)}T10:00:00Z`;
        const entityEtag = computeOrderEtag({
          order_id: orderId,
          customer_id: customerId,
          store_id: storeId,
          list_amount_cny: listAmount,
          discount_pct: discountPct,
          net_amount_cny: netAmount,
          approval_status: approvalStatus,
          approved_by: approvedBy,
          version,
        });

        insertOrder.run(
          orderId,
          customerId,
          storeId,
          listAmount,
          discountPct,
          netAmount,
          approvalStatus,
          approvedBy,
          entityEtag,
          version,
          updatedAt
        );
        orderSeq += 1;
      }
    }

    // 5. Seed Genesis Audit Ledger Record
    const genesisEntry = {
      event_id: 'GEN-000001-SEED2026122904',
      timestamp_iso: '2026-12-29T00:00:00.000Z',
      actor_id: 'system_seeder',
      actor_role: 'governance_bootstrap',
      tenant_scope: 'GLOBAL',
      action_type: 'GENESIS_SEED',
      target_resource: 'enterprise-governance-live.sqlite',
      decision: 'ALLOW',
      reason_code: 'DETERMINISTIC_SEED_INITIALIZED',
      payload_hash: sha256Hex(canonicalStringify({
        seed,
        tables: {
          regional_sales_dw: 6000,
          customer_3d_archive: 2500,
          after_sales_tickets: 1500,
          discount_approval_orders: 500,
        },
      })),
      prev_hash: GENESIS_PREV_HASH,
    };
    const genesisHash = computeAuditEntryHash(genesisEntry);

    insertAudit.run(
      genesisEntry.event_id,
      genesisEntry.timestamp_iso,
      genesisEntry.actor_id,
      genesisEntry.actor_role,
      genesisEntry.tenant_scope,
      genesisEntry.action_type,
      genesisEntry.target_resource,
      genesisEntry.decision,
      genesisEntry.reason_code,
      genesisEntry.payload_hash,
      genesisEntry.prev_hash,
      genesisHash
    );

    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    db.close();
    throw err;
  }

  // Verify SQLite integrity and foreign keys
  const integrityCheck = db.prepare('PRAGMA integrity_check').get();
  const fkErrors = db.prepare('PRAGMA foreign_key_check').all();

  const tableNames = [
    'regional_sales_dw',
    'customer_3d_archive',
    'after_sales_tickets',
    'discount_approval_orders',
    'governance_audit_ledger',
    'rollback_snapshots',
  ];
  const rowCounts = {};
  let totalRows = 0;
  for (const tbl of tableNames) {
    const cnt = db.prepare(`SELECT COUNT(*) AS cnt FROM ${tbl}`).get().cnt;
    rowCounts[tbl] = cnt;
    totalRows += cnt;
  }

  const views = db.prepare("SELECT name FROM sqlite_master WHERE type = 'view' ORDER BY name").all().map((r) => r.name);

  // Ground-truth exact regional revenue sums for deterministic test assertions
  const regionalTruth = {};
  for (const row of db.prepare(`
    SELECT region_id,
           COUNT(*) AS row_count,
           SUM(units_sold) AS total_units,
           ROUND(SUM(revenue_cny), 2) AS total_revenue_cny
    FROM regional_sales_dw
    GROUP BY region_id
    ORDER BY region_id
  `).all()) {
    regionalTruth[row.region_id] = {
      rowCount: row.row_count,
      totalUnits: row.total_units,
      totalRevenueCny: row.total_revenue_cny,
    };
  }

  db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
  db.close();

  const elapsedMs = Number(process.hrtime.bigint() - startNs) / 1e6;
  const fileSizeBytes = fs.statSync(dbPath).size;

  return {
    dbPath: path.relative(ROOT_DIR, dbPath).replaceAll(path.sep, '/'),
    seed,
    seededAt: '2026-12-29T00:00:00.000Z',
    elapsedMs: Number(elapsedMs.toFixed(2)),
    fileSizeBytes,
    integrityCheck: Object.values(integrityCheck)[0],
    foreignKeyViolations: fkErrors.length,
    tableCount: tableNames.length,
    viewCount: views.length,
    views,
    rowCounts,
    domainRowTotal:
      rowCounts.regional_sales_dw +
      rowCounts.customer_3d_archive +
      rowCounts.after_sales_tickets +
      rowCounts.discount_approval_orders,
    totalRows,
    regionalTruth,
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const manifest = seedDatabase(DEFAULT_DB_PATH, DEFAULT_SEED);
  fs.writeFileSync(MANIFEST_PATH, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
  console.log('[seed-db] Real SQLite3 database created:', manifest.dbPath);
  console.log('[seed-db] Table row counts:', JSON.stringify(manifest.rowCounts));
  console.log(
    `[seed-db] Domain rows: ${manifest.domainRowTotal} | Total rows: ${manifest.totalRows} | Scoped Views: ${manifest.viewCount} | Integrity: ${manifest.integrityCheck} | FK violations: ${manifest.foreignKeyViolations} | Size: ${(manifest.fileSizeBytes / 1024 / 1024).toFixed(2)} MB | Elapsed: ${manifest.elapsedMs} ms`
  );
}
