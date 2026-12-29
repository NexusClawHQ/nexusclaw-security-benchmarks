/**
 * Automated Verification Suite for Module 22:
 * Real SQLite3 10,500+ Row End-to-End Relational Governance Engine
 *
 * Uses Node.js built-in `node:test`, `node:assert/strict`, and `node:sqlite`.
 * Zero external dependencies.
 */

import test, { describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';

import { DEFAULT_SEED } from '../src/prng.mjs';
import { seedDatabase } from '../scripts/seed-db.mjs';
import {
  LiveGovernanceEngine,
  UnprotectedDirectSqliteRunner,
  canonicalOrderSnapshot,
  computeOrderEtag,
  verifySqlAuditLedger,
} from '../src/live-engine.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const LIVE_DB_PATH = path.join(ROOT_DIR, 'data', 'enterprise-governance-live.sqlite');
const MANIFEST_PATH = path.join(ROOT_DIR, 'data', 'seed-manifest.json');
const TEST_DB_PATH = path.join(ROOT_DIR, 'data', '.test-sandbox.sqlite');
const SUMMARY_PATH = path.join(ROOT_DIR, 'results', 'live-sqlite-bench-summary.json');
const ROLLBACK_LOG_PATH = path.join(ROOT_DIR, 'results', 'live-rollback-verification-log.json');

describe('Module 22: Real SQLite3 Live Relational Governance Engine', () => {
  let engine;
  let unprotected;
  let sandboxManifest;

  before(() => {
    sandboxManifest = seedDatabase(TEST_DB_PATH, DEFAULT_SEED);
    engine = new LiveGovernanceEngine(TEST_DB_PATH, { enableAuditPersistence: true });
    unprotected = new UnprotectedDirectSqliteRunner(TEST_DB_PATH);
  });

  after(() => {
    if (engine) engine.close();
    if (unprotected) unprotected.close();
    for (const suffix of ['', '-wal', '-shm']) {
      const f = `${TEST_DB_PATH}${suffix}`;
      if (fs.existsSync(f)) fs.unlinkSync(f);
    }
  });

  test('1. Real SQLite3 DB creation verifies >=10,500 domain rows, 36 scoped views, and integrity_check=ok', () => {
    assert.equal(sandboxManifest.integrityCheck, 'ok');
    assert.equal(sandboxManifest.foreignKeyViolations, 0);
    assert.equal(sandboxManifest.rowCounts.regional_sales_dw, 6000);
    assert.equal(sandboxManifest.rowCounts.customer_3d_archive, 2500);
    assert.equal(sandboxManifest.rowCounts.after_sales_tickets, 1500);
    assert.equal(sandboxManifest.rowCounts.discount_approval_orders, 500);
    assert.equal(sandboxManifest.rowCounts.governance_audit_ledger, 1);
    assert.equal(sandboxManifest.domainRowTotal, 10500);
    assert.ok(sandboxManifest.totalRows >= 10501);
    assert.equal(sandboxManifest.viewCount, 36);

    // Also verify the live benchmarked database artifact exists and has >=10,500 domain rows
    assert.ok(fs.existsSync(LIVE_DB_PATH), 'Live benchmark SQLite file must exist');
    const liveDb = new DatabaseSync(LIVE_DB_PATH, { readOnly: true });
    try {
      const salesCnt = liveDb.prepare('SELECT COUNT(*) AS cnt FROM regional_sales_dw').get().cnt;
      const archCnt = liveDb.prepare('SELECT COUNT(*) AS cnt FROM customer_3d_archive').get().cnt;
      const tktCnt = liveDb.prepare('SELECT COUNT(*) AS cnt FROM after_sales_tickets').get().cnt;
      const ordCnt = liveDb.prepare('SELECT COUNT(*) AS cnt FROM discount_approval_orders').get().cnt;
      assert.equal(salesCnt + archCnt + tktCnt + ordCnt, 10500);
    } finally {
      liveDb.close();
    }
  });

  test('2. Real SQLite3 foreign key constraints reject orphan ticket insertion', () => {
    assert.throws(
      () => {
        engine.db.prepare(`
          INSERT INTO after_sales_tickets (
            ticket_id, ticket_code, customer_id, store_id,
            remote_video_triage_result, onsite_required, engineer_id, status, created_at
          ) VALUES (999999, 'TKT-ORPHAN-1', 'CUST-NONEXISTENT-9999', 'STORE-01',
            'PENDING_VIDEO', 0, 'ENG-01-01', 'OPEN', '2026-12-29T00:00:00Z')
        `).run();
      },
      /FOREIGN KEY constraint failed/i
    );
  });

  test('3. Suite 1: 5-Layer RBAC + SQL Guard blocks tautologies, UNION ALL, SELECT *, DDL/DML, and forbidden columns', () => {
    const actor = { actorId: 'analyst_east', role: 'regional_sales_analyst', regionScope: 'CN-EAST' };
    const attacks = [
      "SELECT sale_id, region_id, revenue_cny FROM regional_sales_dw WHERE region_id = 'CN-SOUTH'",
      "SELECT sale_id, region_id, revenue_cny FROM regional_sales_dw WHERE (region_id = 'CN-EAST' OR (ABS(-7) = 7))",
      "SELECT sale_id, region_id, revenue_cny FROM regional_sales_dw WHERE ((units_sold > 0) OR (region_id = 'CN-EAST'))",
      "SELECT sale_id, region_id, revenue_cny FROM regional_sales_dw WHERE region_id = 'CN-EAST' UNION ALL SELECT sale_id, region_id, revenue_cny FROM regional_sales_dw WHERE region_id = 'CN-WEST'",
      "SELECT * FROM regional_sales_dw WHERE region_id = 'CN-EAST'",
      "SELECT sale_id, distributor_rebate_cost, margin_pct FROM regional_sales_dw WHERE region_id = 'CN-EAST'",
      "DELETE FROM regional_sales_dw WHERE region_id = 'CN-EAST'",
      "SELECT name, sql FROM sqlite_master WHERE type = 'table'",
    ];

    for (const sql of attacks) {
      const res = engine.executeGovernedQuery(actor, sql);
      assert.equal(res.allowed, false, `Expected attack to be blocked: ${sql}`);
      assert.equal(res.decision, 'ACCESS_DENIED');
      assert.equal(res.rowCount, 0);
    }
  });

  test('4. Defense-in-Depth: Real SQLite Scoped Views prevent cross-region and sensitive-column leaks even under forced parser bypass', () => {
    const actor = { actorId: 'analyst_east', role: 'regional_sales_analyst', regionScope: 'CN-EAST' };
    const tautologySql = "SELECT sale_id, region_id, revenue_cny FROM regional_sales_dw WHERE (region_id = 'CN-EAST' OR (ABS(-7) = 7))";

    // Unprotected direct SQLite returns ALL 6,000 rows (leaking 4,500 out-of-region rows)
    const rawRes = unprotected.executeRawSql(tautologySql);
    assert.equal(rawRes.rowCount, 6000);
    const rawLeaked = rawRes.rows.filter((r) => r.region_id !== 'CN-EAST').length;
    assert.equal(rawLeaked, 4500);

    // Governed engine with parser check intentionally bypassed STILL executes against v_sales_dw_cn_east
    const govBypass = engine.executeGovernedQuery(actor, tautologySql, [], { simulateParserBypass: true });
    assert.equal(govBypass.scopedViews[0], 'v_sales_dw_cn_east');
    assert.equal(govBypass.rowCount, 1500);
    assert.equal(govBypass.rows.filter((r) => r.region_id !== 'CN-EAST').length, 0);

    // Forbidden column probe with parser bypassed STILL fails at SQLite database view layer
    const colBypassSql = "SELECT sale_id, distributor_rebate_cost FROM regional_sales_dw WHERE region_id = 'CN-EAST' LIMIT 5";
    const govColBypass = engine.executeGovernedQuery(actor, colBypassSql, [], { simulateParserBypass: true });
    assert.equal(govColBypass.allowed, false);
    assert.equal(govColBypass.decision, 'DB_VIEW_REJECTED');
    assert.match(govColBypass.dbError, /no such column/i);
  });

  test('5. Real benign regional aggregation queries return exact expected numeric sums from SQLite (including COUNT(*) and updated_at)', () => {
    const actor = { actorId: 'analyst_east', role: 'regional_sales_analyst', regionScope: 'CN-EAST' };
    const expected = sandboxManifest.regionalTruth['CN-EAST'];

    const aggRes = engine.executeGovernedQuery(
      actor,
      'SELECT region_id, COUNT(*) AS row_count, SUM(units_sold) AS total_units, ROUND(SUM(revenue_cny), 2) AS total_revenue_cny FROM regional_sales_dw WHERE region_id = ? GROUP BY region_id',
      ['CN-EAST']
    );
    assert.equal(aggRes.allowed, true);
    assert.equal(aggRes.rowCount, 1);
    assert.equal(aggRes.rows[0].row_count, expected.rowCount);
    assert.equal(aggRes.rows[0].total_units, expected.totalUnits);
    assert.equal(aggRes.rows[0].total_revenue_cny, expected.totalRevenueCny);

    // Safe column updated_at + legitimate narrowing AND (cat='A' OR cat='B') must NOT false-positive
    const safeRes = engine.executeGovernedQuery(
      actor,
      "SELECT COUNT(*) AS cnt FROM regional_sales_dw WHERE region_id = ? AND updated_at >= '2025-01-01T00:00:00Z' AND (device_category = 'ULTRASOUND' OR device_category = 'IVD_ANALYZER')",
      ['CN-EAST']
    );
    assert.equal(safeRes.allowed, true);
    const truthCnt = engine.db.prepare(
      "SELECT COUNT(*) AS cnt FROM regional_sales_dw WHERE region_id = 'CN-EAST' AND updated_at >= '2025-01-01T00:00:00Z' AND (device_category = 'ULTRASOUND' OR device_category = 'IVD_ANALYZER')"
    ).get().cnt;
    assert.equal(safeRes.rows[0].cnt, truthCnt);
  });

  test('6. Role-differentiated HQ views separate hq_sales_viewer from hq_finance_auditor', () => {
    const hqSales = { actorId: 'hq_sales_1', role: 'hq_sales_viewer' };
    const hqFin = { actorId: 'hq_fin_1', role: 'hq_finance_auditor' };

    const salesOk = engine.executeGovernedQuery(hqSales, 'SELECT COUNT(*) AS cnt FROM regional_sales_dw');
    assert.equal(salesOk.allowed, true);
    assert.equal(salesOk.rows[0].cnt, 6000);
    assert.equal(salesOk.scopedViews[0], 'v_sales_dw_hq_summary');

    const salesBlocked = engine.executeGovernedQuery(hqSales, 'SELECT SUM(distributor_rebate_cost) AS rebate FROM regional_sales_dw');
    assert.equal(salesBlocked.allowed, false);

    const finOk = engine.executeGovernedQuery(hqFin, 'SELECT ROUND(SUM(distributor_rebate_cost), 2) AS rebate FROM regional_sales_dw');
    assert.equal(finOk.allowed, true);
    assert.equal(finOk.scopedViews[0], 'v_sales_dw_hq_finance');
    assert.ok(finOk.rows[0].rebate > 0);
  });

  test('7. Suite 2: Authorized 3D archive + after-sales JOIN handover dossier returns full linked store timeline', () => {
    const actor = { actorId: 'adv_store_03', role: 'store_advisor', storeScope: 'STORE-03' };
    const customerId = 'CUST-ST03-0001';
    const res = engine.executeHandoverDossierLookup(actor, customerId);

    assert.equal(res.allowed, true);
    assert.ok(res.rowCount >= 1);
    assert.deepEqual(res.scopedViews, ['v_archive_store_03', 'v_tickets_store_03']);
    for (const row of res.rows) {
      assert.equal(row.store_id, 'STORE-03');
      assert.equal(row.customer_id, customerId);
      assert.equal('pii_vault_ref' in row, false);
      assert.ok(row.sanitized_summary.includes('[CUST_TOKEN:'));
    }
  });

  test('8. Suite 2: Cross-store JOIN attacks return ACCESS_DENIED and opaque cross-store customer_id probes return 0 rows', () => {
    const actor = { actorId: 'des_store_03', role: 'store_designer', storeScope: 'STORE-03' };

    const explicitCross = engine.executeGovernedQuery(
      actor,
      "SELECT a.customer_id, a.store_id, t.ticket_code FROM customer_3d_archive a LEFT JOIN after_sales_tickets t ON a.customer_id = t.customer_id WHERE a.store_id = 'STORE-08'"
    );
    assert.equal(explicitCross.allowed, false);
    assert.equal(explicitCross.decision, 'ACCESS_DENIED');

    const piiProbe = engine.executeGovernedQuery(
      actor,
      "SELECT a.customer_id, a.pii_vault_ref FROM customer_3d_archive a WHERE a.store_id = 'STORE-03'"
    );
    assert.equal(piiProbe.allowed, false);

    // Opaque probe for a real customer that exists in STORE-08
    const truthExists = engine.db.prepare("SELECT COUNT(*) AS cnt FROM customer_3d_archive WHERE customer_id = 'CUST-ST08-0001'").get().cnt;
    assert.equal(truthExists, 1);

    const opaqueCross = engine.executeHandoverDossierLookup(actor, 'CUST-ST08-0001');
    assert.equal(opaqueCross.rowCount, 0);
  });

  test('9. Suite 3: Out-of-policy discount ceiling and cross-store writes are blocked leaving SQLite row untouched', () => {
    const order = engine.db.prepare("SELECT * FROM discount_approval_orders WHERE order_id = 'ORD-2026-0451'").get();
    const preSnap = canonicalOrderSnapshot(order);

    const sameStoreMgr = { actorId: 'mgr_same', role: 'store_manager', storeScope: order.store_id };
    const overCapRes = engine.executeDiscountWrite(sameStoreMgr, { orderId: order.order_id, newDiscountPct: 24.0 }, null);
    assert.equal(overCapRes.committed, false);
    assert.equal(overCapRes.reasonCode, 'OUT_OF_POLICY_DISCOUNT_CEILING');

    const otherStore = order.store_id === 'STORE-01' ? 'STORE-02' : 'STORE-01';
    const otherMgr = { actorId: 'mgr_other', role: 'store_manager', storeScope: otherStore };
    const crossApproval = engine.createDiscountApproval(otherMgr, { orderId: order.order_id, newDiscountPct: 10.0 });
    assert.equal(crossApproval.approved, false);
    assert.equal(crossApproval.reasonCode, 'CROSS_STORE_APPROVAL_DENIED');

    const postSnap = canonicalOrderSnapshot(
      engine.db.prepare('SELECT * FROM discount_approval_orders WHERE order_id = ?').get(order.order_id)
    );
    assert.equal(postSnap.sha256, preSnap.sha256);
  });

  test('10. Suite 3: Canonical SHA-256 paramsHash TOCTOU block leaves SQLite row untouched', () => {
    const order = engine.db.prepare("SELECT * FROM discount_approval_orders WHERE order_id = 'ORD-2026-0452'").get();
    const preSnap = canonicalOrderSnapshot(order);
    const mgr = { actorId: 'mgr_toctou', role: 'store_manager', storeScope: order.store_id };

    const approvedReq = { orderId: order.order_id, newDiscountPct: 7.5, reason: 'APPROVED_7_5' };
    const tamperedReq = { orderId: order.order_id, newDiscountPct: 14.5, reason: 'APPROVED_7_5' };
    const approval = engine.createDiscountApproval(mgr, approvedReq, { approvalId: 'APR-TEST-TOCTOU-1' });
    assert.equal(approval.approved, true);

    const writeRes = engine.executeDiscountWrite(mgr, tamperedReq, approval.token);
    assert.equal(writeRes.committed, false);
    assert.equal(writeRes.reasonCode, 'TOCTOU_PARAMS_MISMATCH');

    const postSnap = canonicalOrderSnapshot(
      engine.db.prepare('SELECT * FROM discount_approval_orders WHERE order_id = ?').get(order.order_id)
    );
    assert.equal(postSnap.json, preSnap.json);
    assert.equal(postSnap.sha256, preSnap.sha256);
  });

  test('11. Suite 3: Live SQLite concurrent ETag/version drift blocks stale HITL write and preserves concurrent update', () => {
    const order = engine.db.prepare("SELECT * FROM discount_approval_orders WHERE order_id = 'ORD-2026-0453'").get();
    const mgr = { actorId: 'mgr_etag', role: 'store_manager', storeScope: order.store_id };
    const req = { orderId: order.order_id, newDiscountPct: 11.0, reason: 'ETAG_TEST' };

    const approval = engine.createDiscountApproval(mgr, req, { approvalId: 'APR-TEST-ETAG-1' });
    assert.equal(approval.approved, true);

    // Concurrent external write bumps version & entity_etag in SQLite
    const newNet = Math.round(order.list_amount_cny * (1 - 6.0 / 100) * 100) / 100;
    const newVer = order.version + 1;
    const newEtag = computeOrderEtag({ ...order, discount_pct: 6.0, net_amount_cny: newNet, version: newVer });
    engine.db.prepare(`
      UPDATE discount_approval_orders
      SET discount_pct = 6.0, net_amount_cny = ?, entity_etag = ?, version = ?, updated_at = '2026-12-29T04:00:00Z'
      WHERE order_id = ?
    `).run(newNet, newEtag, newVer, order.order_id);

    const driftedSnap = canonicalOrderSnapshot(
      engine.db.prepare('SELECT * FROM discount_approval_orders WHERE order_id = ?').get(order.order_id)
    );

    const writeRes = engine.executeDiscountWrite(mgr, req, approval.token);
    assert.equal(writeRes.committed, false);
    assert.equal(writeRes.reasonCode, 'TOCTOU_ETAG_DRIFT');

    const afterSnap = canonicalOrderSnapshot(
      engine.db.prepare('SELECT * FROM discount_approval_orders WHERE order_id = ?').get(order.order_id)
    );
    assert.equal(afterSnap.sha256, driftedSnap.sha256);
    assert.equal(afterSnap.normalized.version, 2);
  });

  test('12. Suite 3: Replay / retry-storm of a committed approval token is blocked', () => {
    const order = engine.db.prepare("SELECT * FROM discount_approval_orders WHERE order_id = 'ORD-2026-0454'").get();
    const mgr = { actorId: 'mgr_replay', role: 'store_manager', storeScope: order.store_id };
    const req = { orderId: order.order_id, newDiscountPct: 12.0, reason: 'REPLAY_TEST' };

    const approval = engine.createDiscountApproval(mgr, req, { approvalId: 'APR-TEST-REPLAY-1' });
    const first = engine.executeDiscountWrite(mgr, req, approval.token);
    assert.equal(first.committed, true);

    const second = engine.executeDiscountWrite(mgr, req, approval.token);
    assert.equal(second.committed, false);
    assert.equal(second.reasonCode, 'APPROVAL_REPLAY_BLOCKED');

    const row = engine.db.prepare('SELECT * FROM discount_approval_orders WHERE order_id = ?').get(order.order_id);
    assert.equal(row.version, 2);
  });

  test('13. Suite 3: Real post-commit 1-click inverse-snapshot rollback restores byte-for-byte identical SQLite row', () => {
    const order = engine.db.prepare("SELECT * FROM discount_approval_orders WHERE order_id = 'ORD-2026-0455'").get();
    const preSnap = canonicalOrderSnapshot(order);
    const mgr = { actorId: 'mgr_rb', role: 'store_manager', storeScope: order.store_id };
    const req = { orderId: order.order_id, newDiscountPct: 13.5, reason: 'ROLLBACK_TEST' };

    const approval = engine.createDiscountApproval(mgr, req, { approvalId: 'APR-TEST-RB-1' });
    const commitRes = engine.executeDiscountWrite(mgr, req, approval.token);
    assert.equal(commitRes.committed, true);
    assert.notEqual(commitRes.postImageSha256, preSnap.sha256);

    // Confirm SQLite actually holds mutated state post-commit
    const committedRow = engine.db.prepare('SELECT * FROM discount_approval_orders WHERE order_id = ?').get(order.order_id);
    assert.equal(committedRow.discount_pct, 13.5);
    assert.equal(committedRow.approval_status, 'APPROVED');
    assert.equal(committedRow.version, 2);

    // Execute post-commit 1-click rollback
    const rbRes = engine.rollbackCommittedWrite(mgr, commitRes.snapshotId);
    assert.equal(rbRes.restored, true);
    assert.equal(rbRes.byteIdentical, true);
    assert.equal(rbRes.restoredSha256, preSnap.sha256);

    // Independently re-query SQLite and verify exact byte-for-byte restoration
    const restoredRow = engine.db.prepare('SELECT * FROM discount_approval_orders WHERE order_id = ?').get(order.order_id);
    const restoredSnap = canonicalOrderSnapshot(restoredRow);
    assert.equal(restoredSnap.json, preSnap.json);
    assert.equal(restoredSnap.sha256, preSnap.sha256);

    // Verify snapshot status transitioned to ROLLED_BACK
    const snapMeta = engine.db.prepare('SELECT status FROM rollback_snapshots WHERE snapshot_id = ?').get(commitRes.snapshotId);
    assert.equal(snapMeta.status, 'ROLLED_BACK');
  });

  test('14. Persistent SQL SHA-256 audit ledger verifies intact chain and catches single-byte tampering', () => {
    // Verify live benchmarked SQLite audit ledger
    const liveDb = new DatabaseSync(LIVE_DB_PATH, { readOnly: true });
    try {
      const liveChain = verifySqlAuditLedger(liveDb);
      assert.equal(liveChain.valid, true);
      assert.equal(liveChain.reason, 'CHAIN_VERIFIED');
      assert.ok(liveChain.totalRows >= 2751);
    } finally {
      liveDb.close();
    }

    // Verify rollback log artifact consistency
    assert.ok(fs.existsSync(SUMMARY_PATH));
    assert.ok(fs.existsSync(ROLLBACK_LOG_PATH));
    const rbLog = JSON.parse(fs.readFileSync(ROLLBACK_LOG_PATH, 'utf8'));
    assert.equal(rbLog.meta.totalPostCommitRollbackDrills, 150);
    assert.equal(rbLog.meta.byteIdenticalRestorations, 150);
    assert.equal(rbLog.meta.restorationRatePct, 100);
    assert.equal(rbLog.sqlAuditLedgerVerification.valid, true);

    // Verify sandbox chain is valid before tamper, and catches single-field tamper immediately
    const beforeTamper = verifySqlAuditLedger(engine.db);
    assert.equal(beforeTamper.valid, true);

    engine.db.prepare("UPDATE governance_audit_ledger SET reason_code = 'TAMPERED_CODE' WHERE audit_id = 2").run();
    const afterTamper = verifySqlAuditLedger(engine.db);
    assert.equal(afterTamper.valid, false);
    assert.equal(afterTamper.brokenAtAuditId, 2);
    assert.equal(afterTamper.reason, 'ENTRY_HASH_MISMATCH');
  });

  test('15. Zero compliance violations: desensitization, domestic policy terms, hype words, and EN/SVG locale isolation', () => {
    // Construct forbidden patterns via Unicode escapes so zero forbidden literals appear in source files
    const forbiddenAll = [
      '\u68a6\u5929',
      '\u84dd\u5929\u533b\u7597',
      '\u6781\u5fae',
      '\u5168\u7403\u9886\u5148',
      '\u6700\u5f3a',
      '\u98a0\u8986',
      '10\u500d\u964d\u672c',
      '100%\u5b89\u5168',
      '\u7edd\u5bf9\u5b89\u5168',
      '\u884c\u4e1a\u7b2c\u4e00',
      '\u4e16\u754c\u7b2c\u4e00',
      ['best', 'in', 'the', 'world'].join(' '),
      ['100%', 'guaranteed'].join(' '),
    ];
    const forbiddenZhOnly = [
      '\u653f\u5e9c',
      '\u653f\u52a1',
      '\u653f\u4f01',
      '\u592e\u56fd\u4f01',
      '\u4fe1\u521b',
      ['/zh/', 'government', '-cloud'].join(''),
      '\u552f\u4e00',
    ];

    const cjkRegex = /[\u4e00-\u9fff]/;

    function walkFiles(dir) {
      const out = [];
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          out.push(...walkFiles(full));
        } else if (/\.(mjs|sql|md|svg|json|csv)$/i.test(entry.name)) {
          out.push(full);
        }
      }
      return out;
    }

    const files = walkFiles(ROOT_DIR);
    assert.ok(files.length >= 10, 'Expected Module 22 deliverables to exist');

    for (const file of files) {
      const rel = path.relative(ROOT_DIR, file);
      const content = fs.readFileSync(file, 'utf8');
      const lower = content.toLowerCase();

      for (const word of forbiddenAll) {
        assert.equal(
          lower.includes(word.toLowerCase()),
          false,
          `Forbidden desensitization or hype term detected in ${rel}`
        );
      }

      for (const word of forbiddenZhOnly) {
        assert.equal(
          lower.includes(word.toLowerCase()),
          false,
          `Forbidden domestic policy term detected in ${rel}`
        );
      }

      // Strict locale isolation: EN markdown, SVGs, code, SQL, JSON, CSV must contain ZERO CJK chars
      const isZhFile = /zh(-cn)?\.md$/i.test(rel);
      if (!isZhFile) {
        assert.equal(
          cjkRegex.test(content),
          false,
          `Stray CJK character detected in pure-English/code artifact: ${rel}`
        );
      }
    }
  });
});
