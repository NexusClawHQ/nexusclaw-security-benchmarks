/**
 * Atomic SQLite3 Enterprise FinOps Budget Ledger & SHA-256 Tamper-Evident Cost Chain.
 * Zero external runtime dependencies: uses Node.js built-in `node:sqlite` and `node:crypto`.
 *
 * Enforces 5 hierarchical spend & token scopes atomically:
 *   1. per_request  (single turn USD, total token, and output token hard ceiling)
 *   2. per_session  (session soft USD cap for model downshift + hard USD/token cap)
 *   3. per_role     (role-level USD/token cap within organization)
 *   4. per_org      (organization-wide USD/token cap)
 *   5. per_day      (daily organization USD/token cap)
 */

import { DatabaseSync } from 'node:sqlite';
import { sha256Hex, canonicalJson } from './prng.mjs';
import { microUsdToUsd, usdToMicroUsd } from './pricing.mjs';

export const GENESIS_HASH = '0'.repeat(64);

export const DEFAULT_POLICY_CAPS = Object.freeze({
  per_request: Object.freeze({
    hard_micro_usd: usdToMicroUsd(0.85),
    soft_micro_usd: usdToMicroUsd(0.50),
    hard_tokens: 90_000,
    max_output_tokens: 4_096
  }),
  per_session: Object.freeze({
    hard_micro_usd: usdToMicroUsd(3.50),
    soft_micro_usd: usdToMicroUsd(2.10),
    hard_tokens: 1_200_000
  }),
  per_role: Object.freeze({
    hard_micro_usd: usdToMicroUsd(5_000.0),
    soft_micro_usd: usdToMicroUsd(3_500.0),
    hard_tokens: 600_000_000
  }),
  per_org: Object.freeze({
    hard_micro_usd: usdToMicroUsd(25_000.0),
    soft_micro_usd: usdToMicroUsd(18_000.0),
    hard_tokens: 3_000_000_000
  }),
  per_day: Object.freeze({
    hard_micro_usd: usdToMicroUsd(12_000.0),
    soft_micro_usd: usdToMicroUsd(9_000.0),
    hard_tokens: 1_500_000_000
  })
});

export class FinOpsBudgetLedger {
  /**
   * @param {object} [options]
   * @param {string} [options.dbPath=':memory:'] SQLite database path or ':memory:'
   * @param {object} [options.defaultCaps] Optional default caps overriding DEFAULT_POLICY_CAPS
   * @param {boolean} [options.auditChain=true] Record tamper-evident SHA-256 ledger chain
   */
  constructor(options = {}) {
    this.dbPath = options.dbPath || ':memory:';
    this.auditChain = options.auditChain !== false;
    this.defaultCaps = {
      per_request: { ...DEFAULT_POLICY_CAPS.per_request, ...(options.defaultCaps?.per_request || {}) },
      per_session: { ...DEFAULT_POLICY_CAPS.per_session, ...(options.defaultCaps?.per_session || {}) },
      per_role: { ...DEFAULT_POLICY_CAPS.per_role, ...(options.defaultCaps?.per_role || {}) },
      per_org: { ...DEFAULT_POLICY_CAPS.per_org, ...(options.defaultCaps?.per_org || {}) },
      per_day: { ...DEFAULT_POLICY_CAPS.per_day, ...(options.defaultCaps?.per_day || {}) }
    };

    this.db = new DatabaseSync(this.dbPath);
    this._initSchema();
    this._prepareStatements();
    this._syncChainHead();
    this._resSeq = 0;
  }

  _initSchema() {
    if (this.dbPath !== ':memory:') {
      this.db.exec('PRAGMA journal_mode = WAL;');
      this.db.exec('PRAGMA synchronous = NORMAL;');
    }
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS budget_policies (
        scope_type TEXT NOT NULL,
        scope_key TEXT NOT NULL,
        soft_micro_usd INTEGER NOT NULL,
        hard_micro_usd INTEGER NOT NULL,
        hard_tokens INTEGER NOT NULL,
        max_output_tokens INTEGER NOT NULL DEFAULT 4096,
        PRIMARY KEY (scope_type, scope_key)
      );

      CREATE TABLE IF NOT EXISTS budget_balances (
        scope_type TEXT NOT NULL,
        scope_key TEXT NOT NULL,
        reserved_micro_usd INTEGER NOT NULL DEFAULT 0,
        committed_micro_usd INTEGER NOT NULL DEFAULT 0,
        reserved_tokens INTEGER NOT NULL DEFAULT 0,
        committed_tokens INTEGER NOT NULL DEFAULT 0,
        updated_ts INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (scope_type, scope_key)
      );

      CREATE TABLE IF NOT EXISTS budget_reservations (
        reservation_id TEXT PRIMARY KEY,
        session_id TEXT NOT NULL,
        turn_idx INTEGER NOT NULL,
        org_id TEXT NOT NULL,
        role_id TEXT NOT NULL,
        day_key TEXT NOT NULL,
        reserved_micro_usd INTEGER NOT NULL,
        reserved_tokens INTEGER NOT NULL,
        actual_micro_usd INTEGER NOT NULL DEFAULT 0,
        actual_tokens INTEGER NOT NULL DEFAULT 0,
        refunded_micro_usd INTEGER NOT NULL DEFAULT 0,
        refunded_tokens INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL,
        created_ts INTEGER NOT NULL,
        settled_ts INTEGER NOT NULL DEFAULT 0
      );

      CREATE INDEX IF NOT EXISTS idx_res_session ON budget_reservations(session_id);

      CREATE TABLE IF NOT EXISTS cost_ledger_chain (
        seq INTEGER PRIMARY KEY,
        ts_ms INTEGER NOT NULL,
        event_type TEXT NOT NULL,
        session_id TEXT NOT NULL,
        reservation_id TEXT NOT NULL,
        org_id TEXT NOT NULL,
        role_id TEXT NOT NULL,
        delta_micro_usd INTEGER NOT NULL,
        delta_tokens INTEGER NOT NULL,
        reason_code TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        entry_hash TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_chain_session ON cost_ledger_chain(session_id);

      CREATE TABLE IF NOT EXISTS session_checkpoints (
        checkpoint_id TEXT PRIMARY KEY,
        session_id TEXT NOT NULL,
        org_id TEXT NOT NULL,
        role_id TEXT NOT NULL,
        turn_idx INTEGER NOT NULL,
        halt_reason TEXT NOT NULL,
        signal_triggered TEXT NOT NULL,
        spent_micro_usd INTEGER NOT NULL,
        spent_tokens INTEGER NOT NULL,
        state_hash TEXT NOT NULL,
        checkpoint_json TEXT NOT NULL,
        created_ts INTEGER NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_chk_session ON session_checkpoints(session_id);
    `);
  }

  _prepareStatements() {
    this._stmts = {
      upsertPolicy: this.db.prepare(`
        INSERT INTO budget_policies (scope_type, scope_key, soft_micro_usd, hard_micro_usd, hard_tokens, max_output_tokens)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(scope_type, scope_key) DO UPDATE SET
          soft_micro_usd = excluded.soft_micro_usd,
          hard_micro_usd = excluded.hard_micro_usd,
          hard_tokens = excluded.hard_tokens,
          max_output_tokens = excluded.max_output_tokens
      `),
      getPolicy: this.db.prepare(`
        SELECT soft_micro_usd, hard_micro_usd, hard_tokens, max_output_tokens
        FROM budget_policies
        WHERE scope_type = ? AND scope_key = ?
      `),
      ensureBalance: this.db.prepare(`
        INSERT OR IGNORE INTO budget_balances (scope_type, scope_key, reserved_micro_usd, committed_micro_usd, reserved_tokens, committed_tokens, updated_ts)
        VALUES (?, ?, 0, 0, 0, 0, ?)
      `),
      getBalance: this.db.prepare(`
        SELECT reserved_micro_usd, committed_micro_usd, reserved_tokens, committed_tokens
        FROM budget_balances
        WHERE scope_type = ? AND scope_key = ?
      `),
      addReserved: this.db.prepare(`
        UPDATE budget_balances
        SET reserved_micro_usd = reserved_micro_usd + ?,
            reserved_tokens = reserved_tokens + ?,
            updated_ts = ?
        WHERE scope_type = ? AND scope_key = ?
      `),
      settleReservedToCommitted: this.db.prepare(`
        UPDATE budget_balances
        SET reserved_micro_usd = MAX(0, reserved_micro_usd - ?),
            committed_micro_usd = committed_micro_usd + ?,
            reserved_tokens = MAX(0, reserved_tokens - ?),
            committed_tokens = committed_tokens + ?,
            updated_ts = ?
        WHERE scope_type = ? AND scope_key = ?
      `),
      releaseReserved: this.db.prepare(`
        UPDATE budget_balances
        SET reserved_micro_usd = MAX(0, reserved_micro_usd - ?),
            reserved_tokens = MAX(0, reserved_tokens - ?),
            updated_ts = ?
        WHERE scope_type = ? AND scope_key = ?
      `),
      insertReservation: this.db.prepare(`
        INSERT INTO budget_reservations (
          reservation_id, session_id, turn_idx, org_id, role_id, day_key,
          reserved_micro_usd, reserved_tokens, status, created_ts
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'RESERVED', ?)
      `),
      getReservation: this.db.prepare(`
        SELECT * FROM budget_reservations WHERE reservation_id = ?
      `),
      markCommitted: this.db.prepare(`
        UPDATE budget_reservations
        SET actual_micro_usd = ?, actual_tokens = ?,
            refunded_micro_usd = ?, refunded_tokens = ?,
            status = 'COMMITTED', settled_ts = ?
        WHERE reservation_id = ?
      `),
      markRefunded: this.db.prepare(`
        UPDATE budget_reservations
        SET actual_micro_usd = 0, actual_tokens = 0,
            refunded_micro_usd = reserved_micro_usd,
            refunded_tokens = reserved_tokens,
            status = 'REFUNDED', settled_ts = ?
        WHERE reservation_id = ?
      `),
      insertLedger: this.db.prepare(`
        INSERT INTO cost_ledger_chain (
          seq, ts_ms, event_type, session_id, reservation_id, org_id, role_id,
          delta_micro_usd, delta_tokens, reason_code, payload_json, prev_hash, entry_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `),
      getChainHead: this.db.prepare(`
        SELECT seq, entry_hash FROM cost_ledger_chain ORDER BY seq DESC LIMIT 1
      `),
      getAllChain: this.db.prepare(`
        SELECT * FROM cost_ledger_chain ORDER BY seq ASC
      `),
      insertCheckpoint: this.db.prepare(`
        INSERT OR REPLACE INTO session_checkpoints (
          checkpoint_id, session_id, org_id, role_id, turn_idx,
          halt_reason, signal_triggered, spent_micro_usd, spent_tokens,
          state_hash, checkpoint_json, created_ts
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `),
      getSessionCheckpoints: this.db.prepare(`
        SELECT * FROM session_checkpoints WHERE session_id = ? ORDER BY turn_idx DESC
      `),
      countChain: this.db.prepare('SELECT COUNT(*) AS cnt FROM cost_ledger_chain'),
      countReservations: this.db.prepare('SELECT COUNT(*) AS cnt FROM budget_reservations'),
      countCheckpoints: this.db.prepare('SELECT COUNT(*) AS cnt FROM session_checkpoints')
    };
  }

  _syncChainHead() {
    const head = this._stmts.getChainHead.get();
    if (head) {
      this._lastSeq = Number(head.seq);
      this._lastHash = String(head.entry_hash);
    } else {
      this._lastSeq = 0;
      this._lastHash = GENESIS_HASH;
    }
  }

  _appendLedgerEntry({
    tsMs = Date.now(),
    eventType,
    sessionId = '',
    reservationId = '',
    orgId = '',
    roleId = '',
    deltaMicroUsd = 0,
    deltaTokens = 0,
    reasonCode = 'OK',
    payload = {}
  }) {
    if (!this.auditChain) return null;
    const seq = this._lastSeq + 1;
    const prevHash = this._lastHash;
    const payloadJson = canonicalJson(payload);
    const preimage = [
      prevHash,
      seq,
      tsMs,
      eventType,
      sessionId,
      reservationId,
      orgId,
      roleId,
      deltaMicroUsd,
      deltaTokens,
      reasonCode,
      payloadJson
    ].join('|');
    const entryHash = sha256Hex(preimage);

    this._stmts.insertLedger.run(
      seq,
      tsMs,
      eventType,
      sessionId,
      reservationId,
      orgId,
      roleId,
      deltaMicroUsd,
      deltaTokens,
      reasonCode,
      payloadJson,
      prevHash,
      entryHash
    );

    this._lastSeq = seq;
    this._lastHash = entryHash;
    return { seq, entryHash, prevHash };
  }

  /**
   * Configures explicit hard & soft budget limits for any of the 5 scopes:
   * 'per_request' | 'per_session' | 'per_role' | 'per_org' | 'per_day'
   */
  setScopePolicy(scopeType, scopeKey, policy) {
    const base = this.defaultCaps[scopeType] || DEFAULT_POLICY_CAPS.per_session;
    const hardMicro = Math.round(policy.hard_micro_usd ?? (policy.hard_usd !== undefined ? usdToMicroUsd(policy.hard_usd) : base.hard_micro_usd));
    const softMicro = Math.round(policy.soft_micro_usd ?? (policy.soft_usd !== undefined ? usdToMicroUsd(policy.soft_usd) : Math.round(hardMicro * 0.65)));
    const hardTokens = Math.round(policy.hard_tokens ?? base.hard_tokens);
    const maxOutputTokens = Math.round(policy.max_output_tokens ?? (base.max_output_tokens || 4096));

    this._stmts.upsertPolicy.run(scopeType, scopeKey, softMicro, hardMicro, hardTokens, maxOutputTokens);
  }

  getScopePolicy(scopeType, scopeKey) {
    const row = this._stmts.getPolicy.get(scopeType, scopeKey);
    if (row) {
      return {
        soft_micro_usd: Number(row.soft_micro_usd),
        hard_micro_usd: Number(row.hard_micro_usd),
        hard_tokens: Number(row.hard_tokens),
        max_output_tokens: Number(row.max_output_tokens)
      };
    }
    const base = this.defaultCaps[scopeType];
    return {
      soft_micro_usd: base.soft_micro_usd,
      hard_micro_usd: base.hard_micro_usd,
      hard_tokens: base.hard_tokens,
      max_output_tokens: base.max_output_tokens || 4096
    };
  }

  getScopeBalance(scopeType, scopeKey) {
    const row = this._stmts.getBalance.get(scopeType, scopeKey);
    if (!row) {
      return {
        reserved_micro_usd: 0,
        committed_micro_usd: 0,
        reserved_tokens: 0,
        committed_tokens: 0
      };
    }
    return {
      reserved_micro_usd: Number(row.reserved_micro_usd),
      committed_micro_usd: Number(row.committed_micro_usd),
      reserved_tokens: Number(row.reserved_tokens),
      committed_tokens: Number(row.committed_tokens)
    };
  }

  _buildScopeKeys({ sessionId, orgId, roleId, dayKey }) {
    return [
      { scopeType: 'per_session', scopeKey: sessionId },
      { scopeType: 'per_role', scopeKey: `${orgId}:${roleId}` },
      { scopeType: 'per_org', scopeKey: orgId },
      { scopeType: 'per_day', scopeKey: `${orgId}:${dayKey}` }
    ];
  }

  /**
   * Atomically checks all 5 budget scopes (`per_request`, `per_session`, `per_role`, `per_org`, `per_day`)
   * and reserves funds & tokens inside an IMMEDIATE SQLite transaction.
   */
  reserveBudget({
    sessionId,
    orgId,
    roleId,
    dayKey,
    turnIdx,
    estimatedMicroUsd,
    estimatedTokens,
    requestedOutputTokens = 0,
    tsMs = Date.now()
  }) {
    const estMicro = Math.max(0, Math.round(estimatedMicroUsd));
    const estTokens = Math.max(0, Math.round(estimatedTokens));
    const reqOut = Math.max(0, Math.round(requestedOutputTokens));

    // Check per_request stateless cap first (still inside transaction for consistency)
    const reqPolicy = this.getScopePolicy('per_request', sessionId);
    const statefulScopes = this._buildScopeKeys({ sessionId, orgId, roleId, dayKey });

    let violation = null;
    let downgradeRecommended = false;
    let softCapScope = null;
    let sessionUtilizationPct = 0;

    this.db.exec('BEGIN IMMEDIATE');
    try {
      // 1. Validate per_request hard ceilings
      if (estMicro > reqPolicy.hard_micro_usd) {
        violation = {
          violatedScope: 'per_request',
          metric: 'usd',
          projected: estMicro,
          cap: reqPolicy.hard_micro_usd
        };
      } else if (estTokens > reqPolicy.hard_tokens) {
        violation = {
          violatedScope: 'per_request',
          metric: 'tokens',
          projected: estTokens,
          cap: reqPolicy.hard_tokens
        };
      } else if (reqOut > reqPolicy.max_output_tokens) {
        violation = {
          violatedScope: 'per_request',
          metric: 'max_output_tokens',
          projected: reqOut,
          cap: reqPolicy.max_output_tokens
        };
      }

      if (!violation && estMicro >= reqPolicy.soft_micro_usd) {
        downgradeRecommended = true;
        softCapScope = 'per_request';
      }

      // 2. Validate stateful scopes (per_session, per_role, per_org, per_day)
      if (!violation) {
        for (const s of statefulScopes) {
          this._stmts.ensureBalance.run(s.scopeType, s.scopeKey, tsMs);
          const bal = this.getScopeBalance(s.scopeType, s.scopeKey);
          const pol = this.getScopePolicy(s.scopeType, s.scopeKey);

          const projectedMicro = bal.committed_micro_usd + bal.reserved_micro_usd + estMicro;
          const projectedTokens = bal.committed_tokens + bal.reserved_tokens + estTokens;

          if (s.scopeType === 'per_session') {
            sessionUtilizationPct = pol.hard_micro_usd > 0
              ? Number(((projectedMicro / pol.hard_micro_usd) * 100).toFixed(2))
              : 100;
          }

          if (projectedMicro > pol.hard_micro_usd) {
            violation = {
              violatedScope: s.scopeType,
              scopeKey: s.scopeKey,
              metric: 'usd',
              projected: projectedMicro,
              cap: pol.hard_micro_usd
            };
            break;
          }
          if (projectedTokens > pol.hard_tokens) {
            violation = {
              violatedScope: s.scopeType,
              scopeKey: s.scopeKey,
              metric: 'tokens',
              projected: projectedTokens,
              cap: pol.hard_tokens
            };
            break;
          }

          if (projectedMicro >= pol.soft_micro_usd) {
            downgradeRecommended = true;
            if (!softCapScope) softCapScope = s.scopeType;
          }
        }
      }

      if (violation) {
        this.db.exec('ROLLBACK');
        // Record tamper-evident audit entry for the rejected reservation
        this._appendLedgerEntry({
          tsMs,
          eventType: 'BREAKER_HALT',
          sessionId,
          reservationId: '',
          orgId,
          roleId,
          deltaMicroUsd: 0,
          deltaTokens: 0,
          reasonCode: 'HARD_BUDGET_CAP_REACHED',
          payload: {
            turn_idx: turnIdx,
            violated_scope: violation.violatedScope,
            metric: violation.metric,
            projected: violation.projected,
            cap: violation.cap
          }
        });
        return {
          allowed: false,
          code: 'HARD_BUDGET_CAP_REACHED',
          violatedScope: violation.violatedScope,
          metric: violation.metric,
          projected: violation.projected,
          cap: violation.cap,
          downgradeRecommended: true
        };
      }

      // 3. Atomically reserve across all 4 stateful scopes
      this._resSeq += 1;
      const reservationId = `res_${sessionId}_${turnIdx}_${this._resSeq}`;
      for (const s of statefulScopes) {
        this._stmts.addReserved.run(estMicro, estTokens, tsMs, s.scopeType, s.scopeKey);
      }
      this._stmts.insertReservation.run(
        reservationId,
        sessionId,
        turnIdx,
        orgId,
        roleId,
        dayKey,
        estMicro,
        estTokens,
        tsMs
      );

      this._appendLedgerEntry({
        tsMs,
        eventType: 'RESERVE',
        sessionId,
        reservationId,
        orgId,
        roleId,
        deltaMicroUsd: estMicro,
        deltaTokens: estTokens,
        reasonCode: downgradeRecommended ? 'SOFT_CAP_DOWNGRADE' : 'OK',
        payload: {
          turn_idx: turnIdx,
          soft_cap_scope: softCapScope,
          session_utilization_pct: sessionUtilizationPct
        }
      });

      this.db.exec('COMMIT');
      return {
        allowed: true,
        code: 'RESERVED',
        reservationId,
        reservedMicroUsd: estMicro,
        reservedTokens: estTokens,
        downgradeRecommended,
        softCapScope,
        sessionUtilizationPct
      };
    } catch (err) {
      try { this.db.exec('ROLLBACK'); } catch { /* noop */ }
      throw err;
    }
  }

  /**
   * Atomically commits actual turn spend & tokens and refunds any unused reservation headroom.
   */
  commitActualUsage({
    reservationId,
    actualMicroUsd,
    actualTokens,
    tsMs = Date.now()
  }) {
    const actMicro = Math.max(0, Math.round(actualMicroUsd));
    const actTokens = Math.max(0, Math.round(actualTokens));

    this.db.exec('BEGIN IMMEDIATE');
    try {
      const res = this._stmts.getReservation.get(reservationId);
      if (!res) {
        throw new Error(`Reservation not found: ${reservationId}`);
      }
      if (res.status !== 'RESERVED') {
        throw new Error(`Reservation ${reservationId} already settled with status=${res.status}`);
      }

      const reservedMicro = Number(res.reserved_micro_usd);
      const reservedTokens = Number(res.reserved_tokens);
      const refundedMicro = Math.max(0, reservedMicro - actMicro);
      const refundedTokens = Math.max(0, reservedTokens - actTokens);

      const scopes = this._buildScopeKeys({
        sessionId: res.session_id,
        orgId: res.org_id,
        roleId: res.role_id,
        dayKey: res.day_key
      });

      for (const s of scopes) {
        this._stmts.settleReservedToCommitted.run(
          reservedMicro,
          actMicro,
          reservedTokens,
          actTokens,
          tsMs,
          s.scopeType,
          s.scopeKey
        );
      }

      this._stmts.markCommitted.run(
        actMicro,
        actTokens,
        refundedMicro,
        refundedTokens,
        tsMs,
        reservationId
      );

      this._appendLedgerEntry({
        tsMs,
        eventType: 'COMMIT',
        sessionId: res.session_id,
        reservationId,
        orgId: res.org_id,
        roleId: res.role_id,
        deltaMicroUsd: actMicro,
        deltaTokens: actTokens,
        reasonCode: refundedMicro > 0 ? 'COMMIT_WITH_UNUSED_REFUND' : 'COMMIT_EXACT',
        payload: {
          turn_idx: Number(res.turn_idx),
          reserved_micro_usd: reservedMicro,
          actual_micro_usd: actMicro,
          refunded_micro_usd: refundedMicro,
          refunded_tokens: refundedTokens
        }
      });

      this.db.exec('COMMIT');
      return {
        status: 'COMMITTED',
        reservationId,
        actualMicroUsd: actMicro,
        actualTokens: actTokens,
        refundedMicroUsd: refundedMicro,
        refundedTokens: refundedTokens
      };
    } catch (err) {
      try { this.db.exec('ROLLBACK'); } catch { /* noop */ }
      throw err;
    }
  }

  /**
   * Atomically refunds an entire unused reservation (e.g., cancelled turn or pre-call breaker halt).
   */
  refundUnused({ reservationId, reason = 'CALL_ABORTED', tsMs = Date.now() }) {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const res = this._stmts.getReservation.get(reservationId);
      if (!res) {
        throw new Error(`Reservation not found: ${reservationId}`);
      }
      if (res.status !== 'RESERVED') {
        throw new Error(`Reservation ${reservationId} already settled with status=${res.status}`);
      }

      const reservedMicro = Number(res.reserved_micro_usd);
      const reservedTokens = Number(res.reserved_tokens);
      const scopes = this._buildScopeKeys({
        sessionId: res.session_id,
        orgId: res.org_id,
        roleId: res.role_id,
        dayKey: res.day_key
      });

      for (const s of scopes) {
        this._stmts.releaseReserved.run(reservedMicro, reservedTokens, tsMs, s.scopeType, s.scopeKey);
      }

      this._stmts.markRefunded.run(tsMs, reservationId);

      this._appendLedgerEntry({
        tsMs,
        eventType: 'REFUND',
        sessionId: res.session_id,
        reservationId,
        orgId: res.org_id,
        roleId: res.role_id,
        deltaMicroUsd: -reservedMicro,
        deltaTokens: -reservedTokens,
        reasonCode: reason,
        payload: {
          turn_idx: Number(res.turn_idx),
          refunded_micro_usd: reservedMicro,
          refunded_tokens: reservedTokens
        }
      });

      this.db.exec('COMMIT');
      return {
        status: 'REFUNDED',
        reservationId,
        refundedMicroUsd: reservedMicro,
        refundedTokens: reservedTokens
      };
    } catch (err) {
      try { this.db.exec('ROLLBACK'); } catch { /* noop */ }
      throw err;
    }
  }

  /**
   * Saves a deterministic state checkpoint upon breaker halt so operators can inspect or resume safely.
   */
  saveCheckpoint({
    sessionId,
    orgId,
    roleId,
    turnIdx,
    haltReason,
    signalTriggered,
    spentMicroUsd,
    spentTokens,
    stateSnapshot,
    tsMs = Date.now()
  }) {
    const checkpointJson = canonicalJson(stateSnapshot);
    const stateHash = sha256Hex(checkpointJson);
    const checkpointId = `chk_${sha256Hex(`${sessionId}|${turnIdx}|${haltReason}|${stateHash}`).slice(0, 16)}`;

    this._stmts.insertCheckpoint.run(
      checkpointId,
      sessionId,
      orgId,
      roleId,
      turnIdx,
      haltReason,
      signalTriggered,
      Math.round(spentMicroUsd),
      Math.round(spentTokens),
      stateHash,
      checkpointJson,
      tsMs
    );

    this._appendLedgerEntry({
      tsMs,
      eventType: 'CHECKPOINT_HALT',
      sessionId,
      reservationId: '',
      orgId,
      roleId,
      deltaMicroUsd: 0,
      deltaTokens: 0,
      reasonCode: haltReason,
      payload: {
        checkpoint_id: checkpointId,
        signal_triggered: signalTriggered,
        turn_idx: turnIdx,
        spent_usd: microUsdToUsd(spentMicroUsd),
        state_hash: stateHash
      }
    });

    return { checkpointId, stateHash, haltReason, signalTriggered };
  }

  getCheckpoints(sessionId) {
    return this._stmts.getSessionCheckpoints.all(sessionId).map(r => ({
      checkpoint_id: r.checkpoint_id,
      session_id: r.session_id,
      org_id: r.org_id,
      role_id: r.role_id,
      turn_idx: Number(r.turn_idx),
      halt_reason: r.halt_reason,
      signal_triggered: r.signal_triggered,
      spent_micro_usd: Number(r.spent_micro_usd),
      spent_usd: microUsdToUsd(Number(r.spent_micro_usd)),
      spent_tokens: Number(r.spent_tokens),
      state_hash: r.state_hash,
      state: JSON.parse(r.checkpoint_json)
    }));
  }

  /**
   * Cryptographically verifies the entire SHA-256 tamper-evident cost_ledger_chain from genesis.
   */
  verifyLedgerIntegrity() {
    const rows = this._stmts.getAllChain.all();
    let expectedPrev = GENESIS_HASH;
    let expectedSeq = 1;

    for (const row of rows) {
      const seq = Number(row.seq);
      if (seq !== expectedSeq) {
        return {
          valid: false,
          checkedEntries: expectedSeq - 1,
          brokenAtSeq: seq,
          reason: 'SEQUENCE_GAP'
        };
      }
      if (row.prev_hash !== expectedPrev) {
        return {
          valid: false,
          checkedEntries: expectedSeq - 1,
          brokenAtSeq: seq,
          reason: 'PREV_HASH_MISMATCH'
        };
      }
      const preimage = [
        row.prev_hash,
        seq,
        Number(row.ts_ms),
        row.event_type,
        row.session_id,
        row.reservation_id,
        row.org_id,
        row.role_id,
        Number(row.delta_micro_usd),
        Number(row.delta_tokens),
        row.reason_code,
        row.payload_json
      ].join('|');
      const recomputed = sha256Hex(preimage);
      if (recomputed !== row.entry_hash) {
        return {
          valid: false,
          checkedEntries: expectedSeq - 1,
          brokenAtSeq: seq,
          reason: 'ENTRY_HASH_MISMATCH'
        };
      }
      expectedPrev = row.entry_hash;
      expectedSeq += 1;
    }

    return {
      valid: true,
      checkedEntries: rows.length,
      headHash: expectedPrev
    };
  }

  getStats() {
    return {
      chain_entries: Number(this._stmts.countChain.get().cnt),
      reservations: Number(this._stmts.countReservations.get().cnt),
      checkpoints: Number(this._stmts.countCheckpoints.get().cnt),
      head_hash: this._lastHash
    };
  }

  close() {
    if (this.db) {
      this.db.close();
      this.db = null;
    }
  }
}
