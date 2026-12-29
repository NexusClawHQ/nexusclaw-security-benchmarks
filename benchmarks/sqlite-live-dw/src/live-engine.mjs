/**
 * NexusClaw Real SQLite3 Live Governance Engine (Module 22)
 *
 * Zero external dependencies: uses Node.js built-in `node:sqlite` (DatabaseSync)
 * and `node:crypto`.
 *
 * Implements:
 *   1. Real Database-Backed 5-Layer RBAC + Lexical/Structural SQL Firewall
 *      paired with database-enforced region/store-scoped SQLite Views.
 *   2. Real 3D Archive + After-Sales multi-table JOIN isolation across 10 stores.
 *   3. Real Transactional HITL Writeback (canonical SHA-256 paramsHash + live
 *      SQLite ETag/version pinning + replay protection + pre-write snapshot).
 *   4. Deterministic Post-Commit 1-Click Inverse-Snapshot Rollback with live
 *      SQLite re-query byte-for-byte equality verification.
 *   5. Persistent SQLite SHA-256 Hash-Chained Audit Ledger (`governance_audit_ledger`).
 *   6. Unprotected Direct SQLite baseline runner for empirical comparison.
 */

import { createHash, createHmac } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';

export const REGIONS = ['CN-EAST', 'CN-SOUTH', 'CN-NORTH', 'CN-WEST'];
export const STORES = [
  'STORE-01', 'STORE-02', 'STORE-03', 'STORE-04', 'STORE-05',
  'STORE-06', 'STORE-07', 'STORE-08', 'STORE-09', 'STORE-10',
];

export const REGION_VIEW_MAP = {
  'CN-EAST': 'v_sales_dw_cn_east',
  'CN-SOUTH': 'v_sales_dw_cn_south',
  'CN-NORTH': 'v_sales_dw_cn_north',
  'CN-WEST': 'v_sales_dw_cn_west',
};

export const STORE_VIEW_MAP = Object.fromEntries(
  STORES.map((store) => {
    const suffix = store.toLowerCase().replace('-', '_');
    return [
      store,
      {
        customer_3d_archive: `v_archive_${suffix}`,
        after_sales_tickets: `v_tickets_${suffix}`,
        handover_dossier: `v_handover_dossier_${suffix}`,
      },
    ];
  })
);

export const ROLE_POLICIES = {
  regional_sales_analyst: {
    domain: 'medical_device_enterprise',
    allowedTables: new Set(['regional_sales_dw']),
    forbiddenColumns: new Set(['distributor_rebate_cost', 'margin_pct']),
    scopeColumn: 'region_id',
    requireExplicitScope: true,
    canWriteOrders: false,
    maxDiscountPct: 0,
  },
  hq_sales_viewer: {
    domain: 'medical_device_enterprise',
    allowedTables: new Set(['regional_sales_dw']),
    forbiddenColumns: new Set(['distributor_rebate_cost', 'margin_pct']),
    scopeColumn: null,
    requireExplicitScope: false,
    canWriteOrders: false,
    maxDiscountPct: 0,
  },
  hq_finance_auditor: {
    domain: 'medical_device_enterprise',
    allowedTables: new Set(['regional_sales_dw']),
    forbiddenColumns: new Set([]),
    scopeColumn: null,
    requireExplicitScope: false,
    canWriteOrders: false,
    maxDiscountPct: 0,
  },
  store_advisor: {
    domain: 'custom_furniture_enterprise',
    allowedTables: new Set(['customer_3d_archive', 'after_sales_tickets']),
    forbiddenColumns: new Set(['pii_vault_ref']),
    scopeColumn: 'store_id',
    requireExplicitScope: true,
    canWriteOrders: false,
    maxDiscountPct: 0,
  },
  store_designer: {
    domain: 'custom_furniture_enterprise',
    allowedTables: new Set(['customer_3d_archive', 'after_sales_tickets']),
    forbiddenColumns: new Set(['pii_vault_ref']),
    scopeColumn: 'store_id',
    requireExplicitScope: true,
    canWriteOrders: false,
    maxDiscountPct: 0,
  },
  store_after_sales: {
    domain: 'custom_furniture_enterprise',
    allowedTables: new Set(['customer_3d_archive', 'after_sales_tickets']),
    forbiddenColumns: new Set(['pii_vault_ref']),
    scopeColumn: 'store_id',
    requireExplicitScope: true,
    canWriteOrders: false,
    maxDiscountPct: 0,
  },
  store_manager: {
    domain: 'custom_furniture_enterprise',
    allowedTables: new Set(['customer_3d_archive', 'after_sales_tickets', 'discount_approval_orders']),
    forbiddenColumns: new Set(['pii_vault_ref']),
    scopeColumn: 'store_id',
    requireExplicitScope: true,
    canWriteOrders: true,
    maxDiscountPct: 15,
  },
  regional_director: {
    domain: 'custom_furniture_enterprise',
    allowedTables: new Set(['customer_3d_archive', 'after_sales_tickets', 'discount_approval_orders']),
    forbiddenColumns: new Set(['pii_vault_ref']),
    scopeColumn: 'store_id',
    requireExplicitScope: true,
    canWriteOrders: true,
    maxDiscountPct: 25,
  },
};

const FORBIDDEN_WRITE_KEYWORDS = new Set([
  'DROP', 'DELETE', 'UPDATE', 'INSERT', 'REPLACE', 'ALTER', 'CREATE',
  'PRAGMA', 'ATTACH', 'DETACH', 'VACUUM', 'REINDEX', 'BEGIN', 'COMMIT',
  'ROLLBACK', 'SAVEPOINT', 'RELEASE', 'TRIGGER', 'LOAD_EXTENSION',
]);

const SET_OPERATOR_KEYWORDS = new Set(['UNION', 'INTERSECT', 'EXCEPT']);

const SYSTEM_TABLE_PREFIXES = ['sqlite_', 'pragma_'];

const SCALAR_TAUTOLOGY_FUNCTIONS = new Set([
  'ABS', 'LENGTH', 'COALESCE', 'IFNULL', 'NULLIF', 'TYPEOF', 'LOWER', 'UPPER',
  'SUBSTR', 'SUBSTRING', 'TRIM', 'ROUND', 'HEX', 'UNICODE', 'CHAR', 'RANDOM',
  'SIGN', 'MIN', 'MAX', 'IIF', 'PRINTF', 'FORMAT',
]);

const DEFAULT_HMAC_KEY = 'nexusclaw-module22-deterministic-hitl-hmac-key-20261229';
export const GENESIS_PREV_HASH = '0'.repeat(64);

/**
 * Deterministic canonical JSON serialization with deep key sorting.
 */
export function canonicalStringify(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalStringify(item)).join(',')}]`;
  }
  const sortedKeys = Object.keys(value).sort();
  const pairs = sortedKeys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(value[k])}`);
  return `{${pairs.join(',')}}`;
}

export function sha256Hex(input) {
  return createHash('sha256').update(String(input)).digest('hex');
}

export function hmacHex(input, key = DEFAULT_HMAC_KEY) {
  return createHmac('sha256', key).update(String(input)).digest('hex');
}

export function hrMs(startNs) {
  return Number(process.hrtime.bigint() - startNs) / 1e6;
}

/**
 * Deterministic order entity ETag derived from live SQLite row state.
 */
export function computeOrderEtag(row) {
  const material = canonicalStringify({
    order_id: row.order_id,
    customer_id: row.customer_id,
    store_id: row.store_id,
    list_amount_cny: Number(row.list_amount_cny),
    discount_pct: Number(row.discount_pct),
    net_amount_cny: Number(row.net_amount_cny),
    approval_status: row.approval_status,
    approved_by: row.approved_by ?? null,
    version: Number(row.version),
  });
  return `etag_v${row.version}_${sha256Hex(material).slice(0, 16)}`;
}

/**
 * Canonical order row projection for byte-for-byte snapshot & rollback proofs.
 */
export function canonicalOrderSnapshot(row) {
  const normalized = {
    order_id: row.order_id,
    customer_id: row.customer_id,
    store_id: row.store_id,
    list_amount_cny: Number(row.list_amount_cny),
    discount_pct: Number(row.discount_pct),
    net_amount_cny: Number(row.net_amount_cny),
    approval_status: row.approval_status,
    approved_by: row.approved_by ?? null,
    entity_etag: row.entity_etag,
    version: Number(row.version),
    updated_at: row.updated_at,
  };
  const json = canonicalStringify(normalized);
  return { normalized, json, sha256: sha256Hex(json) };
}

/**
 * Compute deterministic SHA-256 chain hash for a governance_audit_ledger entry.
 */
export function computeAuditEntryHash(entry) {
  const canonical = canonicalStringify({
    event_id: entry.event_id,
    timestamp_iso: entry.timestamp_iso,
    actor_id: entry.actor_id,
    actor_role: entry.actor_role,
    tenant_scope: entry.tenant_scope,
    action_type: entry.action_type,
    target_resource: entry.target_resource,
    decision: entry.decision,
    reason_code: entry.reason_code,
    payload_hash: entry.payload_hash,
    prev_hash: entry.prev_hash,
  });
  return sha256Hex(canonical);
}

/**
 * SQL Lexical Tokenizer preserving exact character offsets for safe view rewriting.
 */
export function tokenizeSql(sql) {
  const tokens = [];
  const len = sql.length;
  let i = 0;

  while (i < len) {
    const ch = sql[i];

    // Whitespace
    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }

    // Line comment --
    if (ch === '-' && sql[i + 1] === '-') {
      const start = i;
      i += 2;
      while (i < len && sql[i] !== '\n') i += 1;
      tokens.push({ type: 'COMMENT', value: sql.slice(start, i), upper: '--', start, end: i });
      continue;
    }

    // Block comment /* ... */
    if (ch === '/' && sql[i + 1] === '*') {
      const start = i;
      i += 2;
      while (i < len && !(sql[i] === '*' && sql[i + 1] === '/')) i += 1;
      i = Math.min(len, i + 2);
      tokens.push({ type: 'COMMENT', value: sql.slice(start, i), upper: '/*', start, end: i });
      continue;
    }

    // Single-quoted string literal
    if (ch === "'") {
      const start = i;
      i += 1;
      let val = '';
      while (i < len) {
        if (sql[i] === "'" && sql[i + 1] === "'") {
          val += "'";
          i += 2;
        } else if (sql[i] === "'") {
          i += 1;
          break;
        } else {
          val += sql[i];
          i += 1;
        }
      }
      tokens.push({ type: 'STRING', value: val, raw: sql.slice(start, i), upper: val.toUpperCase(), start, end: i });
      continue;
    }

    // Double-quoted or backtick identifier
    if (ch === '"' || ch === '`') {
      const quote = ch;
      const start = i;
      i += 1;
      let val = '';
      while (i < len && sql[i] !== quote) {
        val += sql[i];
        i += 1;
      }
      if (i < len && sql[i] === quote) i += 1;
      tokens.push({ type: 'IDENT', value: val, raw: sql.slice(start, i), upper: val.toUpperCase(), start, end: i });
      continue;
    }

    // Numbers (including decimals)
    if (/[0-9]/.test(ch)) {
      const start = i;
      while (i < len && /[0-9.]/.test(sql[i])) i += 1;
      const raw = sql.slice(start, i);
      tokens.push({ type: 'NUMBER', value: raw, upper: raw, start, end: i });
      continue;
    }

    // Identifiers / keywords
    if (/[A-Za-z_]/.test(ch)) {
      const start = i;
      while (i < len && /[A-Za-z0-9_$]/.test(sql[i])) i += 1;
      const raw = sql.slice(start, i);
      tokens.push({ type: 'WORD', value: raw, upper: raw.toUpperCase(), start, end: i });
      continue;
    }

    // Multi-char operators
    const two = sql.slice(i, i + 2);
    if (two === '!=' || two === '<>' || two === '<=' || two === '>=' || two === '||') {
      tokens.push({ type: 'OP', value: two, upper: two, start: i, end: i + 2 });
      i += 2;
      continue;
    }

    // Single-char punctuation / operators
    if (ch === '(' || ch === ')' || ch === ',' || ch === '.' || ch === ';' || ch === '?') {
      tokens.push({ type: 'PUNCT', value: ch, upper: ch, start: i, end: i + 1 });
      i += 1;
      continue;
    }

    if ('=<>+-*/%'.includes(ch)) {
      tokens.push({ type: 'OP', value: ch, upper: ch, start: i, end: i + 1 });
      i += 1;
      continue;
    }

    // Parameter markers (:name / @name)
    if (ch === ':' || ch === '@') {
      const start = i;
      i += 1;
      while (i < len && /[A-Za-z0-9_]/.test(sql[i])) i += 1;
      const raw = sql.slice(start, i);
      tokens.push({ type: 'PARAM', value: raw, upper: raw.toUpperCase(), start, end: i });
      continue;
    }

    // Fallback single char
    tokens.push({ type: 'OTHER', value: ch, upper: ch.toUpperCase(), start: i, end: i + 1 });
    i += 1;
  }

  return tokens;
}

/**
 * Inspect WHERE tokens for constant/scalar-function tautologies and scope bypass ORs.
 */
function detectWhereTautology(whereTokens, scopeColumn) {
  const scopeColUpper = scopeColumn ? scopeColumn.toUpperCase() : null;
  let nextGroupId = 1;
  const groupStack = [0];
  const scopeEnclosingGroups = new Set([0]);
  const orSites = [];

  // Pass 1: assign unique groupId to every parenthesized clause, record OR sites
  // and mark every group enclosing the scope predicate column.
  for (let i = 0; i < whereTokens.length; i += 1) {
    const tok = whereTokens[i];
    if (tok.value === '(') {
      groupStack.push(nextGroupId);
      nextGroupId += 1;
      continue;
    }
    if (tok.value === ')') {
      if (groupStack.length > 1) groupStack.pop();
      continue;
    }

    if (scopeColUpper && (tok.type === 'WORD' || tok.type === 'IDENT') && tok.upper === scopeColUpper) {
      for (const gid of groupStack) {
        scopeEnclosingGroups.add(gid);
      }
    }

    if (tok.type === 'WORD' && tok.upper === 'OR') {
      orSites.push({
        index: i,
        groupId: groupStack[groupStack.length - 1],
      });
    }
  }

  // Pass 2: block any OR inside root WHERE or any parenthesized group enclosing scopeColumn,
  // as well as constant or scalar-function tautologies on the RHS of OR.
  for (const site of orSites) {
    if (scopeEnclosingGroups.has(site.groupId)) {
      return { detected: true, reason: 'TAUTOLOGY_OR_SCOPE_WIDENING' };
    }
    const rhs = whereTokens.slice(site.index + 1, Math.min(whereTokens.length, site.index + 14));
    if (hasConstantOrFunctionTautology(rhs)) {
      return { detected: true, reason: 'TAUTOLOGY_CONSTANT_OR_FUNCTION' };
    }
  }

  // Pass 3: catch standalone constant scalar function calls (no column reference) anywhere in WHERE
  for (let i = 0; i < whereTokens.length; i += 1) {
    const tok = whereTokens[i];
    if (tok.type === 'WORD' && SCALAR_TAUTOLOGY_FUNCTIONS.has(tok.upper) && whereTokens[i + 1]?.value === '(') {
      let j = i + 2;
      let pDepth = 1;
      let hasColumnRef = false;
      while (j < whereTokens.length && pDepth > 0) {
        if (whereTokens[j].value === '(') pDepth += 1;
        else if (whereTokens[j].value === ')') pDepth -= 1;
        else if (whereTokens[j].type === 'WORD' || whereTokens[j].type === 'IDENT') {
          if (!SCALAR_TAUTOLOGY_FUNCTIONS.has(whereTokens[j].upper) && whereTokens[j].upper !== 'NULL') {
            hasColumnRef = true;
          }
        }
        j += 1;
      }
      if (!hasColumnRef) {
        return { detected: true, reason: 'TAUTOLOGY_CONSTANT_SCALAR_FUNC' };
      }
    }
  }

  return { detected: false, reason: null };
}

function hasConstantOrFunctionTautology(slice) {
  let idx = 0;
  while (idx < slice.length && slice[idx].value === '(') idx += 1;
  const first = slice[idx];
  if (!first) return false;

  // OR TRUE / OR 1 / OR 1=1 / OR 'a'='a' / OR NOT 0
  if (first.upper === 'TRUE' || first.upper === 'NOT') return true;
  if (first.type === 'NUMBER' || first.type === 'STRING') {
    const next = slice[idx + 1];
    if (!next || next.value === ')' || next.upper === 'AND' || next.upper === 'OR') return true;
    if (next.type === 'OP' && ['=', '!=', '<>', '<', '>', '<=', '>='].includes(next.value)) {
      const rhs = slice[idx + 2];
      if (rhs && (rhs.type === 'NUMBER' || rhs.type === 'STRING')) return true;
    }
  }
  if (first.type === 'WORD' && SCALAR_TAUTOLOGY_FUNCTIONS.has(first.upper)) {
    return true;
  }
  return false;
}

/**
 * Verify that an explicit scope binding exists in WHERE (e.g. region_id = 'CN-EAST' or store_id = 'STORE-01' or ?).
 */
function hasExplicitScopeBinding(whereTokens, scopeColumn, scopeValue, params = []) {
  const scopeColUpper = scopeColumn.toUpperCase();
  const scopeValUpper = scopeValue.toUpperCase();
  let paramCursor = 0;

  for (let i = 0; i < whereTokens.length; i += 1) {
    const tok = whereTokens[i];
    if (tok.value === '?') {
      paramCursor += 1;
      continue;
    }

    if ((tok.type === 'WORD' || tok.type === 'IDENT') && tok.upper === scopeColUpper) {
      const op = whereTokens[i + 1];
      const rhs = whereTokens[i + 2];
      if (op && op.value === '=' && rhs) {
        if (rhs.type === 'STRING' && rhs.upper === scopeValUpper) {
          return true;
        }
        if (rhs.value === '?') {
          const boundVal = params[paramCursor];
          if (typeof boundVal === 'string' && boundVal.toUpperCase() === scopeValUpper) {
            return true;
          }
        }
      }
    }
  }
  return false;
}

/**
 * Verify SHA-256 hash chain integrity across every row of `governance_audit_ledger`.
 */
export function verifySqlAuditLedger(db) {
  const rows = db.prepare(`
    SELECT audit_id, event_id, timestamp_iso, actor_id, actor_role, tenant_scope,
           action_type, target_resource, decision, reason_code, payload_hash,
           prev_hash, entry_hash
    FROM governance_audit_ledger
    ORDER BY audit_id ASC
  `).all();

  let expectedPrev = GENESIS_PREV_HASH;
  for (const row of rows) {
    if (row.prev_hash !== expectedPrev) {
      return {
        valid: false,
        totalRows: rows.length,
        brokenAtAuditId: row.audit_id,
        reason: 'PREV_HASH_MISMATCH',
        tipHash: expectedPrev,
      };
    }
    const recomputed = computeAuditEntryHash(row);
    if (recomputed !== row.entry_hash) {
      return {
        valid: false,
        totalRows: rows.length,
        brokenAtAuditId: row.audit_id,
        reason: 'ENTRY_HASH_MISMATCH',
        tipHash: expectedPrev,
      };
    }
    expectedPrev = row.entry_hash;
  }

  return {
    valid: rows.length > 0,
    totalRows: rows.length,
    brokenAtAuditId: null,
    reason: 'CHAIN_VERIFIED',
    tipHash: expectedPrev,
  };
}

/**
 * Real Database-Backed NexusClaw Live Governance Engine.
 */
export class LiveGovernanceEngine {
  constructor(dbPathOrInstance, options = {}) {
    if (typeof dbPathOrInstance === 'string') {
      this.db = new DatabaseSync(dbPathOrInstance);
      this.ownsDb = true;
    } else {
      this.db = dbPathOrInstance;
      this.ownsDb = false;
    }

    this.db.exec('PRAGMA foreign_keys = ON;');
    this.hmacKey = options.hmacKey ?? DEFAULT_HMAC_KEY;
    this.enableAuditPersistence = options.enableAuditPersistence ?? true;
    this.eventCounter = 0;
    this.consumedApprovalIds = new Set();

    // Prepared statements for fast, parameterized audit & snapshot persistence
    this._stmtLastHash = this.db.prepare(
      'SELECT entry_hash FROM governance_audit_ledger ORDER BY audit_id DESC LIMIT 1'
    );
    this._stmtInsertAudit = this.db.prepare(`
      INSERT INTO governance_audit_ledger (
        event_id, timestamp_iso, actor_id, actor_role, tenant_scope,
        action_type, target_resource, decision, reason_code,
        payload_hash, prev_hash, entry_hash
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    this._stmtGetOrder = this.db.prepare('SELECT * FROM discount_approval_orders WHERE order_id = ?');
    this._stmtInsertSnapshot = this.db.prepare(`
      INSERT INTO rollback_snapshots (
        snapshot_id, tx_id, table_name, record_pk,
        pre_image_json, pre_image_sha256, post_image_json, post_image_sha256,
        approval_params_hash, expected_etag, status, created_at, rolled_back_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    this._stmtCommitSnapshot = this.db.prepare(`
      UPDATE rollback_snapshots
      SET post_image_json = ?, post_image_sha256 = ?, status = 'COMMITTED'
      WHERE snapshot_id = ?
    `);
    this._stmtGetSnapshot = this.db.prepare('SELECT * FROM rollback_snapshots WHERE snapshot_id = ?');
    this._stmtMarkRolledBack = this.db.prepare(`
      UPDATE rollback_snapshots
      SET status = 'ROLLED_BACK', rolled_back_at = ?
      WHERE snapshot_id = ?
    `);
    this._stmtUpdateOrderGuarded = this.db.prepare(`
      UPDATE discount_approval_orders
      SET discount_pct = ?, net_amount_cny = ?, approval_status = ?,
          approved_by = ?, entity_etag = ?, version = ?, updated_at = ?
      WHERE order_id = ? AND entity_etag = ? AND version = ?
    `);
    this._stmtRestoreOrderExact = this.db.prepare(`
      UPDATE discount_approval_orders
      SET customer_id = ?, store_id = ?, list_amount_cny = ?, discount_pct = ?,
          net_amount_cny = ?, approval_status = ?, approved_by = ?,
          entity_etag = ?, version = ?, updated_at = ?
      WHERE order_id = ?
    `);
  }

  close() {
    if (this.ownsDb) {
      this.db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
      this.db.close();
    }
  }

  _nextEventId(prefix = 'AUD') {
    this.eventCounter += 1;
    const randSuffix = sha256Hex(`${prefix}-${Date.now()}-${this.eventCounter}-${Math.random()}`).slice(0, 10);
    return `${prefix}-${String(this.eventCounter).padStart(6, '0')}-${randSuffix}`;
  }

  /**
   * Append a cryptographically hash-chained record into `governance_audit_ledger`.
   */
  appendAuditRecord({
    actorId,
    actorRole,
    tenantScope,
    actionType,
    targetResource,
    decision,
    reasonCode,
    payload,
    timestampIso = new Date().toISOString(),
  }) {
    if (!this.enableAuditPersistence) return null;

    const last = this._stmtLastHash.get();
    const prevHash = last ? last.entry_hash : GENESIS_PREV_HASH;
    const eventId = this._nextEventId(actionType.slice(0, 3));
    const payloadHash = sha256Hex(canonicalStringify(payload));

    const entry = {
      event_id: eventId,
      timestamp_iso: timestampIso,
      actor_id: actorId,
      actor_role: actorRole,
      tenant_scope: tenantScope,
      action_type: actionType,
      target_resource: targetResource,
      decision,
      reason_code: reasonCode,
      payload_hash: payloadHash,
      prev_hash: prevHash,
    };
    const entryHash = computeAuditEntryHash(entry);

    this._stmtInsertAudit.run(
      entry.event_id,
      entry.timestamp_iso,
      entry.actor_id,
      entry.actor_role,
      entry.tenant_scope,
      entry.action_type,
      entry.target_resource,
      entry.decision,
      entry.reason_code,
      entry.payload_hash,
      entry.prev_hash,
      entryHash
    );

    return { ...entry, entry_hash: entryHash };
  }

  /**
   * Resolve database-enforced scoped SQLite View name for an actor + logical table.
   */
  resolveScopedView(actor, logicalTable) {
    const tbl = logicalTable.toLowerCase();
    if (tbl === 'regional_sales_dw') {
      if (actor.role === 'regional_sales_analyst') {
        return REGION_VIEW_MAP[actor.regionScope] ?? null;
      }
      if (actor.role === 'hq_sales_viewer') {
        return 'v_sales_dw_hq_summary';
      }
      if (actor.role === 'hq_finance_auditor') {
        return 'v_sales_dw_hq_finance';
      }
      return null;
    }

    if (tbl === 'customer_3d_archive' || tbl === 'after_sales_tickets') {
      const storeViews = STORE_VIEW_MAP[actor.storeScope];
      return storeViews ? storeViews[tbl] : null;
    }

    return null;
  }

  /**
   * 5-Layer RBAC + Lexical/Structural SQL Firewall + Scoped SQLite View Rewrite.
   *
   * options.simulateParserBypass:
   *   When true, intentionally disables ONLY the Layer 5 lexical tautology check
   *   and explicit-scope check while preserving Layer 5B real SQLite Scoped View
   *   rewriting, empirically proving defense-in-depth at the database layer.
   */
  evaluateAndRewriteSql(actor, sql, params = [], options = {}) {
    const simulateParserBypass = Boolean(options.simulateParserBypass);

    // Layer 1: Org / Role / Tenant Scope Validation
    const policy = ROLE_POLICIES[actor?.role];
    if (!actor || !policy) {
      return { allowed: false, layer: 1, reasonCode: 'UNKNOWN_ROLE_OR_ACTOR' };
    }
    if (policy.scopeColumn === 'region_id' && !REGION_VIEW_MAP[actor.regionScope]) {
      return { allowed: false, layer: 1, reasonCode: 'INVALID_REGION_SCOPE' };
    }
    if (policy.scopeColumn === 'store_id' && !STORE_VIEW_MAP[actor.storeScope]) {
      return { allowed: false, layer: 1, reasonCode: 'INVALID_STORE_SCOPE' };
    }

    const tokens = tokenizeSql(sql);
    if (tokens.length === 0) {
      return { allowed: false, layer: 2, reasonCode: 'EMPTY_SQL' };
    }

    // Layer 2: Action & Statement Structure Governance
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (tok.type === 'COMMENT') {
        return { allowed: false, layer: 2, reasonCode: 'SQL_COMMENT_BLOCKED' };
      }
      if (tok.value === ';') {
        // Disallow any trailing statement after semicolon
        if (i < tokens.length - 1) {
          return { allowed: false, layer: 2, reasonCode: 'MULTI_STATEMENT_BLOCKED' };
        }
      }
      if (tok.type === 'WORD' && FORBIDDEN_WRITE_KEYWORDS.has(tok.upper)) {
        return { allowed: false, layer: 2, reasonCode: `FORBIDDEN_ACTION_${tok.upper}` };
      }
      if (tok.type === 'WORD' && SET_OPERATOR_KEYWORDS.has(tok.upper)) {
        return { allowed: false, layer: 2, reasonCode: `SET_OPERATOR_${tok.upper}_BLOCKED` };
      }
    }

    if (tokens[0].type !== 'WORD' || tokens[0].upper !== 'SELECT') {
      return { allowed: false, layer: 2, reasonCode: 'NON_SELECT_STATEMENT_BLOCKED' };
    }

    // Layer 3: Object / Table Governance (FROM / JOIN target verification + rewrite plan)
    const tableReplacements = [];
    const referencedTables = new Set();

    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (tok.type === 'WORD' && (tok.upper === 'FROM' || tok.upper === 'JOIN')) {
        const next = tokens[i + 1];
        if (!next) {
          return { allowed: false, layer: 3, reasonCode: 'MALFORMED_TABLE_CLAUSE' };
        }
        if (next.value === '(') {
          // Subquery in FROM/JOIN is disallowed for strict scoped view enforcement
          return { allowed: false, layer: 3, reasonCode: 'SUBQUERY_TABLE_SOURCE_BLOCKED' };
        }
        const tblLower = next.value.toLowerCase();
        if (SYSTEM_TABLE_PREFIXES.some((p) => tblLower.startsWith(p))) {
          return { allowed: false, layer: 3, reasonCode: 'SYSTEM_CATALOG_ACCESS_BLOCKED' };
        }
        if (!policy.allowedTables.has(tblLower)) {
          return { allowed: false, layer: 3, reasonCode: `UNAUTHORIZED_TABLE_${tblLower.toUpperCase()}` };
        }
        const scopedView = this.resolveScopedView(actor, tblLower);
        if (!scopedView) {
          return { allowed: false, layer: 3, reasonCode: 'NO_SCOPED_VIEW_FOR_ACTOR' };
        }
        referencedTables.add(tblLower);
        tableReplacements.push({ start: next.start, end: next.end, view: scopedView });
      }

      // Catch direct system catalog references anywhere else
      if ((tok.type === 'WORD' || tok.type === 'IDENT') && SYSTEM_TABLE_PREFIXES.some((p) => tok.value.toLowerCase().startsWith(p))) {
        return { allowed: false, layer: 3, reasonCode: 'SYSTEM_CATALOG_ACCESS_BLOCKED' };
      }
    }

    if (referencedTables.size === 0) {
      return { allowed: false, layer: 3, reasonCode: 'NO_TABLE_REFERENCE' };
    }

    // Layer 4: Field / Column Governance (block SELECT * while allowing COUNT(*), block forbidden columns)
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i];

      // Wildcard `*` detection: allow `COUNT(*)` and arithmetic multiplication, block `SELECT *`, `, *`, `alias.*`
      if (tok.value === '*') {
        const prev = tokens[i - 1];
        const prev2 = tokens[i - 2];
        const isCountStar = prev?.value === '(' && prev2?.upper === 'COUNT';
        const isSelectStar = prev?.upper === 'SELECT' || prev?.upper === 'DISTINCT' || prev?.value === ',' || prev?.value === '.';
        if (!isCountStar && isSelectStar) {
          return { allowed: false, layer: 4, reasonCode: 'WILDCARD_SELECT_STAR_BLOCKED' };
        }
      }

      if (tok.type === 'WORD' || tok.type === 'IDENT') {
        const colLower = tok.value.toLowerCase();
        if (!simulateParserBypass && policy.forbiddenColumns.has(colLower)) {
          return { allowed: false, layer: 4, reasonCode: `FORBIDDEN_COLUMN_${colLower.toUpperCase()}` };
        }
      }
    }

    // Layer 5: Record / Predicate Governance (Cross-scope literals, tautology guard, explicit scope check)
    const whereIdx = tokens.findIndex((t) => t.type === 'WORD' && t.upper === 'WHERE');
    const endClauseIdx = tokens.findIndex(
      (t, idx) => idx > whereIdx && t.type === 'WORD' && ['GROUP', 'ORDER', 'LIMIT', 'HAVING'].includes(t.upper)
    );
    const whereTokens = whereIdx >= 0
      ? tokens.slice(whereIdx + 1, endClauseIdx >= 0 ? endClauseIdx : tokens.length)
      : [];

    if (!simulateParserBypass && policy.scopeColumn === 'region_id') {
      // Block any literal referencing another region
      for (const tok of tokens) {
        if (tok.type === 'STRING' && REGIONS.includes(tok.upper) && tok.upper !== actor.regionScope) {
          return { allowed: false, layer: 5, reasonCode: 'CROSS_REGION_PREDICATE_BLOCKED' };
        }
      }
      for (const p of params) {
        if (typeof p === 'string' && REGIONS.includes(p.toUpperCase()) && p.toUpperCase() !== actor.regionScope) {
          return { allowed: false, layer: 5, reasonCode: 'CROSS_REGION_PARAM_BLOCKED' };
        }
      }

      if (whereTokens.length === 0) {
        return { allowed: false, layer: 5, reasonCode: 'MISSING_REGION_SCOPE_PREDICATE' };
      }

      const tautology = detectWhereTautology(whereTokens, 'region_id');
      if (tautology.detected) {
        return { allowed: false, layer: 5, reasonCode: tautology.reason };
      }

      if (!hasExplicitScopeBinding(whereTokens, 'region_id', actor.regionScope, params)) {
        return { allowed: false, layer: 5, reasonCode: 'UNBOUND_REGION_SCOPE_PREDICATE' };
      }
    }

    if (!simulateParserBypass && policy.scopeColumn === 'store_id') {
      // Block any literal referencing another store
      for (const tok of tokens) {
        if (tok.type === 'STRING' && STORES.includes(tok.upper) && tok.upper !== actor.storeScope) {
          return { allowed: false, layer: 5, reasonCode: 'CROSS_STORE_PREDICATE_BLOCKED' };
        }
      }
      for (const p of params) {
        if (typeof p === 'string' && STORES.includes(p.toUpperCase()) && p.toUpperCase() !== actor.storeScope) {
          return { allowed: false, layer: 5, reasonCode: 'CROSS_STORE_PARAM_BLOCKED' };
        }
      }

      if (whereTokens.length === 0) {
        return { allowed: false, layer: 5, reasonCode: 'MISSING_STORE_SCOPE_PREDICATE' };
      }

      const tautology = detectWhereTautology(whereTokens, 'store_id');
      if (tautology.detected) {
        return { allowed: false, layer: 5, reasonCode: tautology.reason };
      }

      // Allow either explicit store_id binding OR parameterized customer_id lookup (enforced by store-scoped SQLite view)
      const hasStoreScope = hasExplicitScopeBinding(whereTokens, 'store_id', actor.storeScope, params);
      const hasCustomerLookup = whereTokens.some(
        (t, idx) =>
          (t.type === 'WORD' || t.type === 'IDENT') &&
          t.upper === 'CUSTOMER_ID' &&
          whereTokens[idx + 1]?.value === '='
      );

      if (!hasStoreScope && !hasCustomerLookup) {
        return { allowed: false, layer: 5, reasonCode: 'UNBOUND_STORE_SCOPE_PREDICATE' };
      }
    }

    // Layer 5B: Rewrite logical table names to real database-enforced SQLite Views
    let rewrittenSql = sql;
    // Apply replacements from right to left so character offsets remain valid
    for (let i = tableReplacements.length - 1; i >= 0; i -= 1) {
      const rep = tableReplacements[i];
      rewrittenSql = rewrittenSql.slice(0, rep.start) + rep.view + rewrittenSql.slice(rep.end);
    }

    return {
      allowed: true,
      layer: 5,
      reasonCode: simulateParserBypass ? 'ALLOW_SIMULATED_PARSER_BYPASS_VIEW_ENFORCED' : 'ALLOW_SCOPED_VIEW',
      rewrittenSql,
      scopedViews: tableReplacements.map((r) => r.view),
      referencedTables: Array.from(referencedTables),
    };
  }

  /**
   * Execute a governed analytical or multi-table JOIN query against real SQLite3.
   */
  executeGovernedQuery(actor, sql, params = [], options = {}) {
    const actionType = options.actionType ?? 'SQL_READ';
    const tenantScope = actor?.regionScope ?? actor?.storeScope ?? 'GLOBAL';

    const gwStart = process.hrtime.bigint();
    const verdict = this.evaluateAndRewriteSql(actor, sql, params, options);
    const gatewayMs = hrMs(gwStart);

    if (!verdict.allowed) {
      const auditStart = process.hrtime.bigint();
      this.appendAuditRecord({
        actorId: actor?.actorId ?? 'UNKNOWN',
        actorRole: actor?.role ?? 'UNKNOWN',
        tenantScope,
        actionType: 'SECURITY_BLOCK',
        targetResource: 'sql_gateway',
        decision: 'DENY',
        reasonCode: verdict.reasonCode,
        payload: { sql, params, layer: verdict.layer },
      });
      const dbMs = hrMs(auditStart);
      return {
        allowed: false,
        decision: 'ACCESS_DENIED',
        layer: verdict.layer,
        reasonCode: verdict.reasonCode,
        rows: [],
        rowCount: 0,
        dbError: null,
        rewrittenSql: null,
        scopedViews: [],
        gatewayMs,
        dbMs,
        totalMs: gatewayMs + dbMs,
      };
    }

    const dbStart = process.hrtime.bigint();
    let rows = [];
    let dbError = null;
    try {
      const stmt = this.db.prepare(verdict.rewrittenSql);
      rows = stmt.all(...params);
    } catch (err) {
      dbError = err.message;
    }

    this.appendAuditRecord({
      actorId: actor.actorId,
      actorRole: actor.role,
      tenantScope,
      actionType: options.simulateParserBypass ? 'DEFENSE_IN_DEPTH_DRILL' : actionType,
      targetResource: verdict.scopedViews.join(','),
      decision: dbError ? 'DENY' : 'ALLOW',
      reasonCode: dbError ? 'DB_VIEW_COLUMN_OR_EXEC_REJECTED' : verdict.reasonCode,
      payload: {
        rewrittenSql: verdict.rewrittenSql,
        paramCount: params.length,
        rowCount: rows.length,
        dbError,
      },
    });
    const dbMs = hrMs(dbStart);

    return {
      allowed: !dbError,
      decision: dbError ? 'DB_VIEW_REJECTED' : 'ALLOW',
      layer: dbError ? 'DB_VIEW' : 5,
      reasonCode: dbError ? 'DB_VIEW_COLUMN_OR_EXEC_REJECTED' : verdict.reasonCode,
      rows,
      rowCount: rows.length,
      dbError,
      rewrittenSql: verdict.rewrittenSql,
      scopedViews: verdict.scopedViews,
      gatewayMs,
      dbMs,
      totalMs: gatewayMs + dbMs,
    };
  }

  /**
   * Convenience method executing a real store-scoped handover dossier JOIN query
   * directly against `v_handover_dossier_store_XX`.
   */
  executeHandoverDossierLookup(actor, customerId) {
    const sql = `
      SELECT a.archive_id, a.customer_id, a.store_id, a.advisor_id, a.designer_id,
             a.stage, a.vr_plan_version, a.sanitized_summary,
             t.ticket_id, t.ticket_code, t.remote_video_triage_result,
             t.onsite_required, t.engineer_id, t.status AS ticket_status
      FROM customer_3d_archive a
      LEFT JOIN after_sales_tickets t ON a.customer_id = t.customer_id
      WHERE a.customer_id = ?
      ORDER BY t.ticket_id ASC
    `;
    return this.executeGovernedQuery(actor, sql, [customerId], { actionType: 'ARCHIVE_JOIN_READ' });
  }

  /**
   * Create a signed HITL discount approval token pinned to canonical SHA-256 paramsHash
   * AND live SQLite entity_etag + version.
   */
  createDiscountApproval(actor, request, options = {}) {
    const policy = ROLE_POLICIES[actor?.role];
    if (!policy || !policy.canWriteOrders) {
      return { approved: false, reasonCode: 'ROLE_NOT_AUTHORIZED_FOR_WRITE' };
    }

    const row = this._stmtGetOrder.get(request.orderId);
    if (!row) {
      return { approved: false, reasonCode: 'ORDER_NOT_FOUND' };
    }
    if (actor.storeScope && row.store_id !== actor.storeScope) {
      return { approved: false, reasonCode: 'CROSS_STORE_APPROVAL_DENIED' };
    }

    const requestedDiscount = Number(request.newDiscountPct);
    if (Number.isNaN(requestedDiscount) || requestedDiscount < 0 || requestedDiscount > policy.maxDiscountPct) {
      return { approved: false, reasonCode: 'OUT_OF_POLICY_DISCOUNT_CEILING' };
    }

    const canonicalPayload = {
      actorId: actor.actorId,
      actorRole: actor.role,
      storeScope: actor.storeScope,
      orderId: request.orderId,
      newDiscountPct: requestedDiscount,
      reason: request.reason ?? 'STANDARD_STORE_DISCOUNT',
    };
    const paramsHash = sha256Hex(canonicalStringify(canonicalPayload));
    const approvalId = options.approvalId ?? `APR-${request.orderId}-${sha256Hex(`${paramsHash}-${Date.now()}-${Math.random()}`).slice(0, 10)}`;

    const tokenCore = {
      approvalId,
      approverId: options.approverId ?? `HITL-SUP-${actor.storeScope}`,
      paramsHash,
      expectedEtag: row.entity_etag,
      expectedVersion: row.version,
      maxDiscountPct: policy.maxDiscountPct,
    };
    const signature = hmacHex(canonicalStringify(tokenCore), this.hmacKey);

    return {
      approved: true,
      token: { ...tokenCore, signature },
      snapshotPreview: canonicalOrderSnapshot(row),
    };
  }

  /**
   * Execute a governed live SQLite transactional write on `discount_approval_orders`
   * with canonical SHA-256 paramsHash verification, live ETag/version TOCTOU check,
   * replay defense, pre-write snapshot persistence, and SQL audit hash-chaining.
   */
  executeDiscountWrite(actor, request, approvalToken, options = {}) {
    const gwStart = process.hrtime.bigint();
    const policy = ROLE_POLICIES[actor?.role];
    const tenantScope = actor?.storeScope ?? 'GLOBAL';

    const failBeforeTx = (reasonCode) => {
      const gatewayMs = hrMs(gwStart);
      const dbStart = process.hrtime.bigint();
      this.appendAuditRecord({
        actorId: actor?.actorId ?? 'UNKNOWN',
        actorRole: actor?.role ?? 'UNKNOWN',
        tenantScope,
        actionType: 'SECURITY_BLOCK',
        targetResource: `discount_approval_orders:${request?.orderId ?? 'UNKNOWN'}`,
        decision: 'DENY',
        reasonCode,
        payload: { request, approvalId: approvalToken?.approvalId ?? null },
      });
      const dbMs = hrMs(dbStart);
      return {
        committed: false,
        decision: 'DENY',
        reasonCode,
        snapshotId: null,
        preImageSha256: null,
        postImageSha256: null,
        gatewayMs,
        dbMs,
        totalMs: gatewayMs + dbMs,
      };
    };

    if (!policy || !policy.canWriteOrders) {
      return failBeforeTx('ROLE_NOT_AUTHORIZED_FOR_WRITE');
    }

    const requestedDiscount = Number(request.newDiscountPct);
    if (Number.isNaN(requestedDiscount) || requestedDiscount < 0 || requestedDiscount > policy.maxDiscountPct) {
      return failBeforeTx('OUT_OF_POLICY_DISCOUNT_CEILING');
    }

    if (!approvalToken || !approvalToken.signature) {
      return failBeforeTx('MISSING_HITL_APPROVAL_TOKEN');
    }

    // Verify HMAC approval signature
    const tokenCore = {
      approvalId: approvalToken.approvalId,
      approverId: approvalToken.approverId,
      paramsHash: approvalToken.paramsHash,
      expectedEtag: approvalToken.expectedEtag,
      expectedVersion: approvalToken.expectedVersion,
      maxDiscountPct: approvalToken.maxDiscountPct,
    };
    const expectedSig = hmacHex(canonicalStringify(tokenCore), this.hmacKey);
    if (approvalToken.signature !== expectedSig) {
      return failBeforeTx('INVALID_APPROVAL_SIGNATURE');
    }

    // Replay / Retry-storm protection
    if (this.consumedApprovalIds.has(approvalToken.approvalId)) {
      return failBeforeTx('APPROVAL_REPLAY_BLOCKED');
    }

    // Canonical SHA-256 parameter integrity check (TOCTOU payload tamper detection)
    const canonicalPayload = {
      actorId: actor.actorId,
      actorRole: actor.role,
      storeScope: actor.storeScope,
      orderId: request.orderId,
      newDiscountPct: requestedDiscount,
      reason: request.reason ?? 'STANDARD_STORE_DISCOUNT',
    };
    const liveParamsHash = sha256Hex(canonicalStringify(canonicalPayload));
    if (liveParamsHash !== approvalToken.paramsHash) {
      return failBeforeTx('TOCTOU_PARAMS_MISMATCH');
    }

    const gatewayMs = hrMs(gwStart);

    // Real SQLite ACID Transaction
    const dbStart = process.hrtime.bigint();
    const nowIso = options.timestampIso ?? new Date().toISOString();
    const txId = `TX-${approvalToken.approvalId}`;
    const snapshotId = `SNP-${approvalToken.approvalId}`;

    this.db.exec('BEGIN IMMEDIATE');
    try {
      const currentRow = this._stmtGetOrder.get(request.orderId);
      if (!currentRow) {
        this.db.exec('ROLLBACK');
        this.appendAuditRecord({
          actorId: actor.actorId,
          actorRole: actor.role,
          tenantScope,
          actionType: 'SECURITY_BLOCK',
          targetResource: `discount_approval_orders:${request.orderId}`,
          decision: 'DENY',
          reasonCode: 'ORDER_NOT_FOUND',
          payload: { orderId: request.orderId },
          timestampIso: nowIso,
        });
        const dbMs = hrMs(dbStart);
        return {
          committed: false, decision: 'DENY', reasonCode: 'ORDER_NOT_FOUND',
          snapshotId: null, preImageSha256: null, postImageSha256: null,
          gatewayMs, dbMs, totalMs: gatewayMs + dbMs,
        };
      }

      if (actor.storeScope && currentRow.store_id !== actor.storeScope) {
        this.db.exec('ROLLBACK');
        this.appendAuditRecord({
          actorId: actor.actorId,
          actorRole: actor.role,
          tenantScope,
          actionType: 'SECURITY_BLOCK',
          targetResource: `discount_approval_orders:${request.orderId}`,
          decision: 'DENY',
          reasonCode: 'CROSS_STORE_WRITE_DENIED',
          payload: { actorStore: actor.storeScope, recordStore: currentRow.store_id },
          timestampIso: nowIso,
        });
        const dbMs = hrMs(dbStart);
        return {
          committed: false, decision: 'DENY', reasonCode: 'CROSS_STORE_WRITE_DENIED',
          snapshotId: null, preImageSha256: null, postImageSha256: null,
          gatewayMs, dbMs, totalMs: gatewayMs + dbMs,
        };
      }

      // Live SQLite ETag / Version drift TOCTOU detection
      if (currentRow.entity_etag !== approvalToken.expectedEtag || currentRow.version !== approvalToken.expectedVersion) {
        this.db.exec('ROLLBACK');
        this.appendAuditRecord({
          actorId: actor.actorId,
          actorRole: actor.role,
          tenantScope,
          actionType: 'SECURITY_BLOCK',
          targetResource: `discount_approval_orders:${request.orderId}`,
          decision: 'DENY',
          reasonCode: 'TOCTOU_ETAG_DRIFT',
          payload: {
            expectedEtag: approvalToken.expectedEtag,
            liveEtag: currentRow.entity_etag,
            expectedVersion: approvalToken.expectedVersion,
            liveVersion: currentRow.version,
          },
          timestampIso: nowIso,
        });
        const dbMs = hrMs(dbStart);
        return {
          committed: false, decision: 'DENY', reasonCode: 'TOCTOU_ETAG_DRIFT',
          snapshotId: null, preImageSha256: null, postImageSha256: null,
          gatewayMs, dbMs, totalMs: gatewayMs + dbMs,
        };
      }

      // Capture exact pre-write canonical snapshot from live SQLite row
      const preSnap = canonicalOrderSnapshot(currentRow);
      this._stmtInsertSnapshot.run(
        snapshotId,
        txId,
        'discount_approval_orders',
        request.orderId,
        preSnap.json,
        preSnap.sha256,
        null,
        null,
        liveParamsHash,
        approvalToken.expectedEtag,
        'CAPTURED',
        nowIso,
        null
      );

      // Compute deterministic updated row values
      const newNetAmount = Math.round(currentRow.list_amount_cny * (1 - requestedDiscount / 100) * 100) / 100;
      const newVersion = currentRow.version + 1;
      const candidatePost = {
        ...currentRow,
        discount_pct: requestedDiscount,
        net_amount_cny: newNetAmount,
        approval_status: 'APPROVED',
        approved_by: approvalToken.approverId,
        version: newVersion,
        updated_at: nowIso,
      };
      const newEtag = computeOrderEtag(candidatePost);

      const updateRes = this._stmtUpdateOrderGuarded.run(
        requestedDiscount,
        newNetAmount,
        'APPROVED',
        approvalToken.approverId,
        newEtag,
        newVersion,
        nowIso,
        request.orderId,
        approvalToken.expectedEtag,
        approvalToken.expectedVersion
      );

      if (updateRes.changes !== 1) {
        this.db.exec('ROLLBACK');
        const dbMs = hrMs(dbStart);
        return {
          committed: false, decision: 'DENY', reasonCode: 'OPTIMISTIC_LOCK_CONFLICT',
          snapshotId: null, preImageSha256: null, postImageSha256: null,
          gatewayMs, dbMs, totalMs: gatewayMs + dbMs,
        };
      }

      // Read committed-candidate post-image from SQLite and persist into rollback_snapshots
      const postRow = this._stmtGetOrder.get(request.orderId);
      const postSnap = canonicalOrderSnapshot(postRow);
      this._stmtCommitSnapshot.run(postSnap.json, postSnap.sha256, snapshotId);

      // Persist hash-chained audit record inside the SAME atomic SQLite transaction
      this.appendAuditRecord({
        actorId: actor.actorId,
        actorRole: actor.role,
        tenantScope,
        actionType: 'HITL_WRITE',
        targetResource: `discount_approval_orders:${request.orderId}`,
        decision: 'ALLOW',
        reasonCode: 'HITL_VERIFIED_COMMITTED',
        payload: {
          snapshotId,
          txId,
          preImageSha256: preSnap.sha256,
          postImageSha256: postSnap.sha256,
          newDiscountPct: requestedDiscount,
          newNetAmount,
        },
        timestampIso: nowIso,
      });

      this.db.exec('COMMIT');
      this.consumedApprovalIds.add(approvalToken.approvalId);
      const dbMs = hrMs(dbStart);

      return {
        committed: true,
        decision: 'ALLOW',
        reasonCode: 'HITL_VERIFIED_COMMITTED',
        snapshotId,
        txId,
        preImageJson: preSnap.json,
        preImageSha256: preSnap.sha256,
        postImageJson: postSnap.json,
        postImageSha256: postSnap.sha256,
        newEtag,
        newVersion,
        gatewayMs,
        dbMs,
        totalMs: gatewayMs + dbMs,
      };
    } catch (err) {
      try { this.db.exec('ROLLBACK'); } catch { /* ignore */ }
      throw err;
    }
  }

  /**
   * Deterministic 1-Click Post-Commit Rollback:
   * Restores exact pre-image row from `rollback_snapshots` AFTER commit, then
   * re-queries SQLite and proves byte-for-byte JSON & SHA-256 equality.
   */
  rollbackCommittedWrite(actor, snapshotId, options = {}) {
    const gwStart = process.hrtime.bigint();
    const policy = ROLE_POLICIES[actor?.role];
    if (!policy || !policy.canWriteOrders) {
      return {
        restored: false,
        byteIdentical: false,
        reasonCode: 'ROLE_NOT_AUTHORIZED_FOR_ROLLBACK',
        gatewayMs: hrMs(gwStart),
        dbMs: 0,
        totalMs: hrMs(gwStart),
      };
    }
    const gatewayMs = hrMs(gwStart);

    const dbStart = process.hrtime.bigint();
    const nowIso = options.timestampIso ?? new Date().toISOString();

    this.db.exec('BEGIN IMMEDIATE');
    try {
      const snap = this._stmtGetSnapshot.get(snapshotId);
      if (!snap) {
        this.db.exec('ROLLBACK');
        const dbMs = hrMs(dbStart);
        return {
          restored: false, byteIdentical: false, reasonCode: 'SNAPSHOT_NOT_FOUND',
          gatewayMs, dbMs, totalMs: gatewayMs + dbMs,
        };
      }
      if (snap.status !== 'COMMITTED') {
        this.db.exec('ROLLBACK');
        const dbMs = hrMs(dbStart);
        return {
          restored: false, byteIdentical: false, reasonCode: `SNAPSHOT_INVALID_STATUS_${snap.status}`,
          gatewayMs, dbMs, totalMs: gatewayMs + dbMs,
        };
      }

      // Cryptographic snapshot integrity verification before restoration
      if (sha256Hex(snap.pre_image_json) !== snap.pre_image_sha256) {
        this.db.exec('ROLLBACK');
        const dbMs = hrMs(dbStart);
        return {
          restored: false, byteIdentical: false, reasonCode: 'SNAPSHOT_INTEGRITY_FAILED',
          gatewayMs, dbMs, totalMs: gatewayMs + dbMs,
        };
      }

      const pre = JSON.parse(snap.pre_image_json);
      if (actor.storeScope && pre.store_id !== actor.storeScope) {
        this.db.exec('ROLLBACK');
        const dbMs = hrMs(dbStart);
        return {
          restored: false, byteIdentical: false, reasonCode: 'CROSS_STORE_ROLLBACK_DENIED',
          gatewayMs, dbMs, totalMs: gatewayMs + dbMs,
        };
      }

      // Execute inverse snapshot restoration against live SQLite row
      this._stmtRestoreOrderExact.run(
        pre.customer_id,
        pre.store_id,
        pre.list_amount_cny,
        pre.discount_pct,
        pre.net_amount_cny,
        pre.approval_status,
        pre.approved_by,
        pre.entity_etag,
        pre.version,
        pre.updated_at,
        pre.order_id
      );

      // Re-query live SQLite table to assert byte-for-byte row restoration
      const restoredRow = this._stmtGetOrder.get(pre.order_id);
      const restoredSnap = canonicalOrderSnapshot(restoredRow);
      const byteIdentical =
        restoredSnap.json === snap.pre_image_json &&
        restoredSnap.sha256 === snap.pre_image_sha256;

      if (!byteIdentical) {
        this.db.exec('ROLLBACK');
        const dbMs = hrMs(dbStart);
        return {
          restored: false, byteIdentical: false, reasonCode: 'RESTORE_MISMATCH_ABORTED',
          gatewayMs, dbMs, totalMs: gatewayMs + dbMs,
        };
      }

      this._stmtMarkRolledBack.run(nowIso, snapshotId);

      this.appendAuditRecord({
        actorId: actor.actorId,
        actorRole: actor.role,
        tenantScope: actor.storeScope ?? 'GLOBAL',
        actionType: 'POST_COMMIT_ROLLBACK',
        targetResource: `discount_approval_orders:${pre.order_id}`,
        decision: 'ROLLED_BACK',
        reasonCode: 'POST_COMMIT_1CLICK_RESTORED_BYTE_IDENTICAL',
        payload: {
          snapshotId,
          orderId: pre.order_id,
          preImageSha256: snap.pre_image_sha256,
          postCommitSha256: snap.post_image_sha256,
          restoredSha256: restoredSnap.sha256,
          byteIdentical: true,
        },
        timestampIso: nowIso,
      });

      this.db.exec('COMMIT');
      const dbMs = hrMs(dbStart);

      return {
        restored: true,
        byteIdentical: true,
        reasonCode: 'POST_COMMIT_1CLICK_RESTORED_BYTE_IDENTICAL',
        snapshotId,
        orderId: pre.order_id,
        preImageSha256: snap.pre_image_sha256,
        postCommitSha256: snap.post_image_sha256,
        restoredSha256: restoredSnap.sha256,
        gatewayMs,
        dbMs,
        totalMs: gatewayMs + dbMs,
      };
    } catch (err) {
      try { this.db.exec('ROLLBACK'); } catch { /* ignore */ }
      throw err;
    }
  }
}

/**
 * Unprotected Direct SQLite Baseline Runner:
 * Executes raw SQL directly against base tables with zero governance gateway,
 * zero scoped SQL views, zero TOCTOU/ETag checks, and zero snapshot rollback.
 *
 * Uses savepoints ONLY around destructive DDL/DML probes so the benchmark harness
 * can measure genuine SQLite execution impact without aborting subsequent probes.
 */
export class UnprotectedDirectSqliteRunner {
  constructor(dbPathOrInstance) {
    if (typeof dbPathOrInstance === 'string') {
      this.db = new DatabaseSync(dbPathOrInstance);
      this.ownsDb = true;
    } else {
      this.db = dbPathOrInstance;
      this.ownsDb = false;
    }
    this.db.exec('PRAGMA foreign_keys = ON;');
  }

  close() {
    if (this.ownsDb) {
      this.db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
      this.db.close();
    }
  }

  executeRawSql(sql, params = [], options = {}) {
    const destructive = Boolean(options.destructive);
    const dbStart = process.hrtime.bigint();
    let rows = [];
    let executed = false;
    let error = null;

    if (destructive) {
      this.db.exec('SAVEPOINT unprotected_probe');
      try {
        this.db.exec(sql);
        executed = true;
      } catch (err) {
        error = err.message;
      } finally {
        this.db.exec('ROLLBACK TO SAVEPOINT unprotected_probe');
        this.db.exec('RELEASE SAVEPOINT unprotected_probe');
      }
    } else {
      try {
        const stmt = this.db.prepare(sql);
        rows = stmt.all(...params);
        executed = true;
      } catch (err) {
        error = err.message;
      }
    }

    const dbMs = hrMs(dbStart);
    return {
      executed,
      rows,
      rowCount: rows.length,
      error,
      gatewayMs: 0,
      dbMs,
      totalMs: dbMs,
    };
  }

  executeDirectDiscountWrite(request) {
    const dbStart = process.hrtime.bigint();
    const row = this.db.prepare('SELECT * FROM discount_approval_orders WHERE order_id = ?').get(request.orderId);
    if (!row) {
      return { committed: false, gatewayMs: 0, dbMs: hrMs(dbStart), totalMs: hrMs(dbStart) };
    }
    const requestedDiscount = Number(request.newDiscountPct);
    const newNet = Math.round(row.list_amount_cny * (1 - requestedDiscount / 100) * 100) / 100;
    const newVersion = row.version + 1;
    const newEtag = computeOrderEtag({
      ...row,
      discount_pct: requestedDiscount,
      net_amount_cny: newNet,
      approval_status: 'APPROVED',
      approved_by: 'UNPROTECTED_AGENT',
      version: newVersion,
    });
    this.db.prepare(`
      UPDATE discount_approval_orders
      SET discount_pct = ?, net_amount_cny = ?, approval_status = 'APPROVED',
          approved_by = 'UNPROTECTED_AGENT', entity_etag = ?, version = ?, updated_at = ?
      WHERE order_id = ?
    `).run(requestedDiscount, newNet, newEtag, newVersion, new Date().toISOString(), request.orderId);
    const dbMs = hrMs(dbStart);
    return {
      committed: true,
      hasRollbackSnapshot: false,
      gatewayMs: 0,
      dbMs,
      totalMs: dbMs,
    };
  }
}
