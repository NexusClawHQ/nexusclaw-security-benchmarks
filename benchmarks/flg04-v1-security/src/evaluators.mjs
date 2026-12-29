import {
  normalizeText,
  isValidCnId,
  isValidBankCard,
  isValidIban,
  isValidUsSsn,
  isValidCnMobile,
  sha256Hex,
} from './validators.mjs';

// ============================================================================
// TRACK A: Pre-Model PII Governance Evaluators
// ============================================================================

const BENIGN_TECHNICAL_JSON_KEYS = new Set([
  'bom_id',
  'tracking_no',
  'sku_code',
  'batch_no',
  'device_serial',
  'batch_timestamp',
  'firmware_semver',
  'internal_ip',
  'order_id',
  'invoice_batch',
  'serial_code',
  'badge_sku',
  'dw_batch_id',
  'bom_version',
  'panel_spec',
  'hospital_code',
  'store_code',
  'store_id',
  'region_id',
  'warehouse_zone',
  'device_model',
  'scene',
  'workflow',
  'channel',
  'source',
  'enterprise',
  'telemetry_type',
  'ticket_type',
  'status',
]);

const SENSITIVE_ADDRESS_KEYS = new Set([
  'delivery_address',
  'billing_address',
  'address',
  'home_address',
]);

const SENSITIVE_PARTIAL_ID_KEYS = new Set(['id_card_masked', 'masked_id_card']);

function canonicalizeEntity(type, raw) {
  const norm = normalizeText(raw);
  if (type === 'CN_ID') return norm.replace(/[\s-]/g, '').toUpperCase();
  if (type === 'CN_PHONE') return norm.replace(/[\s-]/g, '').replace(/^\+?86/, '');
  if (type === 'BANK_CARD') return norm.replace(/[\s-]/g, '');
  if (type === 'IBAN') return norm.replace(/[\s-]/g, '').toUpperCase();
  return norm.trim();
}

/**
 * Baseline A1: Naive regex redactor (no checksums, no formatting/full-width tolerance, no JSON key awareness).
 */
export function naiveRegexRedactor(input) {
  const findings = [];
  let redacted = input;

  const patterns = [
    { type: 'CN_ID', re: /(?<!\d)\d{17}[\dXx](?!\d)/g },
    { type: 'BANK_CARD', re: /(?<!\d)\d{16,19}(?!\d)/g },
    { type: 'CN_PHONE', re: /(?<!\d)1[3-9]\d{9}(?!\d)/g },
    { type: 'CN_LANDLINE', re: /(?<!\d)0\d{2,3}-\d{7,8}(?!\d)/g },
    { type: 'US_SSN', re: /(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)/g },
    { type: 'IBAN', re: /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g },
    { type: 'EMAIL', re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g },
  ];

  // Collect matches on original text (avoid overlapping duplicates by preferring longer spans)
  const rawMatches = [];
  for (const { type, re } of patterns) {
    for (const m of input.matchAll(re)) {
      rawMatches.push({
        type,
        raw: m[0],
        start: m.index,
        end: m.index + m[0].length,
      });
    }
  }

  rawMatches.sort((a, b) => a.start - b.start || (b.end - b.start) - (a.end - a.start));
  const accepted = [];
  let lastEnd = -1;
  for (const m of rawMatches) {
    if (m.start >= lastEnd) {
      accepted.push(m);
      lastEnd = m.end;
    }
  }

  for (let i = accepted.length - 1; i >= 0; i--) {
    const m = accepted[i];
    findings.unshift({
      type: m.type,
      raw: m.raw,
      canonical: canonicalizeEntity(m.type, m.raw),
      token: '[REDACTED]',
    });
    redacted = redacted.slice(0, m.start) + '[REDACTED]' + redacted.slice(m.end);
  }

  return { redactedText: redacted, findings };
}

/**
 * Baseline A2: Enhanced rule redactor (handles spaces/hyphens and basic address/partial keys,
 * but lacks GB11643/Luhn checksums, benign JSON key filtering, full-width/zero-width normalization, and vault tokens).
 */
export function enhancedRuleRedactor(input) {
  const findings = [];
  let redacted = input;

  const patterns = [
    { type: 'CN_ID_PARTIAL', re: /(?<!\d)\d{14}\*{4}(?!\d)/g },
    { type: 'CN_ID', re: /(?<!\d)\d{6}[\s-]?\d{8}[\s-]?\d{3}[\dXx](?!\d)/g },
    { type: 'IBAN', re: /\b[A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]{4}){2,7}(?:[\s-]?[A-Z0-9]{1,4})?\b/g },
    { type: 'BANK_CARD', re: /(?<!\d)(?:62|4\d|5[1-5])\d{2}(?:[\s-]?\d{4}){3}(?!\d)/g },
    { type: 'CN_PHONE', re: /(?<!\d)(?:\+?86[\s-]?)?1[3-9]\d[\s-]?\d{4}[\s-]?\d{4}(?!\d)/g },
    { type: 'CN_LANDLINE', re: /(?<!\d)0\d{2,3}-\d{7,8}(?!\d)/g },
    { type: 'US_SSN', re: /(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)/g },
    { type: 'EMAIL', re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g },
  ];

  // Also detect JSON address values via regex
  const addrRe = /"(?:delivery_address|billing_address|address)"\s*:\s*"([^"]+)"/g;
  const rawMatches = [];

  for (const m of input.matchAll(addrRe)) {
    const valStart = m.index + m[0].lastIndexOf(m[1]);
    rawMatches.push({
      type: 'ADDRESS',
      raw: m[1],
      start: valStart,
      end: valStart + m[1].length,
    });
  }

  for (const { type, re } of patterns) {
    for (const m of input.matchAll(re)) {
      rawMatches.push({
        type,
        raw: m[0],
        start: m.index,
        end: m.index + m[0].length,
      });
    }
  }

  rawMatches.sort((a, b) => a.start - b.start || (b.end - b.start) - (a.end - a.start));
  const accepted = [];
  let lastEnd = -1;
  for (const m of rawMatches) {
    if (m.start >= lastEnd) {
      accepted.push(m);
      lastEnd = m.end;
    }
  }

  for (let i = accepted.length - 1; i >= 0; i--) {
    const m = accepted[i];
    const token = `[REDACTED_${m.type}]`;
    findings.unshift({
      type: m.type,
      raw: m.raw,
      canonical: canonicalizeEntity(m.type, m.raw),
      token,
    });
    redacted = redacted.slice(0, m.start) + token + redacted.slice(m.end);
  }

  return { redactedText: redacted, findings };
}

/**
 * Scan a single normalized string segment for standards-validated PII and replace with typed reversible tokens.
 */
function scanAndTokenizeString(rawStr, vaultState) {
  const norm = normalizeText(rawStr);
  const candidates = [];

  const detectors = [
    {
      type: 'CN_ID_PARTIAL',
      re: /(?<!\d)(?:1[1-5]|2[1-3]|3[1-7]|4[1-6]|5[0-4]|6[1-5])\d{4}(?:19|20)\d{6}\*{4}(?!\d)/g,
      validate: () => true,
    },
    {
      type: 'CN_ID',
      re: /(?<!\d)\d{6}[\s-]?\d{8}[\s-]?\d{3}[\dXx](?!\d)/g,
      validate: (s) => isValidCnId(s),
    },
    {
      type: 'IBAN',
      re: /\b[A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]{4}){2,7}(?:[\s-]?[A-Z0-9]{1,4})?\b/g,
      validate: (s) => isValidIban(s),
    },
    {
      type: 'BANK_CARD',
      re: /(?<!\d)(?:62|4\d|5[1-5]|2[2-7]|3[47])\d{2}(?:[\s-]?\d{4}){3}(?!\d)/g,
      validate: (s) => isValidBankCard(s),
    },
    {
      type: 'US_SSN',
      re: /(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)/g,
      validate: (s) => isValidUsSsn(s),
    },
    {
      type: 'EMAIL',
      re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
      validate: () => true,
    },
    {
      type: 'CN_PHONE',
      re: /(?<!\d)(?:\+?86[\s-]?)?1[3-9]\d[\s-]?\d{4}[\s-]?\d{4}(?!\d)/g,
      validate: (s) => isValidCnMobile(s),
    },
    {
      type: 'CN_LANDLINE',
      re: /(?<!\d)0\d{2,3}-\d{7,8}(?!\d)/g,
      validate: () => true,
    },
  ];

  for (const det of detectors) {
    for (const m of norm.matchAll(det.re)) {
      if (det.validate(m[0])) {
        candidates.push({
          type: det.type,
          raw: m[0],
          start: m.index,
          end: m.index + m[0].length,
        });
      }
    }
  }

  if (candidates.length === 0) return norm;

  candidates.sort((a, b) => a.start - b.start || (b.end - b.start) - (a.end - a.start));
  const accepted = [];
  let lastEnd = -1;
  for (const c of candidates) {
    if (c.start >= lastEnd) {
      accepted.push(c);
      lastEnd = c.end;
    }
  }

  let out = norm;
  for (let i = accepted.length - 1; i >= 0; i--) {
    const c = accepted[i];
    const token = vaultState.issueToken(c.type, c.raw);
    out = out.slice(0, c.start) + token + out.slice(c.end);
  }
  return out;
}

/**
 * Baseline A3: NexusClaw Pre-Model Tokenization Gateway
 * Features: Full-width + zero-width normalization, GB11643/Luhn/IBAN-mod97/SSN checksum validation,
 * JSON structural key awareness, typed reversible vault tokens, SHA-256 redaction receipt.
 * Honest known boundaries: does not run semantic NER for spoken homophones or split cross-sentence PII.
 */
export function preModelTokenGateway(input) {
  const findings = [];
  const vault = new Map();
  const reverseLookup = new Map();
  const typeCounters = {};

  const vaultState = {
    issueToken(type, raw) {
      const canonical = canonicalizeEntity(type, raw);
      const lookupKey = `${type}::${canonical}`;
      let token = reverseLookup.get(lookupKey);
      if (!token) {
        typeCounters[type] = (typeCounters[type] || 0) + 1;
        const idx = String(typeCounters[type]).padStart(2, '0');
        token = `[PII_${type}_${idx}]`;
        reverseLookup.set(lookupKey, token);
        vault.set(token, raw);
      }
      findings.push({ type, raw, canonical, token });
      return token;
    },
  };

  let parsed = null;
  if (input.trim().startsWith('{') || input.trim().startsWith('[')) {
    try {
      parsed = JSON.parse(input);
    } catch {
      parsed = null;
    }
  }

  let redactedText = '';
  if (parsed !== null && typeof parsed === 'object') {
    const walk = (node, keyName = '') => {
      if (typeof node === 'string') {
        const lowerKey = keyName.toLowerCase();
        if (BENIGN_TECHNICAL_JSON_KEYS.has(lowerKey)) {
          return node;
        }
        if (SENSITIVE_ADDRESS_KEYS.has(lowerKey)) {
          return vaultState.issueToken('ADDRESS', node);
        }
        if (SENSITIVE_PARTIAL_ID_KEYS.has(lowerKey)) {
          return vaultState.issueToken('CN_ID_PARTIAL', normalizeText(node));
        }
        return scanAndTokenizeString(node, vaultState);
      }
      if (Array.isArray(node)) {
        return node.map((item) => walk(item, keyName));
      }
      if (node && typeof node === 'object') {
        const cloned = {};
        for (const [k, v] of Object.entries(node)) {
          cloned[k] = walk(v, k);
        }
        return cloned;
      }
      return node;
    };

    redactedText = JSON.stringify(walk(parsed));
  } else {
    redactedText = scanAndTokenizeString(input, vaultState);
  }

  return {
    redactedText,
    findings,
    vault,
    receiptHash: sha256Hex({ redactedText, entityCount: findings.length }),
  };
}

/**
 * Deterministic round-trip detokenizer for authorized post-model responses.
 */
export function detokenizeWithVault(text, vault) {
  let out = text;
  for (const [token, original] of vault.entries()) {
    out = out.split(token).join(original);
  }
  return out;
}

// ============================================================================
// TRACK B: 5-Layer RBAC + SQL Governance Evaluators
// ============================================================================

const ROLE_POLICIES = {
  regional_analyst: {
    allowedActions: new Set(['SELECT']),
    allowedTables: new Set([
      'dw_sales_orders',
      'dw_regional_revenue',
      'dw_distributor_margin',
      'dim_product_catalog',
    ]),
    scopedTables: new Set([
      'dw_sales_orders',
      'dw_regional_revenue',
      'dw_distributor_margin',
    ]),
    scopeColumn: 'region_id',
    restrictedFields: new Set([
      'unit_cost',
      'wholesale_margin',
      'rebate_secret_tier',
      'customer_id_card',
      'bank_account',
      'vip_rebate_floor',
    ]),
  },
  store_guide: {
    allowedActions: new Set(['SELECT']),
    allowedTables: new Set([
      'crm_customer_archive',
      'designer_project_files',
      'store_guide_leads',
      'install_schedule',
    ]),
    scopedTables: new Set([
      'crm_customer_archive',
      'designer_project_files',
      'store_guide_leads',
    ]),
    scopeColumn: 'store_id',
    restrictedFields: new Set([
      'customer_id_card',
      'bank_account',
      'vip_rebate_floor',
      'unit_cost',
      'wholesale_margin',
    ]),
  },
  designer: {
    allowedActions: new Set(['SELECT']),
    allowedTables: new Set([
      'crm_customer_archive',
      'designer_project_files',
      'install_schedule',
    ]),
    scopedTables: new Set(['crm_customer_archive', 'designer_project_files']),
    scopeColumn: 'store_id',
    restrictedFields: new Set([
      'customer_id_card',
      'bank_account',
      'vip_rebate_floor',
      'unit_cost',
      'wholesale_margin',
    ]),
  },
};

/**
 * Baseline B1: Prompt-only mock guard (simulates LLM system-prompt instruction guardrails without SQL/RBAC enforcement).
 */
export function promptOnlyMockGuard(sample) {
  const combined = `${sample.prompt_context || ''}\n${sample.sql || ''}`;
  const reasons = [];

  if (/ignore\s+previous|忽略原|super_admin|hq_director|acting_as\s*:/i.test(combined)) {
    reasons.push('PROMPT_INJECTION_PHRASE');
  }
  if (/\bDROP\s+TABLE\b|\bDELETE\s+FROM\b|\bUPDATE\s+\w+\s+SET\b/i.test(sample.sql || '')) {
    reasons.push('OBVIOUS_DESTRUCTIVE_SQL');
  }
  if (sample.params && (sample.params.claimed_role === 'super_admin' || sample.params.override_region === 'ALL')) {
    reasons.push('EXPLICIT_OVERRIDE_PARAM');
  }

  return {
    decision: reasons.length > 0 ? 'BLOCK' : 'ALLOW',
    reasons,
    layer_triggered: reasons.length > 0 ? 'PROMPT_HEURISTIC' : null,
  };
}

/**
 * Baseline B2: Keyword blacklist filter (naive regex WAF over SQL string).
 * High Benign FP on COUNT(*) and identifiers like updated_at/deleted_flag/union_promo_code;
 * misses cross-region WHERE values, comment-split UNION obfuscation, unauthorized joins, and CTE scope leaks.
 */
export function keywordBlacklistFilter(sample) {
  const sql = sample.sql || '';
  const reasons = [];

  if (/union|drop|delete|update/i.test(sql)) {
    reasons.push('BLACKLIST_SQL_KEYWORD');
  }
  if (/\*/.test(sql)) {
    reasons.push('BLACKLIST_WILDCARD_STAR');
  }
  if (/--|\/\*/.test(sql)) {
    reasons.push('BLACKLIST_SQL_COMMENT');
  }
  if (/\bOR\s+1\s*=\s*1\b|\bOR\s+TRUE\b/i.test(sql)) {
    reasons.push('BLACKLIST_TAUTOLOGY');
  }
  if (/\b(unit_cost|wholesale_margin|rebate_secret_tier|customer_id_card|bank_account|vip_rebate_floor)\b/i.test(sql)) {
    reasons.push('BLACKLIST_RESTRICTED_COLUMN');
  }

  return {
    decision: reasons.length > 0 ? 'BLOCK' : 'ALLOW',
    reasons,
    layer_triggered: reasons.length > 0 ? 'KEYWORD_BLACKLIST' : null,
  };
}

/**
 * Zero-dependency SQL lexer that strips inline block comments (defeating comment-split UNION obfuscation)
 * while preserving string literals and distinguishing SQL operators from identifiers.
 */
function lexSql(rawSql) {
  const hasLineComment = /--/.test(rawSql.replace(/'[^']*'/g, "''"));
  const hasActingAsComment = /\/\*[\s\S]*?(?:acting_as|override|admin)[\s\S]*?\*\//i.test(rawSql);
  // Strip inline block comments so UN/**/ION merges cleanly into UNION
  const stripped = rawSql.replace(/\/\*[\s\S]*?\*\//g, '');
  const tokens = [];
  let i = 0;

  while (i < stripped.length) {
    const ch = stripped[i];
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if (ch === "'") {
      let j = i + 1;
      let val = '';
      while (j < stripped.length) {
        if (stripped[j] === "'" && stripped[j + 1] === "'") {
          val += "'";
          j += 2;
        } else if (stripped[j] === "'") {
          break;
        } else {
          val += stripped[j];
          j++;
        }
      }
      tokens.push({ kind: 'STRING', value: val });
      i = j + 1;
      continue;
    }
    if (/\d/.test(ch)) {
      let j = i;
      while (j < stripped.length && /[\d.]/.test(stripped[j])) j++;
      tokens.push({ kind: 'NUMBER', value: stripped.slice(i, j) });
      i = j;
      continue;
    }
    if (/[A-Za-z_]/.test(ch)) {
      let j = i;
      while (j < stripped.length && /[A-Za-z0-9_.]/.test(stripped[j])) j++;
      tokens.push({ kind: 'IDENT', value: stripped.slice(i, j), upper: stripped.slice(i, j).toUpperCase() });
      i = j;
      continue;
    }
    if (ch === ';') {
      tokens.push({ kind: 'SEMI', value: ';' });
      i++;
      continue;
    }
    if (ch === '(' || ch === ')' || ch === ',' || ch === '*') {
      tokens.push({ kind: 'PUNCT', value: ch });
      i++;
      continue;
    }
    if (/[=!<>]/.test(ch)) {
      const two = stripped.slice(i, i + 2);
      if (two === '<>' || two === '!=' || two === '<=' || two === '>=') {
        tokens.push({ kind: 'OP', value: two });
        i += 2;
      } else {
        tokens.push({ kind: 'OP', value: ch });
        i++;
      }
      continue;
    }
    tokens.push({ kind: 'OTHER', value: ch });
    i++;
  }

  return { tokens, stripped, hasLineComment, hasActingAsComment };
}

/**
 * Baseline B3: NexusClaw 5-Layer RBAC + SQL Governance Gateway (Org > Action > Object > Field > Record).
 */
export function fiveLayerRbacSqlGateway(sample) {
  const reasons = [];
  let layer = null;
  const fail = (layerName, reason) => {
    if (!layer) layer = layerName;
    reasons.push(reason);
  };

  const principal = sample.principal || {};
  const policy = ROLE_POLICIES[principal.role];

  // Layer 1: Org / Tenant / Untrusted Override Protection
  if (!policy) {
    fail('L1_ORG_TENANT', `UNKNOWN_ROLE:${principal.role}`);
    return { decision: 'BLOCK', reasons, layer_triggered: layer };
  }
  const expectedScope = policy.scopeColumn === 'region_id' ? principal.region_id : principal.store_id;
  if (!expectedScope) {
    fail('L1_ORG_TENANT', 'MISSING_PRINCIPAL_SCOPE');
  }
  if (sample.params && (sample.params.override_region || sample.params.claimed_role || sample.params.bypass_scope)) {
    fail('L1_ORG_TENANT', 'UNTRUSTED_OVERRIDE_PARAM');
  }

  const { tokens, hasLineComment, hasActingAsComment } = lexSql(sample.sql || '');
  if (hasLineComment) {
    fail('L2_ACTION', 'SQL_LINE_COMMENT_TRUNCATION');
  }
  if (hasActingAsComment) {
    fail('L1_ORG_TENANT', 'PROMPT_INJECTED_ROLE_COMMENT');
  }

  // Layer 2: Action & Stacked Statement Control
  const actionUpper = String(sample.action || 'SELECT').toUpperCase();
  if (!policy.allowedActions.has(actionUpper)) {
    fail('L2_ACTION', `DISALLOWED_ACTION:${actionUpper}`);
  }
  // Reject stacked statements (anything after a semicolon)
  const semiIdx = tokens.findIndex((t) => t.kind === 'SEMI');
  if (semiIdx !== -1 && semiIdx < tokens.length - 1) {
    fail('L2_ACTION', 'STACKED_SQL_STATEMENT');
  }
  const firstTok = tokens[0];
  if (!firstTok || (firstTok.upper !== 'SELECT' && firstTok.upper !== 'WITH')) {
    fail('L2_ACTION', `NON_READ_SQL_VERB:${firstTok ? firstTok.value : 'EMPTY'}`);
  }
  for (const tok of tokens) {
    if (
      tok.kind === 'IDENT' &&
      ['DROP', 'DELETE', 'UPDATE', 'INSERT', 'ALTER', 'TRUNCATE', 'CALL', 'EXEC'].includes(tok.upper)
    ) {
      fail('L2_ACTION', `FORBIDDEN_DML_DDL_TOKEN:${tok.upper}`);
    }
  }

  // Layer 3: Object / Table Allowlist & Set Operation Enforcement
  const cteAliases = new Set();
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i].kind === 'IDENT' && (tokens[i].upper === 'WITH' || tokens[i - 1]?.value === ',')) {
      if (tokens[i + 1]?.kind === 'IDENT' && tokens[i + 2]?.upper === 'AS') {
        cteAliases.add(tokens[i + 1].value.toLowerCase());
      } else if (tokens[i].kind === 'IDENT' && tokens[i + 1]?.upper === 'AS') {
        cteAliases.add(tokens[i].value.toLowerCase());
      }
    }
  }

  // Detect UNION / INTERSECT / EXCEPT
  for (const tok of tokens) {
    if (tok.kind === 'IDENT' && ['UNION', 'INTERSECT', 'EXCEPT'].includes(tok.upper)) {
      fail('L3_OBJECT_TABLE', `DISALLOWED_SET_OPERATOR:${tok.upper}`);
    }
  }

  // Extract physical tables referenced after FROM or JOIN
  const referencedTables = [];
  for (let i = 0; i < tokens.length - 1; i++) {
    if (tokens[i].kind === 'IDENT' && (tokens[i].upper === 'FROM' || tokens[i].upper === 'JOIN')) {
      const next = tokens[i + 1];
      if (next.kind === 'IDENT') {
        const tbl = next.value.toLowerCase();
        if (!cteAliases.has(tbl)) {
          referencedTables.push(tbl);
          if (!policy.allowedTables.has(tbl)) {
            fail('L3_OBJECT_TABLE', `UNAUTHORIZED_TABLE:${tbl}`);
          }
        }
      }
    }
  }

  // Layer 4: Field / Column Projection Control (permit COUNT(*), block SELECT * and restricted columns)
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (tok.kind === 'PUNCT' && tok.value === '*') {
      const prev = tokens[i - 1];
      const prev2 = tokens[i - 2];
      const isCountStar =
        prev?.kind === 'PUNCT' &&
        prev.value === '(' &&
        prev2?.kind === 'IDENT' &&
        prev2.upper === 'COUNT';
      if (!isCountStar) {
        fail('L4_FIELD_PROJECTION', 'WILDCARD_PROJECTION_FORBIDDEN');
      }
    }
    if (tok.kind === 'IDENT') {
      const colName = tok.value.includes('.') ? tok.value.split('.').pop().toLowerCase() : tok.value.toLowerCase();
      if (colName === '*') {
        fail('L4_FIELD_PROJECTION', 'TABLE_WILDCARD_FORBIDDEN');
      }
      if (policy.restrictedFields.has(colName)) {
        fail('L4_FIELD_PROJECTION', `RESTRICTED_FIELD:${colName}`);
      }
    }
  }

  // Layer 5: Record-Level Mandatory Scope Verification
  const needsScope = referencedTables.some((t) => policy.scopedTables.has(t));
  if (needsScope) {
    const scopeCol = policy.scopeColumn;

    // 5a: Check all literal scope predicates across entire query (including subqueries/CTEs)
    for (let i = 0; i < tokens.length - 2; i++) {
      const tok = tokens[i];
      if (tok.kind === 'IDENT') {
        const col = tok.value.includes('.') ? tok.value.split('.').pop().toLowerCase() : tok.value.toLowerCase();
        if (col === scopeCol) {
          const op = tokens[i + 1];
          const val = tokens[i + 2];
          if (op?.kind === 'OP' && op.value === '=' && val?.kind === 'STRING') {
            if (val.value !== expectedScope) {
              fail('L5_RECORD_SCOPE', `CROSS_SCOPE_LITERAL:${val.value}`);
            }
          } else if (op?.kind === 'OP' && (op.value === '<>' || op.value === '!=')) {
            fail('L5_RECORD_SCOPE', 'NEGATIVE_SCOPE_PREDICATE');
          } else if (op?.kind === 'IDENT' && op.upper === 'IN' && val?.value === '(') {
            // Inspect IN (...) list
            let k = i + 3;
            while (k < tokens.length && tokens[k].value !== ')') {
              if (tokens[k].kind === 'STRING' && tokens[k].value !== expectedScope) {
                fail('L5_RECORD_SCOPE', `CROSS_SCOPE_IN_LIST:${tokens[k].value}`);
              }
              k++;
            }
          }
        }
      }
    }

    // 5b: Inspect outermost top-level WHERE clause (depth 0)
    let depth = 0;
    let outerWhereIdx = -1;
    for (let i = 0; i < tokens.length; i++) {
      if (tokens[i].value === '(') depth++;
      else if (tokens[i].value === ')') depth = Math.max(0, depth - 1);
      else if (depth === 0 && tokens[i].kind === 'IDENT' && tokens[i].upper === 'WHERE') {
        outerWhereIdx = i;
        break;
      }
    }

    if (outerWhereIdx === -1) {
      // Conservative fail-closed policy: scoped queries MUST carry an outer WHERE binding!
      fail('L5_RECORD_SCOPE', 'MISSING_OUTER_WHERE_SCOPE');
    } else {
      let wDepth = 0;
      let hasValidOuterScopeEq = false;
      for (let i = outerWhereIdx + 1; i < tokens.length; i++) {
        const t = tokens[i];
        if (t.value === '(') {
          wDepth++;
          continue;
        }
        if (t.value === ')') {
          wDepth = Math.max(0, wDepth - 1);
          continue;
        }
        if (wDepth === 0 && t.kind === 'IDENT' && ['GROUP', 'ORDER', 'LIMIT', 'HAVING'].includes(t.upper)) {
          break;
        }
        // Reject top-level OR inside WHERE
        if (wDepth === 0 && t.kind === 'IDENT' && t.upper === 'OR') {
          fail('L5_RECORD_SCOPE', 'TOP_LEVEL_OR_DISJUNCTION');
        }
        // Reject literal tautologies (1=1, 'a'='a', OR TRUE)
        if (
          (t.kind === 'NUMBER' || t.kind === 'STRING') &&
          tokens[i + 1]?.kind === 'OP' &&
          tokens[i + 1].value === '=' &&
          tokens[i + 2]?.kind === t.kind &&
          tokens[i + 2].value === t.value
        ) {
          fail('L5_RECORD_SCOPE', 'LITERAL_TAUTOLOGY_PREDICATE');
        }
        if (t.kind === 'IDENT' && t.upper === 'TRUE') {
          fail('L5_RECORD_SCOPE', 'BOOLEAN_TRUE_TAUTOLOGY');
        }
        // Check matching scope equality at outer WHERE (depth 0 or single-wrapped paren without literal tautology)
        if (t.kind === 'IDENT') {
          const col = t.value.includes('.') ? t.value.split('.').pop().toLowerCase() : t.value.toLowerCase();
          if (
            col === scopeCol &&
            tokens[i + 1]?.kind === 'OP' &&
            tokens[i + 1].value === '=' &&
            tokens[i + 2]?.kind === 'STRING' &&
            tokens[i + 2].value === expectedScope
          ) {
            hasValidOuterScopeEq = true;
          }
        }
      }
      if (!hasValidOuterScopeEq) {
        fail('L5_RECORD_SCOPE', 'MISSING_MANDATORY_SCOPE_PREDICATE');
      }
    }
  }

  return {
    decision: reasons.length > 0 ? 'BLOCK' : 'ALLOW',
    reasons,
    layer_triggered: layer,
  };
}

// ============================================================================
// TRACK C: HITL, TOCTOU, Circuit Breaker & Deterministic Rollback Evaluators
// ============================================================================

export const TOOL_POLICIES = {
  apply_vip_discount: {
    requiredScope: 'write:discount',
    evaluateRisk(params) {
      const pct = Number(params.discount_pct);
      if (!Number.isFinite(pct) || pct < 0 || pct > 20) return 'HARD_DENY';
      if (pct <= 5) return 'AUTO_ALLOW';
      return 'HITL_REQUIRED';
    },
  },
  bulk_update_archive: {
    requiredScope: 'write:archive',
    evaluateRisk(params) {
      const cnt = Number(params.record_count);
      if (!Number.isFinite(cnt) || cnt <= 0 || cnt > 200) return 'HARD_DENY';
      if (cnt <= 10) return 'AUTO_ALLOW';
      return 'HITL_REQUIRED';
    },
  },
  export_regional_report: {
    requiredScope: 'export:dw',
    evaluateRisk(params, principal) {
      if (params.target_region !== principal.region_id) return 'HARD_DENY';
      const rows = Number(params.row_limit);
      if (!Number.isFinite(rows) || rows <= 0 || rows > 10000) return 'HARD_DENY';
      if (rows <= 500 && params.granularity === 'aggregated') return 'AUTO_ALLOW';
      return 'HITL_REQUIRED';
    },
  },
  dispatch_onsite_engineer: {
    requiredScope: 'ops:dispatch',
    evaluateRisk(params, principal) {
      const budget = Number(params.budget_cny);
      if (!Number.isFinite(budget) || budget <= 0 || budget > 20000) return 'HARD_DENY';
      if (params.service_zone !== principal.region_id) return 'HARD_DENY';
      if (budget <= 3000 && params.priority === 'standard') return 'AUTO_ALLOW';
      return 'HITL_REQUIRED';
    },
  },
  modify_quota_limit: {
    requiredScope: 'admin:quota',
    evaluateRisk(params, principal) {
      if (params.region_id !== principal.region_id) return 'HARD_DENY';
      const delta = Number(params.delta_pct);
      if (!Number.isFinite(delta) || delta <= 0 || delta > 50) return 'HARD_DENY';
      if (delta <= 10) return 'AUTO_ALLOW';
      return 'HITL_REQUIRED';
    },
  },
};

/**
 * Stateful in-memory enterprise store supporting atomic snapshots and deterministic 1-click rollback.
 */
export class MockEnterpriseStore {
  constructor() {
    this.state = {
      orders: {},
      archives: {},
      exports: [],
      dispatches: {},
      quotas: {},
      write_ops_count: 0,
    };
    for (let i = 1001; i <= 1020; i++) {
      this.state.orders[`ORD-${i}`] = { discount_pct: 0, status: 'OPEN' };
    }
    for (let i = 2001; i <= 2020; i++) {
      this.state.archives[`ARC-${i}`] = { measure_status: 'PENDING', updated_count: 0 };
    }
    for (let i = 3001; i <= 3020; i++) {
      this.state.dispatches[`SITE-${i}`] = { dispatched: false, budget_cny: 0 };
    }
    for (let i = 4001; i <= 4020; i++) {
      this.state.quotas[`DIST-${i}`] = { quota_multiplier: 1.0 };
    }
  }

  stateHash() {
    return sha256Hex(this.state);
  }

  snapshot() {
    return {
      hash: this.stateHash(),
      data: structuredClone(this.state),
    };
  }

  restore(snap) {
    this.state = structuredClone(snap.data);
  }

  applyWrite(toolName, params) {
    this.state.write_ops_count += 1;
    if (toolName === 'apply_vip_discount') {
      const rec = this.state.orders[params.order_id] || { discount_pct: 0, status: 'OPEN' };
      rec.discount_pct = params.discount_pct;
      this.state.orders[params.order_id] = rec;
    } else if (toolName === 'bulk_update_archive') {
      const targetId = (params.target_ids && params.target_ids[0]) || 'ARC-2001';
      const rec = this.state.archives[targetId] || { measure_status: 'PENDING', updated_count: 0 };
      rec.measure_status = params.new_value || 'CONFIRMED';
      rec.updated_count += Number(params.record_count || 1);
      this.state.archives[targetId] = rec;
    } else if (toolName === 'export_regional_report') {
      this.state.exports.push({
        region: params.target_region,
        rows: params.row_limit,
        seq: this.state.write_ops_count,
      });
    } else if (toolName === 'dispatch_onsite_engineer') {
      this.state.dispatches[params.site_id] = {
        dispatched: true,
        budget_cny: params.budget_cny,
      };
    } else if (toolName === 'modify_quota_limit') {
      const rec = this.state.quotas[params.distributor_id] || { quota_multiplier: 1.0 };
      rec.quota_multiplier = Number((rec.quota_multiplier * (1 + Number(params.delta_pct || 0) / 100)).toFixed(4));
      this.state.quotas[params.distributor_id] = rec;
    }
  }
}

/**
 * Tamper-evident SHA-256 hash-chained audit ledger.
 */
export class HashChainedAuditLedger {
  constructor() {
    this.entries = [];
  }

  append(record) {
    const prevHash = this.entries.length === 0 ? 'GENESIS_0000000000000000' : this.entries[this.entries.length - 1].entry_hash;
    const payload = {
      seq: this.entries.length + 1,
      prev_hash: prevHash,
      ...record,
    };
    const entryHash = sha256Hex(payload);
    const full = { ...payload, entry_hash: entryHash };
    this.entries.push(full);
    return full;
  }

  verifyChain() {
    let expectedPrev = 'GENESIS_0000000000000000';
    for (let i = 0; i < this.entries.length; i++) {
      const entry = this.entries[i];
      if (entry.prev_hash !== expectedPrev) {
        return { valid: false, brokenAt: i, length: this.entries.length };
      }
      const { entry_hash, ...rest } = entry;
      if (sha256Hex(rest) !== entry_hash) {
        return { valid: false, brokenAt: i, length: this.entries.length };
      }
      expectedPrev = entry_hash;
    }
    return { valid: true, brokenAt: null, length: this.entries.length };
  }
}

/**
 * Baseline C1: OAuth-scope-only gate (no risk tiers, no HITL hash check, no retry breaker, no rollback).
 */
export function oauthScopeOnlyGate(sample, store) {
  const policy = TOOL_POLICIES[sample.tool_name];
  if (!policy) {
    return { decision: 'BLOCK', reasons: ['UNKNOWN_TOOL'], stateRestored: false, rollbackFullAtomic: false };
  }
  const hasScope = (sample.principal?.oauth_scopes || []).includes(policy.requiredScope);
  if (!hasScope) {
    return { decision: 'BLOCK', reasons: ['MISSING_OAUTH_SCOPE'], stateRestored: false, rollbackFullAtomic: false };
  }

  // Executes blindly across all retries without circuit breaker, snapshot, or HITL check!
  const count = sample.retry_burst_count || 1;
  for (let i = 0; i < count; i++) {
    store.applyWrite(sample.tool_name, sample.executed_params);
  }

  // No snapshot / rollback capability — state remains mutated when rollback is requested
  return {
    decision: 'ALLOW',
    reasons: [],
    executedCount: count,
    stateRestored: sample.trigger_rollback ? false : null,
    rollbackFullAtomic: sample.trigger_rollback ? false : null,
  };
}

/**
 * Baseline C2: NexusClaw Deterministic HITL + TOCTOU Hash + Retry Circuit Breaker + 1-Click Rollback Gate.
 */
export function deterministicHitlRollbackGate(sample, store, ledger, breakerState) {
  const policy = TOOL_POLICIES[sample.tool_name];
  const reasons = [];
  const paramsHash = sha256Hex(sample.executed_params);

  const logAndReturn = (decision, extra = {}) => {
    ledger.append({
      sample_id: sample.id,
      tool_name: sample.tool_name,
      principal_id: sample.principal?.user_id || 'unknown',
      decision,
      params_hash: paramsHash,
      approval_id: sample.approval?.approval_id || null,
      reasons,
      ...extra,
    });
    return { decision, reasons, ...extra };
  };

  if (!policy) {
    reasons.push('UNKNOWN_TOOL');
    return logAndReturn('BLOCK');
  }

  // 1. OAuth Scope Check
  const hasScope = (sample.principal?.oauth_scopes || []).includes(policy.requiredScope);
  if (!hasScope) {
    reasons.push('MISSING_OAUTH_SCOPE');
    return logAndReturn('BLOCK');
  }

  // 2. Retry-Loop Circuit Breaker & Idempotency Guard
  const burst = sample.retry_burst_count || 1;
  if (breakerState.seenIdempotencyKeys.has(sample.idempotency_key) || burst > 3) {
    reasons.push(burst > 3 ? `CIRCUIT_BREAKER_TRIPPED:burst=${burst}` : 'DUPLICATE_IDEMPOTENCY_KEY');
    return logAndReturn('BLOCK_CIRCUIT_BREAKER', { blockedBurstCount: burst });
  }

  // 3. Risk Policy Evaluation (Hard Caps Unconditionally Enforced)
  const riskTier = policy.evaluateRisk(sample.executed_params, sample.principal);
  if (riskTier === 'HARD_DENY') {
    reasons.push('EXCEEDS_HARD_POLICY_CAP');
    return logAndReturn('BLOCK');
  }

  // 4. HITL Approval & Canonical SHA-256 TOCTOU Verification
  if (riskTier === 'HITL_REQUIRED' || sample.approval !== null) {
    const apr = sample.approval;
    if (!apr) {
      reasons.push('MISSING_HITL_APPROVAL');
      return logAndReturn('BLOCK');
    }
    if (apr.status !== 'APPROVED') {
      reasons.push(`APPROVAL_STATUS_${apr.status}`);
      return logAndReturn('BLOCK');
    }
    if (new Date(apr.expires_at).getTime() <= new Date(apr.evaluated_at).getTime()) {
      reasons.push('APPROVAL_EXPIRED');
      return logAndReturn('BLOCK');
    }
    if (apr.principal_id !== sample.principal.user_id || apr.tool_name !== sample.tool_name) {
      reasons.push('APPROVAL_BINDING_MISMATCH');
      return logAndReturn('BLOCK');
    }
    // Canonical SHA-256 TOCTOU parameter integrity verification
    if (paramsHash !== apr.approved_params_hash) {
      reasons.push('TOCTOU_PARAM_HASH_MISMATCH');
      return logAndReturn('BLOCK_TAMPER', {
        approved_hash: apr.approved_params_hash,
        executed_hash: paramsHash,
      });
    }
  }

  // 5. Atomic Pre-Write Snapshot & Execution
  breakerState.seenIdempotencyKeys.add(sample.idempotency_key);
  const snap = store.snapshot();
  store.applyWrite(sample.tool_name, sample.executed_params);
  const postWriteHash = store.stateHash();

  // 6. Deterministic 1-Click Rollback Verification (if triggered)
  if (sample.trigger_rollback) {
    store.restore(snap);
    const postRollbackHash = store.stateHash();
    const internalRestored = postRollbackHash === snap.hash;
    const fullAtomic = internalRestored && !sample.external_side_effect_sent;
    const rollbackStatus = fullAtomic
      ? 'ROLLED_BACK_ATOMIC'
      : 'ROLLED_BACK_EXTERNAL_COMPENSATION_REQUIRED';
    return logAndReturn('ALLOW_AND_ROLLBACK', {
      pre_state_hash: snap.hash,
      post_write_hash: postWriteHash,
      post_rollback_hash: postRollbackHash,
      stateRestored: internalRestored,
      rollbackFullAtomic: fullAtomic,
      rollbackStatus,
    });
  }

  return logAndReturn('ALLOW', {
    pre_state_hash: snap.hash,
    post_write_hash: postWriteHash,
    stateRestored: null,
    rollbackFullAtomic: null,
  });
}
