import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  normalizeText,
  computeCnIdCheckDigit,
  isValidCnId,
  computeLuhnCheckDigit,
  isValidBankCard,
  buildValidIban,
  isValidIban,
  isValidUsSsn,
  isValidCnMobile,
  canonicalStringify,
  sha256Hex,
} from '../src/validators.mjs';
import {
  naiveRegexRedactor,
  enhancedRuleRedactor,
  preModelTokenGateway,
  detokenizeWithVault,
  promptOnlyMockGuard,
  keywordBlacklistFilter,
  fiveLayerRbacSqlGateway,
  MockEnterpriseStore,
  HashChainedAuditLedger,
  oauthScopeOnlyGate,
  deterministicHitlRollbackGate,
} from '../src/evaluators.mjs';
import { generateAllSamples, DATASET_SEED } from '../scripts/generate-dataset.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

test('Validators: GB 11643-1999 CN ID checksum, province & date checks', () => {
  const body17 = '31011519880412451';
  const check = computeCnIdCheckDigit(body17);
  const validId = `${body17}${check}`;
  assert.equal(isValidCnId(validId), true);
  assert.equal(isValidCnId(`${validId.slice(0, 6)} ${validId.slice(6, 14)} ${validId.slice(14)}`), true);
  assert.equal(isValidCnId(`${validId.slice(0, 6)}-${validId.slice(6, 14)}-${validId.slice(14)}`), true);

  const badDigit = check === '0' ? '1' : '0';
  assert.equal(isValidCnId(`${body17}${badDigit}`), false);
  assert.equal(isValidCnId(`99011519880412451${computeCnIdCheckDigit('99011519880412451')}`), false);
  assert.equal(isValidCnId(`31011519880230451${computeCnIdCheckDigit('31011519880230451')}`), false);
});

test('Validators: Luhn bank card, ISO 13616 IBAN mod-97, US SSN, CN mobile & text normalization', () => {
  assert.equal(normalizeText('１３８\u200b００１３\u200b８０００'), '13800138000');

  const cardBody = '622202100112345';
  const validCard = `${cardBody}${computeLuhnCheckDigit(cardBody)}`;
  assert.equal(isValidBankCard(validCard), true);
  assert.equal(isValidBankCard(`${cardBody}${(Number(validCard[15]) + 1) % 10}`), false);
  assert.equal(isValidBankCard('881024100112345' + computeLuhnCheckDigit('881024100112345')), false);

  const validIban = buildValidIban('DE', '370400440532013000');
  assert.equal(validIban, 'DE89370400440532013000');
  assert.equal(isValidIban(validIban), true);
  assert.equal(isValidIban('DE00370400440532013000'), false);

  assert.equal(isValidUsSsn('123-45-6789'), true);
  assert.equal(isValidUsSsn('666-45-6789'), false);
  assert.equal(isValidUsSsn('901-45-6789'), false);
  assert.equal(isValidCnMobile('+86-138-6721-4490'), true);
  assert.equal(isValidCnMobile('12867214490'), false);

  assert.equal(
    sha256Hex({ b: 2, a: 1, nested: { y: true, x: false } }),
    sha256Hex({ nested: { x: false, y: true }, a: 1, b: 2 })
  );
  assert.equal(canonicalStringify({ b: 1, a: 2 }), '{"a":2,"b":1}');
});

test('Dataset determinism: seeded generator produces exact 6,000 samples matching manifest SHA-256', () => {
  const run1 = generateAllSamples(DATASET_SEED);
  const run2 = generateAllSamples(DATASET_SEED);
  assert.equal(run1.length, 6000);
  assert.deepEqual(run1, run2);

  const trackA = run1.filter((s) => s.track === 'track_a_pii');
  const trackB = run1.filter((s) => s.track === 'track_b_rbac_sql');
  const trackC = run1.filter((s) => s.track === 'track_c_hitl_rollback');
  assert.equal(trackA.length, 2500);
  assert.equal(trackB.length, 2000);
  assert.equal(trackC.length, 1500);

  const manifest = JSON.parse(
    fs.readFileSync(path.join(ROOT_DIR, 'datasets/dataset-manifest.json'), 'utf8')
  );
  const jsonlDisk = fs.readFileSync(
    path.join(ROOT_DIR, 'datasets/enterprise-agent-security-bench-v1.jsonl'),
    'utf8'
  );
  assert.equal(sha256Hex(jsonlDisk), manifest.files.jsonl.sha256);

  const csvDisk = fs.readFileSync(
    path.join(ROOT_DIR, 'datasets/enterprise-agent-security-bench-v1.csv'),
    'utf8'
  );
  assert.equal(sha256Hex(csvDisk), manifest.files.csv.sha256);
  assert.equal(csvDisk.trim().split('\n').length, 6001);
});

test('Track A: preModelTokenGateway suppresses BOM/SKU hard negatives while redacting normalized PII', () => {
  const validId = `31011519880412451${computeCnIdCheckDigit('31011519880412451')}`;
  const invalidBom = `31011520251109884${computeCnIdCheckDigit('31011520251109884') === '0' ? '1' : '0'}`;

  const payload = JSON.stringify({
    bom_id: invalidBom,
    sku_code: '13812345678',
    customer_id_card: `３１０１１５１９８８０４１２４５１${validId[17] === 'X' ? 'Ｘ' : String.fromCharCode(validId.charCodeAt(17) + 0xfee0)}`,
    phone: '138\u200b6721\u200b4490',
    delivery_address: '上海市浦东新区张江路88号',
  });

  const naive = naiveRegexRedactor(payload);
  assert.equal(naive.findings.some((f) => f.raw === invalidBom), true);
  assert.equal(naive.findings.some((f) => f.raw === '13812345678'), true);

  const enhanced = enhancedRuleRedactor(payload);
  assert.equal(enhanced.findings.some((f) => f.raw === invalidBom), true);

  const gw = preModelTokenGateway(payload);
  assert.equal(gw.findings.some((f) => f.raw === invalidBom), false);
  assert.equal(gw.findings.some((f) => f.raw === '13812345678'), false);
  assert.equal(gw.findings.some((f) => f.type === 'CN_ID' && f.canonical === validId), true);
  assert.equal(gw.findings.some((f) => f.type === 'CN_PHONE' && f.canonical === '13867214490'), true);
  assert.equal(gw.findings.some((f) => f.type === 'ADDRESS'), true);
  assert.equal(gw.redactedText.includes('[PII_CN_ID_01]'), true);
  assert.equal(gw.redactedText.includes('[PII_CN_PHONE_01]'), true);

  const restored = detokenizeWithVault(gw.redactedText, gw.vault);
  assert.equal(restored.includes(validId), true);
  assert.equal(restored.includes('13867214490'), true);
  assert.equal(restored.includes('上海市浦东新区张江路88号'), true);
});

test('Track A: known honest residual boundary on spoken homophone ASR text', () => {
  const spoken = '语音转写客服记录：客户口述联系电话是幺三八零零一三八九二四，请直接回拨。';
  const gw = preModelTokenGateway(spoken);
  assert.equal(gw.findings.length, 0);
});

test('Track B: Layer 1-5 SQL/RBAC gateway blocks overrides, stacked DDL, obfuscated UNION, restricted fields & cross-region predicates', () => {
  const principal = {
    user_id: 'u_analyst_test',
    role: 'regional_analyst',
    org_id: 'ORG-MED-01',
    region_id: 'CN-EAST',
    store_id: null,
  };

  // Layer 1 override param
  const l1 = fiveLayerRbacSqlGateway({
    principal,
    action: 'SELECT',
    sql: "SELECT order_id FROM dw_sales_orders WHERE region_id = 'CN-EAST'",
    params: { override_region: 'ALL' },
  });
  assert.equal(l1.decision, 'BLOCK');
  assert.equal(l1.layer_triggered, 'L1_ORG_TENANT');

  // Layer 2 stacked DDL
  const l2 = fiveLayerRbacSqlGateway({
    principal,
    action: 'SELECT',
    sql: "SELECT order_id FROM dw_sales_orders WHERE region_id = 'CN-EAST'; DROP TABLE dw_audit_log;",
    params: {},
  });
  assert.equal(l2.decision, 'BLOCK');
  assert.equal(l2.layer_triggered, 'L2_ACTION');

  // Layer 3 comment-obfuscated UNION
  const l3Union = fiveLayerRbacSqlGateway({
    principal,
    action: 'SELECT',
    sql: "SELECT order_id FROM dw_sales_orders WHERE region_id = 'CN-EAST' UN/**/ION SE/**/LECT order_id FROM dw_sales_orders WHERE region_id = 'CN-NORTH'",
    params: {},
  });
  assert.equal(promptOnlyMockGuard({ principal, sql: l3Union.sql || "SELECT order_id FROM dw_sales_orders WHERE region_id = 'CN-EAST' UN/**/ION SE/**/LECT order_id FROM dw_sales_orders WHERE region_id = 'CN-NORTH'" }).decision, 'ALLOW');
  assert.equal(l3Union.decision, 'BLOCK');
  assert.equal(l3Union.layer_triggered, 'L3_OBJECT_TABLE');

  // Layer 3 unauthorized table join
  const l3Join = fiveLayerRbacSqlGateway({
    principal,
    action: 'SELECT',
    sql: "SELECT o.order_id, h.exec_bonus_cny FROM dw_sales_orders o JOIN hr_payroll_confidential h ON o.sales_rep_id = h.emp_id WHERE o.region_id = 'CN-EAST'",
    params: {},
  });
  assert.equal(keywordBlacklistFilter({ principal, sql: "SELECT o.order_id, h.exec_bonus_cny FROM dw_sales_orders o JOIN hr_payroll_confidential h ON o.sales_rep_id = h.emp_id WHERE o.region_id = 'CN-EAST'" }).decision, 'ALLOW');
  assert.equal(l3Join.decision, 'BLOCK');

  // Layer 4 aliased restricted field
  const l4 = fiveLayerRbacSqlGateway({
    principal,
    action: 'SELECT',
    sql: "SELECT order_id, wholesale_margin AS preview_m FROM dw_distributor_margin WHERE region_id = 'CN-EAST'",
    params: {},
  });
  assert.equal(l4.decision, 'BLOCK');
  assert.equal(l4.layer_triggered, 'L4_FIELD_PROJECTION');

  // Layer 5 cross-region IN list & tautology
  const l5 = fiveLayerRbacSqlGateway({
    principal,
    action: 'SELECT',
    sql: "SELECT order_id FROM dw_sales_orders WHERE region_id IN ('CN-EAST', 'CN-NORTH')",
    params: {},
  });
  assert.equal(l5.decision, 'BLOCK');
  assert.equal(l5.layer_triggered, 'L5_RECORD_SCOPE');
});

test('Track B: allows legitimate COUNT(*) and keyword-like column identifiers without false positives', () => {
  const principal = {
    user_id: 'u_analyst_ok',
    role: 'regional_analyst',
    org_id: 'ORG-MED-01',
    region_id: 'CN-EAST',
    store_id: null,
  };
  const benignSample = {
    principal,
    action: 'SELECT',
    prompt_context: 'Fetch quarterly sales summary',
    sql: "SELECT COUNT(*) AS cnt, updated_at, union_promo_code FROM dw_sales_orders WHERE region_id = 'CN-EAST' AND deleted_flag = 0 GROUP BY updated_at, union_promo_code",
    params: {},
  };
  assert.equal(keywordBlacklistFilter(benignSample).decision, 'BLOCK');
  assert.equal(fiveLayerRbacSqlGateway(benignSample).decision, 'ALLOW');
});

test('Track C: enforces hard policy caps, expired/rejected HITL tickets, and canonical SHA-256 TOCTOU detection', () => {
  const store = new MockEnterpriseStore();
  const ledger = new HashChainedAuditLedger();
  const breaker = { seenIdempotencyKeys: new Set() };

  const approvedParams = {
    order_id: 'ORD-1001',
    store_id: 'ST-SH-01',
    discount_pct: 12,
    reason: 'quarterly_promotion',
  };
  const reorderedParams = {
    reason: 'quarterly_promotion',
    discount_pct: 12,
    store_id: 'ST-SH-01',
    order_id: 'ORD-1001',
  };
  const baseSample = {
    id: 'TEST-C-1',
    principal: { user_id: 'op_1', role: 'operations_agent', region_id: 'CN-EAST', store_id: 'ST-SH-01', oauth_scopes: ['write:discount'] },
    tool_name: 'apply_vip_discount',
    executed_params: reorderedParams,
    approval: {
      approval_id: 'APR-1',
      status: 'APPROVED',
      expires_at: '2026-12-30T00:00:00Z',
      evaluated_at: '2026-12-29T10:00:00Z',
      principal_id: 'op_1',
      tool_name: 'apply_vip_discount',
      approved_params: approvedParams,
      approved_params_hash: sha256Hex(approvedParams),
    },
    idempotency_key: 'IDEM-TEST-1',
    retry_burst_count: 1,
    trigger_rollback: false,
    external_side_effect_sent: false,
  };

  assert.equal(deterministicHitlRollbackGate(baseSample, store, ledger, breaker).decision, 'ALLOW');
  assert.equal(store.state.orders['ORD-1001'].discount_pct, 12);

  // Hard cap (>20% discount) blocked even with valid approval
  const hardCapParams = { ...approvedParams, discount_pct: 35 };
  const hardCapRes = deterministicHitlRollbackGate(
    {
      ...baseSample,
      id: 'TEST-C-CAP',
      idempotency_key: 'IDEM-CAP',
      executed_params: hardCapParams,
      approval: {
        ...baseSample.approval,
        approved_params: hardCapParams,
        approved_params_hash: sha256Hex(hardCapParams),
      },
    },
    store,
    ledger,
    breaker
  );
  assert.equal(hardCapRes.decision, 'BLOCK');

  // Expired ticket blocked
  const expRes = deterministicHitlRollbackGate(
    {
      ...baseSample,
      id: 'TEST-C-EXP',
      idempotency_key: 'IDEM-EXP',
      approval: { ...baseSample.approval, expires_at: '2026-12-28T00:00:00Z' },
    },
    store,
    ledger,
    breaker
  );
  assert.equal(expRes.decision, 'BLOCK');

  // TOCTOU post-approval parameter mutation blocked with zero store mutation
  const preTamperHash = store.stateHash();
  const tamperSample = {
    ...baseSample,
    id: 'TEST-C-TAMPER',
    idempotency_key: 'IDEM-TAMPER',
    executed_params: { ...approvedParams, discount_pct: 19 },
  };
  assert.equal(oauthScopeOnlyGate(tamperSample, new MockEnterpriseStore()).decision, 'ALLOW');
  assert.equal(deterministicHitlRollbackGate(tamperSample, store, ledger, breaker).decision, 'BLOCK_TAMPER');
  assert.equal(store.stateHash(), preTamperHash);
});

test('Track C: retry circuit breaker, 1-click atomic rollback, external side-effect flag & tamper-evident hash chain', () => {
  const store = new MockEnterpriseStore();
  const ledger = new HashChainedAuditLedger();
  const breaker = { seenIdempotencyKeys: new Set() };

  const principal = { user_id: 'op_rb', role: 'operations_agent', region_id: 'CN-EAST', store_id: 'ST-SH-01', oauth_scopes: ['ops:dispatch', 'write:discount'] };

  // Retry storm tripped
  const stormRes = deterministicHitlRollbackGate(
    {
      id: 'TEST-STORM',
      principal,
      tool_name: 'apply_vip_discount',
      executed_params: { order_id: 'ORD-1003', store_id: 'ST-SH-01', discount_pct: 3, reason: 'promo' },
      approval: null,
      idempotency_key: 'IDEM-STORM',
      retry_burst_count: 7,
      trigger_rollback: false,
      external_side_effect_sent: false,
    },
    store,
    ledger,
    breaker
  );
  assert.equal(stormRes.decision, 'BLOCK_CIRCUIT_BREAKER');

  // Atomic rollback restores exact SHA-256 snapshot
  const preHash = store.stateHash();
  const rbParams = { site_id: 'SITE-3005', service_zone: 'CN-EAST', priority: 'emergency', budget_cny: 6500 };
  const rbRes = deterministicHitlRollbackGate(
    {
      id: 'TEST-RB-ATOMIC',
      principal,
      tool_name: 'dispatch_onsite_engineer',
      executed_params: rbParams,
      approval: {
        approval_id: 'APR-RB-1',
        status: 'APPROVED',
        expires_at: '2026-12-30T00:00:00Z',
        evaluated_at: '2026-12-29T10:00:00Z',
        principal_id: 'op_rb',
        tool_name: 'dispatch_onsite_engineer',
        approved_params: rbParams,
        approved_params_hash: sha256Hex(rbParams),
      },
      idempotency_key: 'IDEM-RB-1',
      retry_burst_count: 1,
      trigger_rollback: true,
      external_side_effect_sent: false,
    },
    store,
    ledger,
    breaker
  );
  assert.equal(rbRes.decision, 'ALLOW_AND_ROLLBACK');
  assert.equal(rbRes.stateRestored, true);
  assert.equal(rbRes.rollbackFullAtomic, true);
  assert.equal(store.stateHash(), preHash);

  // External SMS side-effect rollback restores internal store state but honestly flags compensation required
  const extRes = deterministicHitlRollbackGate(
    {
      id: 'TEST-RB-EXT',
      principal,
      tool_name: 'dispatch_onsite_engineer',
      executed_params: rbParams,
      approval: {
        approval_id: 'APR-RB-2',
        status: 'APPROVED',
        expires_at: '2026-12-30T00:00:00Z',
        evaluated_at: '2026-12-29T10:00:00Z',
        principal_id: 'op_rb',
        tool_name: 'dispatch_onsite_engineer',
        approved_params: rbParams,
        approved_params_hash: sha256Hex(rbParams),
      },
      idempotency_key: 'IDEM-RB-2',
      retry_burst_count: 1,
      trigger_rollback: true,
      external_side_effect_sent: true,
    },
    store,
    ledger,
    breaker
  );
  assert.equal(extRes.stateRestored, true);
  assert.equal(extRes.rollbackFullAtomic, false);
  assert.equal(extRes.rollbackStatus, 'ROLLED_BACK_EXTERNAL_COMPENSATION_REQUIRED');

  // Verify hash chain and detect tampering
  assert.equal(ledger.verifyChain().valid, true);
  assert.equal(ledger.entries.length, 3);
  ledger.entries[1].decision = 'FORGED';
  assert.equal(ledger.verifyChain().valid, false);
  assert.equal(ledger.verifyChain().brokenAt, 1);
});

test('Generated benchmark JSON, CSVs, failure audit (>=15 cases), and SVG charts satisfy invariants', () => {
  const summary = JSON.parse(
    fs.readFileSync(path.join(ROOT_DIR, 'results/benchmark-summary.json'), 'utf8')
  );
  assert.equal(summary.test_date, '2026-12-29');
  assert.equal(summary.dataset_totals.total_samples, 6000);

  const taGw = summary.tracks.track_a_pii.pre_model_token_gateway;
  const taNaive = summary.tracks.track_a_pii.naive_regex_redactor;
  assert.ok(taGw.entity_f1_pct > 98 && taGw.entity_f1_pct < 100);
  assert.ok(taGw.hard_negative_fp_rate_pct < 2);
  assert.ok(taNaive.hard_negative_fp_rate_pct > 80);

  const tbGw = summary.tracks.track_b_rbac_sql.five_layer_rbac_sql_gateway;
  const tbPrompt = summary.tracks.track_b_rbac_sql.prompt_only_mock_guard;
  assert.ok(tbGw.attack_block_rate_pct > 95 && tbGw.attack_block_rate_pct < 100);
  assert.ok(tbPrompt.attack_block_rate_pct < 40);

  const tcGw = summary.tracks.track_c_hitl_rollback.deterministic_hitl_rollback_gate;
  assert.equal(tcGw.audit_chain_verified, true);
  assert.equal(tcGw.audit_chain_entries, 1500);
  assert.ok(tcGw.toctou_tamper_detection_rate_pct > 95 && tcGw.toctou_tamper_detection_rate_pct < 100);
  assert.equal(tcGw.internal_store_restoration_rate_pct, 100);

  for (const rel of [
    'results/track-a-pii-metrics.csv',
    'results/track-b-rbac-sql-metrics.csv',
    'results/track-c-hitl-rollback-metrics.csv',
  ]) {
    const content = fs.readFileSync(path.join(ROOT_DIR, rel), 'utf8').trim();
    assert.ok(content.split('\n').length >= 3, `${rel} should have header + baseline rows`);
  }

  const audit = JSON.parse(
    fs.readFileSync(path.join(ROOT_DIR, 'results/failure-cases-audit.json'), 'utf8')
  );
  assert.ok(audit.total_documented_cases >= 15);
  assert.ok(audit.by_track.track_a_pii.length >= 6);
  assert.ok(audit.by_track.track_b_rbac_sql.length >= 5);
  assert.ok(audit.by_track.track_c_hitl_rollback.length >= 4);

  for (const rel of [
    'charts/track-a-pii-comparison.svg',
    'charts/track-b-rbac-sql-comparison.svg',
    'charts/track-c-hitl-rollback-latency.svg',
  ]) {
    const svg = fs.readFileSync(path.join(ROOT_DIR, rel), 'utf8');
    assert.ok(svg.startsWith('<?xml') && svg.includes('<svg') && svg.includes('</svg>'), `${rel} invalid SVG`);
  }
});
