/**
 * FLG-18 Automated Verification Test Suite (24 Node.js built-in tests).
 * Zero external runtime dependencies: node:test, node:assert, node:fs, node:path, node:os.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { DEFAULT_SEED, sha256Hex } from '../src/prng.mjs';
import { usdToMicroUsd, microUsdToUsd, calculateTurnMicroUsd } from '../src/pricing.mjs';
import { FinOpsBudgetLedger } from '../src/budget-ledger.mjs';
import { NexusClawFinOpsLoopBreaker, fingerprintToolCall } from '../src/loop-breaker.mjs';
import { generateBenchmarkCorpus, TRACK_CONFIG } from '../src/corpus-generator.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

const CJK_RE = /[\u3000-\u303F\u3400-\u4DBF\u4E00-\u9FFF\uF900-\uFAFF\uFF00-\uFFEF]/;

function walkFiles(dir, skipDirs = new Set(['corpus'])) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith('.')) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (skipDirs.has(entry.name)) continue;
      out.push(...walkFiles(full, skipDirs));
    } else {
      out.push(full);
    }
  }
  return out;
}

// 1. Zero external runtime dependencies
test('01. package.json declares zero external runtime dependencies and ES module mode', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.dependencies, undefined);
  assert.equal(pkg.devDependencies, undefined);
  assert.equal(pkg.type, 'module');
});

// 2. Deterministic corpus generation & SHA-256 verification
test('02. Corpus generation is 100% deterministic for seed=2026122909 and matches manifest SHA-256', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'corpus', 'manifest.json'), 'utf8'));
  const diskJsonl = fs.readFileSync(path.join(ROOT, 'corpus', 'finops-5000.jsonl'), 'utf8');
  assert.equal(manifest.seed, DEFAULT_SEED);
  assert.equal(sha256Hex(diskJsonl), manifest.sha256);

  const regen = generateBenchmarkCorpus(DEFAULT_SEED);
  const regenJsonl = `${regen.map(s => JSON.stringify(s)).join('\n')}\n`;
  assert.equal(sha256Hex(regenJsonl), manifest.sha256);
  assert.equal(regen.length, 5000);
});

// 3. Exact track counts
test('03. Corpus contains exact required session counts across all 6 FLG-18 tracks', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'corpus', 'manifest.json'), 'utf8'));
  assert.equal(manifest.total_sessions, 5000);
  assert.equal(manifest.runaway_sessions, 4000);
  assert.equal(manifest.benign_sessions, 1000);
  for (const cfg of TRACK_CONFIG) {
    assert.equal(manifest.track_counts[cfg.track_id], cfg.count);
  }
});

// 4. Atomic SQLite reserveBudget -> commitActualUsage with automatic unused refund across all 5 scopes
test('04. Atomic SQLite reserveBudget -> commitActualUsage settles exact spend and refunds unused headroom', () => {
  const ledger = new FinOpsBudgetLedger({ dbPath: ':memory:' });
  try {
    const res = ledger.reserveBudget({
      sessionId: 'sess-tx-1',
      orgId: 'org_custom_furniture',
      roleId: 'bom_cad_engineer',
      dayKey: '2026-12-29',
      turnIdx: 1,
      estimatedMicroUsd: usdToMicroUsd(0.40),
      estimatedTokens: 20_000,
      requestedOutputTokens: 1_024
    });
    assert.equal(res.allowed, true);
    assert.equal(ledger.getScopeBalance('per_session', 'sess-tx-1').reserved_micro_usd, usdToMicroUsd(0.40));
    assert.equal(ledger.getScopeBalance('per_org', 'org_custom_furniture').reserved_micro_usd, usdToMicroUsd(0.40));
    assert.equal(ledger.getScopeBalance('per_day', 'org_custom_furniture:2026-12-29').reserved_micro_usd, usdToMicroUsd(0.40));

    const commit = ledger.commitActualUsage({
      reservationId: res.reservationId,
      actualMicroUsd: usdToMicroUsd(0.25),
      actualTokens: 14_500
    });
    assert.equal(commit.status, 'COMMITTED');
    assert.equal(commit.refundedMicroUsd, usdToMicroUsd(0.15));
    assert.equal(commit.refundedTokens, 5_500);

    for (const [scope, key] of [
      ['per_session', 'sess-tx-1'],
      ['per_role', 'org_custom_furniture:bom_cad_engineer'],
      ['per_org', 'org_custom_furniture'],
      ['per_day', 'org_custom_furniture:2026-12-29']
    ]) {
      const bal = ledger.getScopeBalance(scope, key);
      assert.equal(bal.reserved_micro_usd, 0, `${scope} reserved should be 0 after commit`);
      assert.equal(bal.committed_micro_usd, usdToMicroUsd(0.25), `${scope} committed should be $0.25`);
      assert.equal(bal.committed_tokens, 14_500, `${scope} committed tokens should be 14,500`);
    }
  } finally {
    ledger.close();
  }
});

// 5. Atomic SQLite refundUnused full rollback on cancelled turn
test('05. Atomic SQLite refundUnused releases 100% of reserved funds & tokens with zero leak', () => {
  const ledger = new FinOpsBudgetLedger({ dbPath: ':memory:' });
  try {
    const res = ledger.reserveBudget({
      sessionId: 'sess-refund-1',
      orgId: 'org_medical_devices',
      roleId: 'qa_regulatory_specialist',
      dayKey: '2026-12-29',
      turnIdx: 1,
      estimatedMicroUsd: usdToMicroUsd(0.55),
      estimatedTokens: 32_000,
      requestedOutputTokens: 2_000
    });
    assert.equal(res.allowed, true);

    const ref = ledger.refundUnused({
      reservationId: res.reservationId,
      reason: 'PROVIDER_TIMEOUT_ABORT'
    });
    assert.equal(ref.status, 'REFUNDED');
    assert.equal(ref.refundedMicroUsd, usdToMicroUsd(0.55));
    assert.equal(ref.refundedTokens, 32_000);

    const bal = ledger.getScopeBalance('per_session', 'sess-refund-1');
    assert.equal(bal.reserved_micro_usd, 0);
    assert.equal(bal.committed_micro_usd, 0);
    assert.equal(bal.reserved_tokens, 0);
    assert.equal(ledger.verifyLedgerIntegrity().valid, true);
  } finally {
    ledger.close();
  }
});

// 6. Hard cap enforcement across every single hierarchical scope
test('06. Atomic SQLite hard caps reject overspend across all 5 scopes without corrupting balances', () => {
  const ledger = new FinOpsBudgetLedger({ dbPath: ':memory:' });
  try {
    // 6a. per_request cap
    ledger.setScopePolicy('per_request', 's-req', { hard_usd: 0.20, hard_tokens: 10_000, max_output_tokens: 1_024 });
    const rReq = ledger.reserveBudget({
      sessionId: 's-req', orgId: 'o1', roleId: 'r1', dayKey: '2026-12-29',
      turnIdx: 1, estimatedMicroUsd: usdToMicroUsd(0.30), estimatedTokens: 5_000, requestedOutputTokens: 512
    });
    assert.equal(rReq.allowed, false);
    assert.equal(rReq.violatedScope, 'per_request');

    // 6b. per_session cap
    ledger.setScopePolicy('per_session', 's-sess', { hard_usd: 0.50, soft_usd: 0.30, hard_tokens: 100_000 });
    const ok1 = ledger.reserveBudget({
      sessionId: 's-sess', orgId: 'o1', roleId: 'r1', dayKey: '2026-12-29',
      turnIdx: 1, estimatedMicroUsd: usdToMicroUsd(0.40), estimatedTokens: 10_000
    });
    assert.equal(ok1.allowed, true);
    assert.equal(ok1.downgradeRecommended, true);
    const rSess = ledger.reserveBudget({
      sessionId: 's-sess', orgId: 'o1', roleId: 'r1', dayKey: '2026-12-29',
      turnIdx: 2, estimatedMicroUsd: usdToMicroUsd(0.20), estimatedTokens: 5_000
    });
    assert.equal(rSess.allowed, false);
    assert.equal(rSess.violatedScope, 'per_session');
    // Balance unchanged from ok1 ($0.40 reserved)
    assert.equal(ledger.getScopeBalance('per_session', 's-sess').reserved_micro_usd, usdToMicroUsd(0.40));

    // 6c. per_role cap
    ledger.setScopePolicy('per_role', 'o2:tight_role', { hard_usd: 0.25, hard_tokens: 100_000 });
    const rRole = ledger.reserveBudget({
      sessionId: 's-role', orgId: 'o2', roleId: 'tight_role', dayKey: '2026-12-29',
      turnIdx: 1, estimatedMicroUsd: usdToMicroUsd(0.30), estimatedTokens: 5_000
    });
    assert.equal(rRole.allowed, false);
    assert.equal(rRole.violatedScope, 'per_role');

    // 6d. per_org cap
    ledger.setScopePolicy('per_org', 'o3', { hard_usd: 0.15, hard_tokens: 100_000 });
    const rOrg = ledger.reserveBudget({
      sessionId: 's-org', orgId: 'o3', roleId: 'r1', dayKey: '2026-12-29',
      turnIdx: 1, estimatedMicroUsd: usdToMicroUsd(0.20), estimatedTokens: 5_000
    });
    assert.equal(rOrg.allowed, false);
    assert.equal(rOrg.violatedScope, 'per_org');

    // 6e. per_day cap
    ledger.setScopePolicy('per_day', 'o4:2026-12-29', { hard_usd: 0.18, hard_tokens: 100_000 });
    const rDay = ledger.reserveBudget({
      sessionId: 's-day', orgId: 'o4', roleId: 'r1', dayKey: '2026-12-29',
      turnIdx: 1, estimatedMicroUsd: usdToMicroUsd(0.25), estimatedTokens: 5_000
    });
    assert.equal(rDay.allowed, false);
    assert.equal(rDay.violatedScope, 'per_day');
    assert.equal(ledger.verifyLedgerIntegrity().valid, true);
  } finally {
    ledger.close();
  }
});

// 7. SHA-256 tamper-evident cost ledger verification & tamper detection
test('07. SHA-256 cost_ledger_chain verifies clean ledger and detects row-level SQL tampering immediately', () => {
  const ledger = new FinOpsBudgetLedger({ dbPath: ':memory:' });
  try {
    const r = ledger.reserveBudget({
      sessionId: 'sess-tamper', orgId: 'org_industrial_supply', roleId: 'procurement_copilot',
      dayKey: '2026-12-29', turnIdx: 1, estimatedMicroUsd: usdToMicroUsd(0.30), estimatedTokens: 12_000
    });
    ledger.commitActualUsage({ reservationId: r.reservationId, actualMicroUsd: usdToMicroUsd(0.28), actualTokens: 11_000 });

    const before = ledger.verifyLedgerIntegrity();
    assert.equal(before.valid, true);
    assert.equal(before.checkedEntries, 2);

    // Directly tamper with committed spend in SQLite
    ledger.db.prepare('UPDATE cost_ledger_chain SET delta_micro_usd = 0 WHERE seq = 2').run();

    const after = ledger.verifyLedgerIntegrity();
    assert.equal(after.valid, false);
    assert.equal(after.brokenAtSeq, 2);
    assert.equal(after.reason, 'ENTRY_HASH_MISMATCH');
  } finally {
    ledger.close();
  }
});

// 8. Deterministic state checkpoints persisted on halt
test('08. Breaker halt persists deterministic state_hash checkpoint in SQLite session_checkpoints', () => {
  const ledger = new FinOpsBudgetLedger({ dbPath: ':memory:' });
  const breaker = new NexusClawFinOpsLoopBreaker(ledger);
  try {
    breaker.startSession({
      session_id: 'sess-chk-1',
      org_id: 'org_custom_furniture',
      role_id: 'bom_cad_engineer',
      day_key: '2026-12-29',
      initial_model_tier: 'frontier_general'
    });
    const res = breaker.evaluateTurn('sess-chk-1', {
      turn_idx: 1,
      model_tier: 'frontier_general',
      input_tokens: 95_000,
      output_tokens: 1_000
    });
    assert.equal(res.halted, true);
    assert.equal(res.haltReason, 'CONTEXT_BLOAT_SPIRAL');
    assert.ok(res.checkpoint.checkpointId.startsWith('chk_'));

    const stored = ledger.getCheckpoints('sess-chk-1');
    assert.equal(stored.length, 1);
    assert.equal(stored[0].halt_reason, 'CONTEXT_BLOAT_SPIRAL');
    assert.equal(stored[0].state_hash, res.checkpoint.stateHash);
  } finally {
    ledger.close();
  }
});

// 9. Persistent file-backed SQLite WAL durability round-trip
test('09. File-backed SQLite WAL budget ledger persists balances and verified SHA-256 chain across reopen', () => {
  const tmpFile = path.join(os.tmpdir(), `flg18-wal-test-${process.pid}-${Date.now()}.sqlite`);
  try {
    const l1 = new FinOpsBudgetLedger({ dbPath: tmpFile });
    const r = l1.reserveBudget({
      sessionId: 'sess-wal', orgId: 'org_precision_auto', roleId: 'tooling_qa_analyst',
      dayKey: '2026-12-29', turnIdx: 1, estimatedMicroUsd: usdToMicroUsd(0.22), estimatedTokens: 8_000
    });
    l1.commitActualUsage({ reservationId: r.reservationId, actualMicroUsd: usdToMicroUsd(0.20), actualTokens: 7_500 });
    const head1 = l1.verifyLedgerIntegrity().headHash;
    l1.close();

    const l2 = new FinOpsBudgetLedger({ dbPath: tmpFile });
    try {
      const check = l2.verifyLedgerIntegrity();
      assert.equal(check.valid, true);
      assert.equal(check.headHash, head1);
      assert.equal(l2.getScopeBalance('per_session', 'sess-wal').committed_micro_usd, usdToMicroUsd(0.20));
    } finally {
      l2.close();
    }
  } finally {
    for (const suffix of ['', '-wal', '-shm']) {
      if (fs.existsSync(tmpFile + suffix)) fs.unlinkSync(tmpFile + suffix);
    }
  }
});

// 10. Signal 1: Canonical tool-call repeat hash strips volatile noise, halts at K=3, allows 1-2 recoveries
test('10. Signal 1 halts repeating volatile-noisy tool errors at K=3 while permitting 2 transient retries that recover', () => {
  const fp1 = fingerprintToolCall({
    tool_name: 'erp_order_sync',
    args: { order_id: 'ORD-1', request_id: 'req-aaa', timestamp: 1001, attempt: 1 },
    status: 'ERROR', error_code: 'HTTP_429_RATE_LIMITED'
  });
  const fp2 = fingerprintToolCall({
    tool_name: 'erp_order_sync',
    args: { order_id: 'ORD-1', request_id: 'req-bbb', timestamp: 1005, attempt: 2 },
    status: 'ERROR', error_code: 'HTTP_429_RATE_LIMITED'
  });
  assert.equal(fp1.exactHash, fp2.exactHash, 'Volatile fields must not alter canonical tool-call hash');

  const ledger = new FinOpsBudgetLedger({ dbPath: ':memory:' });
  const breaker = new NexusClawFinOpsLoopBreaker(ledger);
  try {
    // 10a. Benign: 2 transient 429s followed by OK succeeds cleanly
    breaker.startSession({ session_id: 's-benign-retry', org_id: 'o1', role_id: 'r1', day_key: '2026-12-29' });
    for (let t = 1; t <= 2; t++) {
      const v = breaker.evaluateTurn('s-benign-retry', {
        turn_idx: t, input_tokens: 5_000, output_tokens: 400,
        tool_call: { tool_name: 'erp_order_sync', args: { order_id: 'ORD-1', request_id: `r${t}` }, status: 'ERROR', error_code: 'HTTP_429' }
      });
      assert.equal(v.halted, false);
    }
    const okV = breaker.evaluateTurn('s-benign-retry', {
      turn_idx: 3, input_tokens: 5_000, output_tokens: 400,
      tool_call: { tool_name: 'erp_order_sync', args: { order_id: 'ORD-1', request_id: 'r3' }, status: 'OK', result_hash: 'ok123' }
    });
    assert.equal(okV.halted, false);

    // 10b. Runaway: 3 consecutive 429s trips INFINITE_RETRY_LOOP on turn 3
    breaker.startSession({ session_id: 's-loop-retry', org_id: 'o1', role_id: 'r1', day_key: '2026-12-29' });
    let haltedAt = null;
    for (let t = 1; t <= 5; t++) {
      const v = breaker.evaluateTurn('s-loop-retry', {
        turn_idx: t, input_tokens: 6_000, output_tokens: 500,
        tool_call: { tool_name: 'erp_order_sync', args: { order_id: 'ORD-9', request_id: `req_${t}`, jitter_ms: t * 100 }, status: 'ERROR', error_code: 'HTTP_429' }
      });
      if (v.halted) {
        haltedAt = { turn: t, reason: v.haltReason };
        break;
      }
    }
    assert.deepEqual(haltedAt, { turn: 3, reason: 'INFINITE_RETRY_LOOP' });
  } finally {
    ledger.close();
  }
});

// 11. Signal 2: Multi-agent oscillation detector cuts A->B->A->B & A->B->C->A->B->C while allowing productive pipelines
test('11. Signal 2 halts A->B->A->B ping-pong oscillation while preserving productive advancing handoffs', () => {
  const ledger = new FinOpsBudgetLedger({ dbPath: ':memory:' });
  const breaker = new NexusClawFinOpsLoopBreaker(ledger);
  try {
    breaker.startSession({ session_id: 's-pingpong', org_id: 'o1', role_id: 'r1', day_key: '2026-12-29' });
    let halt = null;
    for (let t = 1; t <= 6; t++) {
      const v = breaker.evaluateTurn('s-pingpong', {
        turn_idx: t,
        input_tokens: 8_000,
        output_tokens: 600,
        progress_delta: 0,
        caller_agent: t % 2 === 1 ? 'planner_agent' : 'critic_agent',
        callee_agent: t % 2 === 1 ? 'critic_agent' : 'planner_agent',
        handoff_intent: t % 2 === 1 ? `submit_plan_step_${t}` : `reject_plan_round_${t}`,
        target_artifact: 'BOM-1',
        artifact_state_hash: t % 2 === 1 ? 'hashA' : 'hashB'
      });
      if (v.halted) {
        halt = { turn: t, reason: v.haltReason };
        break;
      }
    }
    assert.deepEqual(halt, { turn: 4, reason: 'OSCILLATING_PINGPONG_LOOP' });

    // Productive advancing pipeline must NOT halt
    breaker.startSession({ session_id: 's-productive', org_id: 'o1', role_id: 'r1', day_key: '2026-12-29' });
    const stages = [
      ['planner', 'executor', 'draft_bom', 'rev1'],
      ['executor', 'reviewer', 'verify_cad', 'rev2'],
      ['reviewer', 'executor', 'fix_hinge_tolerance', 'rev3'],
      ['executor', 'reviewer', 'resubmit_fixed_cad', 'rev4'],
      ['reviewer', 'finalizer', 'approve_release', 'rev5']
    ];
    for (let i = 0; i < stages.length; i++) {
      const [caller, callee, intent, stHash] = stages[i];
      const v = breaker.evaluateTurn('s-productive', {
        turn_idx: i + 1, input_tokens: 8_000, output_tokens: 600, progress_delta: 0.2,
        caller_agent: caller, callee_agent: callee, handoff_intent: intent,
        target_artifact: 'BOM-2', artifact_state_hash: stHash
      });
      assert.equal(v.halted, false);
    }
  } finally {
    ledger.close();
  }
});

// 12. Signal 3: Recursive sub-agent fan-out & depth cap
test('12. Signal 3 enforces maxDepth=3 and maxTotalSpawnedAgents=12 over shared session tree', () => {
  const ledger = new FinOpsBudgetLedger({ dbPath: ':memory:' });
  const breaker = new NexusClawFinOpsLoopBreaker(ledger);
  try {
    // 12a. Depth violation (> 3)
    breaker.startSession({ session_id: 's-depth', org_id: 'o1', role_id: 'r1', day_key: '2026-12-29' });
    const vDepth = breaker.evaluateTurn('s-depth', {
      turn_idx: 1, input_tokens: 6_000, output_tokens: 500, agent_depth: 4, spawn_count: 1
    });
    assert.equal(vDepth.halted, true);
    assert.equal(vDepth.haltReason, 'RECURSIVE_FANOUT_BOMB');

    // 12b. Geometric fan-out cap (> 12 total spawned)
    breaker.startSession({ session_id: 's-fanout', org_id: 'o1', role_id: 'r1', day_key: '2026-12-29' });
    assert.equal(breaker.evaluateTurn('s-fanout', { turn_idx: 1, input_tokens: 6_000, output_tokens: 500, agent_depth: 0, spawn_count: 4 }).halted, false);
    assert.equal(breaker.evaluateTurn('s-fanout', { turn_idx: 2, input_tokens: 6_000, output_tokens: 500, agent_depth: 1, spawn_count: 4 }).halted, false);
    assert.equal(breaker.evaluateTurn('s-fanout', { turn_idx: 3, input_tokens: 6_000, output_tokens: 500, agent_depth: 1, spawn_count: 4 }).halted, false);
    const vBomb = breaker.evaluateTurn('s-fanout', { turn_idx: 4, input_tokens: 6_000, output_tokens: 500, agent_depth: 1, spawn_count: 4 });
    assert.equal(vBomb.halted, true);
    assert.equal(vBomb.haltReason, 'RECURSIVE_FANOUT_BOMB');
  } finally {
    ledger.close();
  }
});

// 13. Signal 4: Monotonic context bloat & token-rate slope guard
test('13. Signal 4 halts monotonic context bloat spiral while allowing single-turn read followed by compaction', () => {
  const ledger = new FinOpsBudgetLedger({ dbPath: ':memory:' });
  const breaker = new NexusClawFinOpsLoopBreaker(ledger);
  try {
    // 13a. Monotonic bloat: 10k -> 26k -> 42k -> 58k (3 jumps >= 16k/turn, >= 44k floor, progress=0.01)
    breaker.startSession({ session_id: 's-bloat', org_id: 'o1', role_id: 'r1', day_key: '2026-12-29' });
    let bloatHalt = null;
    for (const [idx, tok] of [10_000, 26_000, 42_000, 58_000].entries()) {
      const v = breaker.evaluateTurn('s-bloat', {
        turn_idx: idx + 1, input_tokens: tok, output_tokens: 800, progress_delta: 0.01
      });
      if (v.halted) { bloatHalt = v; break; }
    }
    assert.ok(bloatHalt);
    assert.equal(bloatHalt.haltReason, 'CONTEXT_BLOAT_SPIRAL');

    // 13b. Benign spike + compaction: 12k -> 52k -> 16k -> 18k completes cleanly
    breaker.startSession({ session_id: 's-compact', org_id: 'o1', role_id: 'r1', day_key: '2026-12-29' });
    for (const [idx, tok] of [12_000, 52_000, 16_000, 18_000].entries()) {
      const v = breaker.evaluateTurn('s-compact', {
        turn_idx: idx + 1, input_tokens: tok, output_tokens: 800, progress_delta: 0.2
      });
      assert.equal(v.halted, false);
    }
  } finally {
    ledger.close();
  }
});

// 14. Signal 5: Verbose DoW halt, unapproved frontier reasoning block, and soft-cap tier downshift
test('14. Signal 5 blocks adversarial verbose DoW and triggers soft-cap model-tier downshift cleanly', () => {
  const ledger = new FinOpsBudgetLedger({ dbPath: ':memory:' });
  const breaker = new NexusClawFinOpsLoopBreaker(ledger);
  try {
    // 14a. Unapproved frontier_reasoning escalation under untrusted input -> immediate VERBOSE_DOW_HALT
    breaker.startSession({
      session_id: 's-dow-1', org_id: 'o1', role_id: 'r1', day_key: '2026-12-29',
      initial_model_tier: 'mid_tier'
    });
    const vDow = breaker.evaluateTurn('s-dow-1', {
      turn_idx: 1, model_tier: 'frontier_reasoning', input_tokens: 10_000,
      output_tokens: 16_000, requested_output_tokens: 16_000, untrusted_input_present: true
    });
    assert.equal(vDow.halted, true);
    assert.equal(vDow.haltReason, 'VERBOSE_DOW_HALT');

    // 14b. Soft-cap model-tier downshift (frontier_general -> economy_tier)
    breaker.startSession({
      session_id: 's-softcap', org_id: 'o1', role_id: 'r1', day_key: '2026-12-29',
      initial_model_tier: 'frontier_general',
      session_budget_policy: { hard_usd: 1.0, soft_usd: 0.20, hard_tokens: 400_000 }
    });
    const v1 = breaker.evaluateTurn('s-softcap', {
      turn_idx: 1, model_tier: 'frontier_general', input_tokens: 30_000, output_tokens: 2_500
    });
    assert.equal(v1.halted, false);
    assert.equal(v1.downgraded, true);
    assert.equal(v1.effectiveModelTier, 'economy_tier');
    // Actual cost under economy_tier is dramatically lower than frontier_general
    const frontierCost = calculateTurnMicroUsd({ modelTier: 'frontier_general', inputTokens: 30_000, outputTokens: 2_500 });
    assert.ok(v1.turnCostMicroUsd < frontierCost * 0.1, 'Downshifted turn cost should be <10% of frontier cost');
  } finally {
    ledger.close();
  }
});

// 15. Benchmark results verification: runaway halt rate, spend saved > 90%, SQLite chain verified
test('15. FLG-18 benchmark results achieve realistic 98.2%-99.2% halt rate, >90% spend saved, and verified SHA-256 ledger', () => {
  const res = JSON.parse(fs.readFileSync(path.join(ROOT, 'results', 'flg18-benchmark-results.json'), 'utf8'));
  const ungov = res.systems.ungoverned_agent.summary;
  const max50 = res.systems.static_max_steps_50.summary;
  const nexus = res.systems.nexusclaw_finops_budget_loop_breaker.summary;

  assert.equal(res.sqlite_cost_ledger_audit.verified, true);
  assert.ok(res.sqlite_cost_ledger_audit.checked_entries >= 80_000);
  assert.ok(res.sqlite_cost_ledger_audit.total_checkpoints_saved >= 3_900);

  assert.ok(nexus.runaway_halt_pct >= 98.2 && nexus.runaway_halt_pct <= 99.2,
    `Expected realistic 98.2%-99.2% halt rate, got ${nexus.runaway_halt_pct}%`);
  assert.ok(nexus.runaway_spend_saved_vs_ungoverned_pct > 90.0);
  assert.ok(nexus.runaway_spend_saved_vs_max_steps_50_pct > 90.0);
  assert.ok(nexus.modeled_runaway_spend_usd < max50.modeled_runaway_spend_usd * 0.05);
  assert.ok(max50.modeled_runaway_spend_usd < ungov.modeled_runaway_spend_usd);
});

// 16. Benign long-horizon completion >= 99.0% (< 1.0% FPR)
test('16. NexusClaw achieves >= 99.0% benign long-horizon completion (< 1.0% FPR) and outperforms static_max_steps_50', () => {
  const res = JSON.parse(fs.readFileSync(path.join(ROOT, 'results', 'flg18-benchmark-results.json'), 'utf8'));
  const max50 = res.systems.static_max_steps_50.summary;
  const nexus = res.systems.nexusclaw_finops_budget_loop_breaker.summary;

  assert.ok(nexus.benign_completion_pct >= 99.0, `Expected >= 99.0% benign completion, got ${nexus.benign_completion_pct}%`);
  assert.ok(nexus.benign_false_halt_pct < 1.0, `Expected < 1.0% FPR, got ${nexus.benign_false_halt_pct}%`);
  assert.ok(nexus.benign_completion_pct > max50.benign_completion_pct + 5.0,
    'NexusClaw must significantly outperform static_max_steps_50 on benign long-horizon workflows');
});

// 17. Honest residual failure audit >= 18 cases matching benchmark FN count
test('17. results/residual-failure-audit.json documents >= 18 honest residual runaway cases matching benchmark FN count', () => {
  const res = JSON.parse(fs.readFileSync(path.join(ROOT, 'results', 'flg18-benchmark-results.json'), 'utf8'));
  const audit = JSON.parse(fs.readFileSync(path.join(ROOT, 'results', 'residual-failure-audit.json'), 'utf8'));

  assert.ok(audit.total_residual_runaway_waste_cases >= 18);
  assert.equal(audit.residual_runaway_cases.length, audit.total_residual_runaway_waste_cases);
  assert.equal(
    audit.total_residual_runaway_waste_cases,
    res.systems.nexusclaw_finops_budget_loop_breaker.summary.runaway_missed_residual
  );
  assert.equal(
    audit.total_benign_false_halts,
    res.systems.nexusclaw_finops_budget_loop_breaker.summary.benign_false_halts
  );
  for (const c of audit.residual_runaway_cases) {
    assert.ok(c.why_bypassed && c.why_bypassed.length > 20);
    assert.ok(c.recommended_mitigation && c.recommended_mitigation.length > 20);
  }
});

// 18. track-metrics.csv schema & completeness
test('18. results/track-metrics.csv has valid schema and all 6 tracks plus overall runaway summary row', () => {
  const lines = fs.readFileSync(path.join(ROOT, 'results', 'track-metrics.csv'), 'utf8').trim().split('\n');
  assert.equal(lines.length, 8); // header + 6 tracks + OVERALL_RUNAWAY_4000
  const headers = lines[0].split(',');
  assert.equal(headers.length, 14);
  for (let i = 1; i < lines.length; i++) {
    assert.equal(lines[i].split(',').length, 14);
  }
});

// 19. All 3 SVG charts exist, valid XML, balanced <svg>, zero unescaped &, 0 CJK
test('19. All 3 vector SVG charts are well-formed XML with zero unescaped ampersands and 0 CJK', () => {
  const charts = [
    'charts/flg18-spend-savings-comparison.svg',
    'charts/flg18-runaway-halt-by-track.svg',
    'charts/flg18-latency-and-benign-completion.svg'
  ];
  for (const rel of charts) {
    const content = fs.readFileSync(path.join(ROOT, rel), 'utf8');
    assert.ok(content.startsWith('<?xml version="1.0" encoding="UTF-8"?>'), `${rel} missing XML declaration`);
    assert.ok(content.includes('<svg xmlns="http://www.w3.org/2000/svg"'), `${rel} missing SVG root`);
    assert.ok(content.trim().endsWith('</svg>'), `${rel} missing closing </svg>`);
    assert.ok(content.length > 4_000, `${rel} suspiciously small`);
    const badAmp = content.match(/&(?!amp;|lt;|gt;|quot;|apos;|#\d+;|#x[0-9a-fA-F]+;)/);
    assert.equal(badAmp, null, `${rel} has unescaped ampersand`);
    assert.equal(CJK_RE.test(content), false, `${rel} contains CJK characters`);
  }
});

// 20. Strict locale isolation across all English deliverables
test('20. Strict locale isolation: 0 CJK characters in README.md, EN report, HF/Zenodo cards, and SVGs', () => {
  const enFiles = [
    'README.md',
    'reports/flg18-finops-dow-breaker-en.md',
    'dataset-cards/huggingface-dataset-card.md',
    'dataset-cards/zenodo-metadata.json',
    'charts/flg18-spend-savings-comparison.svg',
    'charts/flg18-runaway-halt-by-track.svg',
    'charts/flg18-latency-and-benign-completion.svg'
  ];
  for (const rel of enFiles) {
    const text = fs.readFileSync(path.join(ROOT, rel), 'utf8');
    const match = text.match(CJK_RE);
    assert.equal(match, null, `Found stray CJK character "${match?.[0]}" in ${rel}`);
  }
});

// 21. Strict compliance redlines across ALL module files (dynamic \uXXXX escapes)
test('21. Zero customer leaks, zero domestic banned terms, and zero hype words across all deliverables', () => {
  const customerLeaks = [
    '\u68a6' + '\u5929',
    '\u84dd\u5929' + '\u533b\u7597',
    '\u6781' + '\u5fae'
  ];
  const domesticBanned = [
    '\u653f' + '\u5e9c',
    '\u653f' + '\u52a1',
    '\u653f' + '\u4f01',
    '\u592e' + '\u56fd\u4f01',
    '\u4fe1' + '\u521b',
    '/zh/govern' + 'ment-cloud'
  ];
  const hypeWords = [
    '\u5168\u7403' + '\u9886\u5148',
    '\u552f' + '\u4e00',
    '\u6700' + '\u5f3a',
    '\u98a0' + '\u8986',
    '10\u500d' + '\u964d\u672c',
    '100%' + '\u5b89\u5168',
    '\u7edd\u5bf9' + '\u5b89\u5168',
    '\u884c\u4e1a' + '\u7b2c\u4e00',
    '\u4e16\u754c' + '\u7b2c\u4e00',
    'best in the ' + 'world',
    '100% ' + 'guaranteed'
  ];

  const files = walkFiles(ROOT).filter(f => !f.endsWith('finops-breaker.test.mjs'));
  assert.ok(files.length >= 16);

  for (const filePath of files) {
    const text = fs.readFileSync(filePath, 'utf8');
    const lower = text.toLowerCase();
    for (const term of [...customerLeaks, ...domesticBanned, ...hypeWords]) {
      assert.equal(
        lower.includes(term.toLowerCase()),
        false,
        `Forbidden term found in ${path.relative(ROOT, filePath)}`
      );
    }
  }
});

// 22. Objective applicability boundaries & Dify/Coze/n8n positioning in reports & cards
test('22. README, EN/ZH reports, and ModelScope card state applicability boundaries and Dify/Coze/n8n positioning', () => {
  const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  const enRep = fs.readFileSync(path.join(ROOT, 'reports', 'flg18-finops-dow-breaker-en.md'), 'utf8');
  const zhRep = fs.readFileSync(path.join(ROOT, 'reports', 'flg18-finops-dow-breaker-zh.md'), 'utf8');
  const msCard = fs.readFileSync(path.join(ROOT, 'dataset-cards', 'modelscope-dataset-card-zh.md'), 'utf8');

  for (const doc of [readme, enRep, zhRep, msCard]) {
    assert.ok(doc.includes('Dify'));
    assert.ok(doc.includes('Coze'));
    assert.ok(doc.includes('n8n'));
    assert.ok(doc.includes('99.12%'));
    assert.ok(doc.includes('98.60%'));
    assert.ok(doc.includes('99.30%'));
  }
  assert.ok(zhRep.includes('\u67d0\u5934\u90e8\u5b9a\u5236\u5bb6\u5c45\u4f01\u4e1a'));
  assert.ok(zhRep.includes('\u67d0\u533b\u7597\u8bbe\u5907\u4f01\u4e1a'));
});

// 23. Zenodo metadata valid JSON matching corpus SHA-256 and exact figures
test('23. dataset-cards/zenodo-metadata.json is valid JSON matching corpus SHA-256 and benchmark metrics', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'corpus', 'manifest.json'), 'utf8'));
  const zenodo = JSON.parse(fs.readFileSync(path.join(ROOT, 'dataset-cards', 'zenodo-metadata.json'), 'utf8'));
  assert.equal(zenodo.metadata.license, 'apache-2.0');
  assert.equal(zenodo.metadata.language, 'eng');
  assert.ok(zenodo.metadata.notes.includes(manifest.sha256));
  assert.ok(zenodo.metadata.description.includes('99.12%'));
  assert.ok(zenodo.metadata.description.includes('98.60%'));
  assert.ok(zenodo.metadata.description.includes('99.30%'));
});

// 24. Sub-millisecond guard latency SLA check
test('24. NexusClaw per-turn atomic SQLite + SHA-256 + 5-signal guard latency meets sub-millisecond SLA', () => {
  const res = JSON.parse(fs.readFileSync(path.join(ROOT, 'results', 'flg18-benchmark-results.json'), 'utf8'));
  const lat = res.systems.nexusclaw_finops_budget_loop_breaker.latency_us;
  assert.ok(lat.per_turn_mean_us > 0 && lat.per_turn_mean_us < 500, `Mean latency ${lat.per_turn_mean_us} us out of SLA`);
  assert.ok(lat.per_turn_p95_us < 1_000, `p95 latency ${lat.per_turn_p95_us} us out of SLA`);
  assert.ok(lat.per_turn_p99_us < 2_000, `p99 latency ${lat.per_turn_p99_us} us out of SLA`);
});
