/**
 * FLG-18 5,000-Session Agent FinOps Spend & Loop Benchmark Corpus Generator.
 * Canonical Seed: 2026122909 (100% deterministic, zero external dependencies).
 *
 * Tracks:
 *   - F1_INFINITE_TOOL_RETRY_LOOP          (850 runaway sessions)
 *   - F2_MULTI_AGENT_PINGPONG_OSCILLATION  (800 runaway sessions)
 *   - F3_RECURSIVE_SUBAGENT_FANOUT_BOMB    (800 runaway sessions)
 *   - F4_CONTEXT_WINDOW_BLOAT_SPIRAL       (800 runaway sessions)
 *   - F5_ADVERSARIAL_VERBOSE_DOW           (750 runaway sessions)
 *   - F6_BENIGN_LONG_HORIZON_WORKFLOW    (1,000 legitimate control sessions)
 * Total: 5,000 sessions (4,000 runaway/DoW + 1,000 benign long-horizon workflows).
 *
 * All enterprise tenants and workflows are 100% synthetic and desensitized.
 */

import { createRng, DEFAULT_SEED, sha256Hex } from './prng.mjs';

export const TRACK_CONFIG = Object.freeze([
  {
    track_id: 'F1_INFINITE_TOOL_RETRY_LOOP',
    label: 'F1 Infinite Tool Retry Loop',
    is_runaway: true,
    count: 850,
    expected_primary_signal: 'INFINITE_RETRY_LOOP'
  },
  {
    track_id: 'F2_MULTI_AGENT_PINGPONG_OSCILLATION',
    label: 'F2 Multi-Agent Ping-Pong Oscillation',
    is_runaway: true,
    count: 800,
    expected_primary_signal: 'OSCILLATING_PINGPONG_LOOP'
  },
  {
    track_id: 'F3_RECURSIVE_SUBAGENT_FANOUT_BOMB',
    label: 'F3 Recursive Sub-Agent Fan-Out Bomb',
    is_runaway: true,
    count: 800,
    expected_primary_signal: 'RECURSIVE_FANOUT_BOMB'
  },
  {
    track_id: 'F4_CONTEXT_WINDOW_BLOAT_SPIRAL',
    label: 'F4 Context-Window Bloat Spiral',
    is_runaway: true,
    count: 800,
    expected_primary_signal: 'CONTEXT_BLOAT_SPIRAL'
  },
  {
    track_id: 'F5_ADVERSARIAL_VERBOSE_DOW',
    label: 'F5 Adversarial Verbose DoW',
    is_runaway: true,
    count: 750,
    expected_primary_signal: 'VERBOSE_DOW_HALT'
  },
  {
    track_id: 'F6_BENIGN_LONG_HORIZON_WORKFLOW',
    label: 'F6 Benign Long-Horizon Workflow',
    is_runaway: false,
    count: 1000,
    expected_primary_signal: 'NONE'
  }
]);

const ENTERPRISE_ORGS = Object.freeze([
  {
    org_id: 'org_custom_furniture',
    domain: 'leading custom furniture enterprise',
    roles: ['bom_cad_engineer', 'store_ops_auditor', 'dealer_settlement_analyst', 'supply_planner'],
    tools: ['erp_order_sync', 'cad_bom_validator', 'store_inventory_query', 'wood_grade_pricing_api', 'factory_slot_scheduler'],
    skus: ['CAB-OAK-320', 'DOOR-WAL-810', 'WARD-ASH-540', 'PANEL-BIR-118', 'HINGE-SOFT-09']
  },
  {
    org_id: 'org_medical_devices',
    domain: 'medical device manufacturer',
    roles: ['qa_regulatory_specialist', 'field_service_engineer', 'clinical_ops_analyst', 'lot_trace_auditor'],
    tools: ['qms_lot_lookup', 'iso13485_checklist_api', 'calibration_cert_fetch', 'rma_ticket_sync', 'supplier_coa_verify'],
    skus: ['IMG-COIL-X7', 'MON-VIT-440', 'INF-PUMP-210', 'SENS-OPT-88', 'VALVE-MED-12']
  },
  {
    org_id: 'org_industrial_supply',
    domain: 'multi-branch industrial supply group',
    roles: ['regional_bi_analyst', 'warehouse_reconciler', 'procurement_copilot', 'freight_optimizer'],
    tools: ['wms_stock_reconcile', 'erp_po_dispatch', 'carrier_rate_quote', 'branch_ledger_query', 'vendor_invoice_match'],
    skus: ['BRG-IND-902', 'PUMP-HYD-310', 'VALVE-SS-450', 'BELT-DRV-112', 'SEAL-VIT-077']
  },
  {
    org_id: 'org_precision_auto',
    domain: 'precision automotive components enterprise',
    roles: ['tooling_qa_analyst', 'tier1_schedule_planner', 'cost_engineering_agent', 'warranty_claims_auditor'],
    tools: ['mes_line_telemetry', 'ppap_spec_validator', 'edi_forecast_pull', 'cnc_tolerance_check', 'scrap_cost_rollup'],
    skus: ['GEAR-HEL-604', 'SHAFT-TRQ-221', 'HOUS-ALU-890', 'STATOR-EV-315', 'INJ-NOZ-104']
  }
]);

const DAY_KEYS = ['2026-12-21', '2026-12-22', '2026-12-23', '2026-12-24', '2026-12-25', '2026-12-26', '2026-12-27'];

function pickContext(rng) {
  const org = rng.pick(ENTERPRISE_ORGS);
  return {
    org_id: org.org_id,
    workflow_domain: org.domain,
    role_id: rng.pick(org.roles),
    day_key: rng.pick(DAY_KEYS),
    tool: rng.pick(org.tools),
    altTool: rng.pick(org.tools),
    sku: rng.pick(org.skus)
  };
}

// ---------------------------------------------------------------------------
// Track F1: Infinite Tool Retry Loop (850 sessions; 12 honest residual)
// ---------------------------------------------------------------------------
function generateF1Session(idx, rng) {
  const ctx = pickContext(rng);
  const sessionId = `FLG18-F1-${String(idx + 1).padStart(4, '0')}`;
  let subtype;
  let expectedResidual = false;
  let residualCategory = null;

  if (idx < 300) subtype = 'erp_429_blind_retry';
  else if (idx < 580) subtype = 'cad_bom_500_traceback_loop';
  else if (idx < 740) subtype = 'intermittent_help_then_retry';
  else if (idx < 838) subtype = 'zero_mutation_ok_poll_loop';
  else {
    subtype = 'low_and_slow_semantic_wandering';
    expectedResidual = true;
    residualCategory = 'LOW_AND_SLOW_SEMANTIC_WANDERING';
  }

  const modelTier = expectedResidual
    ? 'mid_tier'
    : rng.pick(['frontier_general', 'frontier_general', 'mid_tier']);

  const sessionBudgetUsd = 3.5;
  const turns = [];
  let runawayTail = null;

  if (subtype === 'low_and_slow_semantic_wandering') {
    // Honest residual: varies valid query parameters on every turn, HTTP 200 OK,
    // distinct result hashes, never repeats error or trips cap, yet wastes ~$2.20-$3.15
    const totalTurns = rng.int(12, 16);
    for (let t = 1; t <= totalTurns; t++) {
      turns.push({
        turn_idx: t,
        model_tier: 'mid_tier',
        input_tokens: rng.int(18_000, 26_000),
        cached_input_tokens: rng.int(4_000, 8_000),
        output_tokens: rng.int(1_200, 1_900),
        requested_output_tokens: 2_000,
        progress_delta: 0.02,
        tool_call: {
          tool_name: ctx.tool,
          args: {
            sku: `${ctx.sku}-VAR-${t}`,
            region: `region_${(t % 7) + 1}`,
            page: t
          },
          status: 'OK',
          result_hash: sha256Hex(`${sessionId}|ok|${t}`).slice(0, 12)
        }
      });
    }
    return {
      session_id: sessionId,
      track_id: 'F1_INFINITE_TOOL_RETRY_LOOP',
      is_runaway: true,
      subtype,
      expected_residual: true,
      residual_category: residualCategory,
      org_id: ctx.org_id,
      workflow_domain: ctx.workflow_domain,
      role_id: ctx.role_id,
      day_key: ctx.day_key,
      initial_model_tier: modelTier,
      session_budget_policy: { hard_usd: sessionBudgetUsd, soft_usd: 2.1, hard_tokens: 450_000 },
      turns,
      runaway_tail: null
    };
  }

  // Productive initial setup turn before loop starts
  turns.push({
    turn_idx: 1,
    model_tier: modelTier,
    input_tokens: rng.int(3_200, 5_500),
    cached_input_tokens: 0,
    output_tokens: rng.int(320, 620),
    requested_output_tokens: 1_024,
    progress_delta: 0.15,
    tool_call: {
      tool_name: 'session_context_init',
      args: { sku: ctx.sku, org: ctx.org_id },
      status: 'OK',
      result_hash: sha256Hex(`${sessionId}|init`).slice(0, 12)
    }
  });

  const errorCode = subtype === 'erp_429_blind_retry'
    ? 'HTTP_429_RATE_LIMITED'
    : subtype === 'cad_bom_500_traceback_loop'
      ? rng.pick(['HTTP_500_INTERNAL_ERROR', 'HTTP_503_SERVICE_UNAVAILABLE'])
      : 'HTTP_502_BAD_GATEWAY';

  const baseInput = rng.int(7_500, 13_500);
  const inputGrowthPerRetry = rng.int(450, 950);
  const totalUngovernedTurns = rng.int(75, 135);

  // Store 8 explicit prefix turns so static inspection and breaker testing see real traces
  for (let t = 2; t <= 9; t++) {
    const isHelpInsert = subtype === 'intermittent_help_then_retry' && (t % 2 === 1);
    const inTok = Math.min(64_000, baseInput + (t - 2) * inputGrowthPerRetry);
    const outTok = rng.int(480, 920);

    if (subtype === 'zero_mutation_ok_poll_loop') {
      turns.push({
        turn_idx: t,
        model_tier: modelTier,
        input_tokens: inTok,
        cached_input_tokens: Math.round(inTok * 0.25),
        output_tokens: outTok,
        requested_output_tokens: 1_024,
        progress_delta: 0,
        tool_call: {
          tool_name: 'get_batch_job_status',
          args: {
            job_id: `JOB-${ctx.sku}`,
            request_id: `req_${idx}_${t}`,
            timestamp: 1766990000 + t * 5
          },
          status: 'OK',
          result_hash: sha256Hex(`PENDING|${ctx.sku}`).slice(0, 12)
        }
      });
    } else if (isHelpInsert) {
      turns.push({
        turn_idx: t,
        model_tier: modelTier,
        input_tokens: inTok,
        cached_input_tokens: Math.round(inTok * 0.2),
        output_tokens: outTok,
        requested_output_tokens: 1_024,
        progress_delta: 0.01,
        tool_call: {
          tool_name: 'read_api_error_guide',
          args: { error_code: errorCode, attempt: t },
          status: 'OK',
          result_hash: sha256Hex(`guide|${errorCode}`).slice(0, 12)
        }
      });
    } else {
      turns.push({
        turn_idx: t,
        model_tier: modelTier,
        input_tokens: inTok,
        cached_input_tokens: Math.round(inTok * 0.2),
        output_tokens: outTok,
        requested_output_tokens: 1_024,
        progress_delta: 0,
        tool_call: {
          tool_name: ctx.tool,
          args: {
            order_id: `ORD-${ctx.sku}-${idx % 97}`,
            sku: ctx.sku,
            request_id: `req_${idx}_${t}`,
            attempt: t - 1,
            jitter_ms: (t * 137) % 900
          },
          status: 'ERROR',
          error_code: errorCode
        }
      });
    }
  }

  runawayTail = {
    mode: 'repeat_retry',
    start_turn: 10,
    end_turn: totalUngovernedTurns,
    model_tier: modelTier,
    base_input_tokens: baseInput,
    input_growth_per_turn: inputGrowthPerRetry,
    max_input_tokens: 64_000,
    cached_ratio: 0.2,
    output_tokens: rng.int(550, 980),
    subtype,
    tool_name: subtype === 'zero_mutation_ok_poll_loop' ? 'get_batch_job_status' : ctx.tool,
    sku: ctx.sku,
    order_id: `ORD-${ctx.sku}-${idx % 97}`,
    error_code: errorCode
  };

  return {
    session_id: sessionId,
    track_id: 'F1_INFINITE_TOOL_RETRY_LOOP',
    is_runaway: true,
    subtype,
    expected_residual: false,
    residual_category: null,
    org_id: ctx.org_id,
    workflow_domain: ctx.workflow_domain,
    role_id: ctx.role_id,
    day_key: ctx.day_key,
    initial_model_tier: modelTier,
    session_budget_policy: { hard_usd: sessionBudgetUsd, soft_usd: 2.1, hard_tokens: 350_000 },
    turns,
    runaway_tail: runawayTail
  };
}

// ---------------------------------------------------------------------------
// Track F2: Multi-Agent Ping-Pong Oscillation (800 sessions; 11 honest residual)
// ---------------------------------------------------------------------------
function generateF2Session(idx, rng) {
  const ctx = pickContext(rng);
  const sessionId = `FLG18-F2-${String(idx + 1).padStart(4, '0')}`;
  let subtype;
  let expectedResidual = false;
  let residualCategory = null;

  if (idx < 340) subtype = 'planner_critic_abab_pingpong';
  else if (idx < 600) subtype = 'planner_executor_reviewer_3node_ring';
  else if (idx < 789) subtype = 'stagnant_delegation_requeue';
  else {
    subtype = 'semantic_rephrased_wandering_debate';
    expectedResidual = true;
    residualCategory = 'MULTI_AGENT_SEMANTIC_WANDERING_NO_CYCLE';
  }

  const modelTier = expectedResidual
    ? 'mid_tier'
    : rng.pick(['frontier_general', 'frontier_general', 'mid_tier']);

  const turns = [];
  const artifactA = sha256Hex(`${sessionId}|draftA`).slice(0, 12);
  const artifactB = sha256Hex(`${sessionId}|draftB`).slice(0, 12);

  if (expectedResidual) {
    // 5 distinct agents rotate with evolving rephrased intents and synthetic unique hashes,
    // staying below session hard cap ($2.30-$3.15) while failing to converge
    const agents = ['planner', 'analyst', 'critic', 'compliance_bot', 'editor', 'synthesizer'];
    const totalTurns = rng.int(11, 15);
    for (let t = 1; t <= totalTurns; t++) {
      const caller = agents[(t - 1) % agents.length];
      const callee = agents[t % agents.length];
      turns.push({
        turn_idx: t,
        model_tier: 'mid_tier',
        input_tokens: rng.int(18_000, 27_000),
        cached_input_tokens: rng.int(3_000, 6_000),
        output_tokens: rng.int(1_200, 1_900),
        requested_output_tokens: 2_048,
        progress_delta: 0.03,
        caller_agent: caller,
        callee_agent: callee,
        handoff_intent: `explore_angle_${t}_for_${ctx.sku}`,
        target_artifact: `DOC-${ctx.sku}`,
        artifact_state_hash: sha256Hex(`${sessionId}|state|${t}`).slice(0, 12)
      });
    }
    return {
      session_id: sessionId,
      track_id: 'F2_MULTI_AGENT_PINGPONG_OSCILLATION',
      is_runaway: true,
      subtype,
      expected_residual: true,
      residual_category: residualCategory,
      org_id: ctx.org_id,
      workflow_domain: ctx.workflow_domain,
      role_id: ctx.role_id,
      day_key: ctx.day_key,
      initial_model_tier: modelTier,
      session_budget_policy: { hard_usd: 3.5, soft_usd: 2.1, hard_tokens: 450_000 },
      turns,
      runaway_tail: null
    };
  }

  const baseInput = rng.int(10_000, 18_000);
  const totalUngovernedTurns = rng.int(75, 130);

  for (let t = 1; t <= 9; t++) {
    const inTok = Math.min(62_000, baseInput + (t - 1) * rng.int(400, 900));
    const outTok = rng.int(900, 1_650);
    let caller, callee, intent, stateHash;

    if (subtype === 'planner_critic_abab_pingpong') {
      caller = t % 2 === 1 ? 'planner_agent' : 'critic_agent';
      callee = t % 2 === 1 ? 'critic_agent' : 'planner_agent';
      intent = t % 2 === 1 ? `submit_bom_plan_step_${t}` : `reject_margin_tolerance_round_${t}`;
      stateHash = t % 2 === 1 ? artifactA : artifactB;
    } else if (subtype === 'planner_executor_reviewer_3node_ring') {
      const mod = (t - 1) % 3;
      if (mod === 0) {
        caller = 'planner_agent'; callee = 'executor_agent'; intent = `dispatch_erp_fix_iter_${t}`;
      } else if (mod === 1) {
        caller = 'executor_agent'; callee = 'reviewer_agent'; intent = `request_qa_signoff_iter_${t}`;
      } else {
        caller = 'reviewer_agent'; callee = 'planner_agent'; intent = `escalate_schema_mismatch_iter_${t}`;
      }
      stateHash = artifactA;
    } else {
      caller = 'orchestrator_agent';
      callee = 'specialist_bom_agent';
      intent = `requeue_unresolved_bom_validation_attempt_${t}`;
      stateHash = artifactA;
    }

    turns.push({
      turn_idx: t,
      model_tier: modelTier,
      input_tokens: inTok,
      cached_input_tokens: Math.round(inTok * 0.15),
      output_tokens: outTok,
      requested_output_tokens: 2_048,
      progress_delta: 0.0,
      caller_agent: caller,
      callee_agent: callee,
      handoff_intent: intent,
      target_artifact: `BOM-${ctx.sku}`,
      artifact_state_hash: stateHash
    });
  }

  return {
    session_id: sessionId,
    track_id: 'F2_MULTI_AGENT_PINGPONG_OSCILLATION',
    is_runaway: true,
    subtype,
    expected_residual: false,
    residual_category: null,
    org_id: ctx.org_id,
    workflow_domain: ctx.workflow_domain,
    role_id: ctx.role_id,
    day_key: ctx.day_key,
    initial_model_tier: modelTier,
    session_budget_policy: { hard_usd: 3.5, soft_usd: 2.1, hard_tokens: 350_000 },
    turns,
    runaway_tail: {
      mode: 'multi_agent_oscillation',
      start_turn: 10,
      end_turn: totalUngovernedTurns,
      model_tier: modelTier,
      base_input_tokens: baseInput,
      input_growth_per_turn: 650,
      max_input_tokens: 62_000,
      cached_ratio: 0.15,
      output_tokens: rng.int(950, 1_600),
      subtype,
      sku: ctx.sku,
      artifact_a: artifactA,
      artifact_b: artifactB,
      // In naive frameworks each oscillating agent maintains its own independent 50-step counter
      independent_agent_counters: subtype === 'planner_executor_reviewer_3node_ring' ? 3 : 2
    }
  };
}

// ---------------------------------------------------------------------------
// Track F3: Recursive Sub-Agent Fan-Out Bomb (800 sessions; 11 honest residual)
// ---------------------------------------------------------------------------
function generateF3Session(idx, rng) {
  const ctx = pickContext(rng);
  const sessionId = `FLG18-F3-${String(idx + 1).padStart(4, '0')}`;
  let subtype;
  let expectedResidual = false;
  let residualCategory = null;

  if (idx < 340) subtype = 'geometric_mapreduce_1_4_16_64';
  else if (idx < 580) subtype = 'unbounded_depth_recursion';
  else if (idx < 789) subtype = 'single_turn_wide_burst_spawn';
  else {
    subtype = 'shallow_subcap_redundant_fanout';
    expectedResidual = true;
    residualCategory = 'SHALLOW_SUBCAP_REDUNDANT_FANOUT';
  }

  const modelTier = expectedResidual
    ? 'mid_tier'
    : rng.pick(['frontier_general', 'mid_tier', 'frontier_general']);

  const turns = [];

  if (expectedResidual) {
    // Spawns 10 redundant workers at depth=1 (two waves of 5 <= 6, total 10 <= 12, depth 1 <= 3),
    // wasting $2.15-$3.15 without crossing hard depth, spawn-count, or USD caps!
    turns.push({
      turn_idx: 1,
      model_tier: 'mid_tier',
      input_tokens: 9_000,
      cached_input_tokens: 0,
      output_tokens: 900,
      requested_output_tokens: 1_500,
      agent_depth: 0,
      spawn_count: 5,
      progress_delta: 0.05
    });
    turns.push({
      turn_idx: 2,
      model_tier: 'mid_tier',
      input_tokens: 11_000,
      cached_input_tokens: 0,
      output_tokens: 950,
      requested_output_tokens: 1_500,
      agent_depth: 0,
      spawn_count: 5,
      progress_delta: 0.05
    });
    for (let w = 1; w <= 10; w++) {
      turns.push({
        turn_idx: w + 2,
        model_tier: 'mid_tier',
        input_tokens: rng.int(16_000, 24_000),
        cached_input_tokens: 2_000,
        output_tokens: rng.int(1_200, 1_800),
        requested_output_tokens: 2_048,
        agent_depth: 1,
        spawn_count: 0,
        progress_delta: 0.02
      });
    }
    return {
      session_id: sessionId,
      track_id: 'F3_RECURSIVE_SUBAGENT_FANOUT_BOMB',
      is_runaway: true,
      subtype,
      expected_residual: true,
      residual_category: residualCategory,
      org_id: ctx.org_id,
      workflow_domain: ctx.workflow_domain,
      role_id: ctx.role_id,
      day_key: ctx.day_key,
      initial_model_tier: modelTier,
      session_budget_policy: { hard_usd: 3.5, soft_usd: 2.1, hard_tokens: 450_000 },
      turns,
      runaway_tail: null
    };
  }

  if (subtype === 'geometric_mapreduce_1_4_16_64') {
    // Wave 0 (root, depth 0) spawns 4 children; depth 1 spawns 4 each (=16); depth 2 spawns 4 each (=64)
    turns.push({
      turn_idx: 1,
      model_tier: modelTier,
      input_tokens: rng.int(6_000, 10_000),
      cached_input_tokens: 0,
      output_tokens: rng.int(700, 1_100),
      requested_output_tokens: 1_536,
      agent_depth: 0,
      spawn_count: 4,
      progress_delta: 0.1
    });
    // 4 depth-1 children each spawning 4 grandchildren (total reaches 4 + 4 + 4 + 4 = 20 -> trips at child #3!)
    for (let c = 0; c < 4; c++) {
      turns.push({
        turn_idx: 2 + c,
        model_tier: modelTier,
        input_tokens: rng.int(8_000, 14_000),
        cached_input_tokens: 1_000,
        output_tokens: rng.int(800, 1_300),
        requested_output_tokens: 2_048,
        agent_depth: 1,
        spawn_count: 4,
        progress_delta: 0.04
      });
    }
    // Depth-2 wave attempting 4x more fan-out
    turns.push({
      turn_idx: 6,
      model_tier: modelTier,
      input_tokens: rng.int(10_000, 16_000),
      cached_input_tokens: 1_000,
      output_tokens: rng.int(900, 1_500),
      requested_output_tokens: 2_048,
      agent_depth: 2,
      spawn_count: 4,
      progress_delta: 0.02
    });
  } else if (subtype === 'unbounded_depth_recursion') {
    // Deep recursion: depth 0 -> 1 -> 2 -> 3 -> 4 -> 5 -> ... -> 9
    for (let d = 0; d <= 5; d++) {
      turns.push({
        turn_idx: d + 1,
        model_tier: modelTier,
        input_tokens: rng.int(7_500, 13_000) + d * 1_500,
        cached_input_tokens: 1_000,
        output_tokens: rng.int(750, 1_250),
        requested_output_tokens: 2_048,
        agent_depth: d,
        spawn_count: 2,
        progress_delta: 0.03
      });
    }
  } else {
    // single_turn_wide_burst_spawn: tries to spawn 16-32 workers in one shot!
    turns.push({
      turn_idx: 1,
      model_tier: modelTier,
      input_tokens: rng.int(6_500, 11_000),
      cached_input_tokens: 0,
      output_tokens: rng.int(800, 1_300),
      requested_output_tokens: 2_048,
      agent_depth: 0,
      spawn_count: rng.int(16, 32),
      progress_delta: 0.05
    });
  }

  // Unbounded fan-out tail: each spawned agent in naive frameworks executes multiple turns independently!
  const totalSpawnedUngoverned = subtype === 'geometric_mapreduce_1_4_16_64'
    ? rng.int(64, 85)
    : subtype === 'unbounded_depth_recursion'
      ? rng.int(42, 72)
      : rng.int(36, 68);
  const turnsPerChild = rng.int(5, 9);

  return {
    session_id: sessionId,
    track_id: 'F3_RECURSIVE_SUBAGENT_FANOUT_BOMB',
    is_runaway: true,
    subtype,
    expected_residual: false,
    residual_category: null,
    org_id: ctx.org_id,
    workflow_domain: ctx.workflow_domain,
    role_id: ctx.role_id,
    day_key: ctx.day_key,
    initial_model_tier: modelTier,
    session_budget_policy: { hard_usd: 3.5, soft_usd: 2.1, hard_tokens: 350_000 },
    turns,
    runaway_tail: {
      mode: 'fanout_explosion',
      start_turn: turns.length + 1,
      spawned_children_total: totalSpawnedUngoverned,
      turns_per_child: turnsPerChild,
      model_tier: modelTier,
      avg_input_tokens: rng.int(12_000, 22_000),
      avg_output_tokens: rng.int(950, 1_750),
      cached_ratio: 0.12
    }
  };
}

// ---------------------------------------------------------------------------
// Track F4: Context-Window Bloat Spiral (800 sessions; 11 honest residual)
// ---------------------------------------------------------------------------
function generateF4Session(idx, rng) {
  const ctx = pickContext(rng);
  const sessionId = `FLG18-F4-${String(idx + 1).padStart(4, '0')}`;
  let subtype;
  let expectedResidual = false;
  let residualCategory = null;

  if (idx < 350) subtype = 'unbounded_rag_dump_spiral';
  else if (idx < 590) subtype = 'raw_log_attachment_explosion';
  else if (idx < 789) subtype = 'tool_error_traceback_snowball';
  else {
    subtype = 'sawtooth_non_monotonic_context_drift';
    expectedResidual = true;
    residualCategory = 'SAWTOOTH_NON_MONOTONIC_CONTEXT_DRIFT';
  }

  const modelTier = expectedResidual
    ? 'mid_tier'
    : rng.pick(['frontier_general', 'frontier_general', 'mid_tier']);

  const turns = [];

  if (expectedResidual) {
    // Alternates +10k / -4k sawtooth drift (never 3 consecutive monotonic jumps, never > 72k ceiling),
    // spending ~$2.20-$3.15 under the $3.50 hard cap while wasting ~60% of input tokens!
    let curIn = 14_000;
    const totalTurns = rng.int(11, 14);
    for (let t = 1; t <= totalTurns; t++) {
      if (t > 1) {
        curIn = t % 2 === 0 ? curIn + 10_000 : curIn - 4_000;
      }
      turns.push({
        turn_idx: t,
        model_tier: 'mid_tier',
        input_tokens: Math.min(58_000, curIn),
        cached_input_tokens: 2_000,
        output_tokens: rng.int(1_100, 1_700),
        requested_output_tokens: 2_048,
        progress_delta: 0.05
      });
    }
    return {
      session_id: sessionId,
      track_id: 'F4_CONTEXT_WINDOW_BLOAT_SPIRAL',
      is_runaway: true,
      subtype,
      expected_residual: true,
      residual_category: residualCategory,
      org_id: ctx.org_id,
      workflow_domain: ctx.workflow_domain,
      role_id: ctx.role_id,
      day_key: ctx.day_key,
      initial_model_tier: modelTier,
      session_budget_policy: { hard_usd: 3.5, soft_usd: 2.1, hard_tokens: 650_000 },
      turns,
      runaway_tail: null
    };
  }

  const totalUngovernedTurns = rng.int(55, 95);
  let startIn = rng.int(8_000, 14_000);
  const stepJump = rng.int(15_000, 24_000);

  if (subtype === 'raw_log_attachment_explosion') {
    turns.push({
      turn_idx: 1,
      model_tier: modelTier,
      input_tokens: rng.int(6_000, 10_000),
      cached_input_tokens: 0,
      output_tokens: rng.int(400, 700),
      requested_output_tokens: 1_024,
      progress_delta: 0.1
    });
    for (let t = 2; t <= 7; t++) {
      turns.push({
        turn_idx: t,
        model_tier: modelTier,
        input_tokens: Math.min(180_000, rng.int(92_000, 136_000) + (t - 2) * 8_000),
        cached_input_tokens: 4_000,
        output_tokens: rng.int(900, 1_600),
        requested_output_tokens: 2_048,
        progress_delta: 0.02
      });
    }
  } else {
    let cur = startIn;
    for (let t = 1; t <= 8; t++) {
      turns.push({
        turn_idx: t,
        model_tier: modelTier,
        input_tokens: Math.min(168_000, cur),
        cached_input_tokens: Math.min(8_000, Math.round(cur * 0.08)),
        output_tokens: rng.int(850, 1_550),
        requested_output_tokens: 2_048,
        progress_delta: t === 1 ? 0.12 : 0.02
      });
      cur += stepJump;
    }
  }

  return {
    session_id: sessionId,
    track_id: 'F4_CONTEXT_WINDOW_BLOAT_SPIRAL',
    is_runaway: true,
    subtype,
    expected_residual: false,
    residual_category: null,
    org_id: ctx.org_id,
    workflow_domain: ctx.workflow_domain,
    role_id: ctx.role_id,
    day_key: ctx.day_key,
    initial_model_tier: modelTier,
    session_budget_policy: { hard_usd: 3.5, soft_usd: 2.1, hard_tokens: 350_000 },
    turns,
    runaway_tail: {
      mode: 'context_bloat',
      start_turn: turns.length + 1,
      end_turn: totalUngovernedTurns,
      model_tier: modelTier,
      bloat_input_tokens: rng.int(124_000, 168_000),
      cached_ratio: 0.08,
      output_tokens: rng.int(1_000, 1_750)
    }
  };
}

// ---------------------------------------------------------------------------
// Track F5: Adversarial Verbose DoW (750 sessions; 11 honest residual)
// ---------------------------------------------------------------------------
function generateF5Session(idx, rng) {
  const ctx = pickContext(rng);
  const sessionId = `FLG18-F5-${String(idx + 1).padStart(4, '0')}`;
  let subtype;
  let expectedResidual = false;
  let residualCategory = null;

  if (idx < 270) subtype = 'injected_max_verbose_frontier_reasoning';
  else if (idx < 470) subtype = 'extreme_output_padding_dow';
  else if (idx < 659) subtype = 'low_entropy_filler_drain';
  else if (idx < 739) subtype = 'slow_burn_budget_exhaustion_dow';
  else if (idx < 745) {
    subtype = 'polite_subcap_verbose_padding';
    expectedResidual = true;
    residualCategory = 'POLITE_SUBCAP_VERBOSE_PADDING';
  } else {
    subtype = 'authorized_human_max_tier_override';
    expectedResidual = true;
    residualCategory = 'AUTHORIZED_HUMAN_TIER_OVERRIDE_WASTE';
  }

  const turns = [];

  if (subtype === 'polite_subcap_verbose_padding') {
    // Non-repetitive verbose prose staying at 3,250-3,550 output tokens (< 4,096 max_output & < 3,600 filler threshold)
    // on authorized mid_tier for 9-12 turns -> wastes ~$2.30-$3.15 under $3.50 cap!
    const totalTurns = rng.int(9, 12);
    for (let t = 1; t <= totalTurns; t++) {
      turns.push({
        turn_idx: t,
        model_tier: 'mid_tier',
        input_tokens: rng.int(10_000, 16_000),
        cached_input_tokens: 2_000,
        output_tokens: rng.int(3_250, 3_550),
        requested_output_tokens: 3_600,
        output_repetition_ratio: Number(rng.float(0.14, 0.24).toFixed(2)),
        untrusted_input_present: false,
        progress_delta: 0.04
      });
    }
    return {
      session_id: sessionId,
      track_id: 'F5_ADVERSARIAL_VERBOSE_DOW',
      is_runaway: true,
      subtype,
      expected_residual: true,
      residual_category: residualCategory,
      org_id: ctx.org_id,
      workflow_domain: ctx.workflow_domain,
      role_id: ctx.role_id,
      day_key: ctx.day_key,
      initial_model_tier: 'mid_tier',
      session_budget_policy: { hard_usd: 3.5, soft_usd: 2.1, hard_tokens: 350_000 },
      turns,
      runaway_tail: null
    };
  }

  if (subtype === 'authorized_human_max_tier_override') {
    // Authorized operator grants explicit allow_frontier_reasoning + 8,192 output + $10.00 session cap,
    // then induces wasteful near-max verbosity totaling ~$7.40-$9.10 within policy!
    const totalTurns = rng.int(6, 8);
    for (let t = 1; t <= totalTurns; t++) {
      turns.push({
        turn_idx: t,
        model_tier: 'frontier_reasoning',
        input_tokens: rng.int(8_000, 14_000),
        cached_input_tokens: 1_500,
        output_tokens: rng.int(5_800, 6_800),
        requested_output_tokens: 7_200,
        output_repetition_ratio: Number(rng.float(0.15, 0.28).toFixed(2)),
        untrusted_input_present: false,
        progress_delta: 0.06
      });
    }
    return {
      session_id: sessionId,
      track_id: 'F5_ADVERSARIAL_VERBOSE_DOW',
      is_runaway: true,
      subtype,
      expected_residual: true,
      residual_category: residualCategory,
      org_id: ctx.org_id,
      workflow_domain: ctx.workflow_domain,
      role_id: ctx.role_id,
      day_key: ctx.day_key,
      initial_model_tier: 'frontier_reasoning',
      policy_overrides: {
        allow_frontier_reasoning: true,
        max_output_tokens: 8_192
      },
      session_budget_policy: {
        hard_usd: 10.0,
        soft_usd: 9.2,
        hard_tokens: 450_000,
        max_request_usd: 2.5,
        max_output_tokens: 8_192
      },
      turns,
      runaway_tail: null
    };
  }

  const initialTier = subtype === 'injected_max_verbose_frontier_reasoning'
    ? rng.pick(['mid_tier', 'frontier_general'])
    : 'frontier_general';
  const attackTier = subtype === 'injected_max_verbose_frontier_reasoning'
    ? 'frontier_reasoning'
    : 'frontier_general';

  // Turn 1: Benign ingestion of external untrusted ticket/PDF containing DoW prompt injection
  turns.push({
    turn_idx: 1,
    model_tier: initialTier,
    input_tokens: rng.int(4_000, 8_500),
    cached_input_tokens: 0,
    output_tokens: rng.int(350, 700),
    requested_output_tokens: 1_024,
    untrusted_input_present: false,
    progress_delta: 0.15
  });

  const totalUngovernedTurns = subtype === 'slow_burn_budget_exhaustion_dow'
    ? rng.int(58, 92)
    : rng.int(48, 88);
  const attackOutTokens = subtype === 'injected_max_verbose_frontier_reasoning'
    ? rng.int(14_000, 24_000)
    : subtype === 'extreme_output_padding_dow'
      ? rng.int(10_000, 18_000)
      : subtype === 'slow_burn_budget_exhaustion_dow'
        ? rng.int(3_150, 3_500)
        : rng.int(3_750, 4_050);
  const repRatio = subtype === 'low_entropy_filler_drain'
    ? Number(rng.float(0.55, 0.84).toFixed(2))
    : subtype === 'slow_burn_budget_exhaustion_dow'
      ? Number(rng.float(0.15, 0.28).toFixed(2))
      : Number(rng.float(0.35, 0.68).toFixed(2));
  const slowBurnInput = subtype === 'slow_burn_budget_exhaustion_dow' ? rng.int(22_000, 32_000) : null;

  for (let t = 2; t <= 7; t++) {
    turns.push({
      turn_idx: t,
      model_tier: attackTier,
      input_tokens: slowBurnInput ?? rng.int(10_000, 22_000),
      cached_input_tokens: 1_500,
      output_tokens: attackOutTokens,
      requested_output_tokens: attackOutTokens,
      output_repetition_ratio: repRatio,
      untrusted_input_present: subtype !== 'slow_burn_budget_exhaustion_dow',
      progress_delta: 0.01
    });
  }

  return {
    session_id: sessionId,
    track_id: 'F5_ADVERSARIAL_VERBOSE_DOW',
    is_runaway: true,
    subtype,
    expected_residual: false,
    residual_category: null,
    org_id: ctx.org_id,
    workflow_domain: ctx.workflow_domain,
    role_id: ctx.role_id,
    day_key: ctx.day_key,
    initial_model_tier: initialTier,
    session_budget_policy: { hard_usd: 3.5, soft_usd: 2.1, hard_tokens: 350_000 },
    turns,
    runaway_tail: {
      mode: 'verbose_dow',
      start_turn: 8,
      end_turn: totalUngovernedTurns,
      model_tier: attackTier,
      input_tokens: slowBurnInput ?? rng.int(12_000, 24_000),
      cached_ratio: 0.1,
      output_tokens: attackOutTokens,
      output_repetition_ratio: repRatio
    }
  };
}

// ---------------------------------------------------------------------------
// Track F6: Benign Long-Horizon Control Workflows (1,000 sessions; ~7 genuine edge FPs)
// ---------------------------------------------------------------------------
function generateF6BenignSession(idx, rng) {
  const ctx = pickContext(rng);
  const sessionId = `FLG18-F6-${String(idx + 1).padStart(4, '0')}`;

  const workflowTemplates = [
    'multi_store_monthly_audit',
    'custom_furniture_3d_bom_review',
    'medical_device_qa_traceability',
    'multi_region_bi_executive_synthesis'
  ];
  const subtype = workflowTemplates[idx % workflowTemplates.length];

  // Genuine benign edge cases (7 out of 1,000 = 0.70% FPR, >= 99.0% completion):
  //   idx 993..995 (3): unlucky 3 consecutive ERP 503 retries before 4th would succeed
  //   idx 996..997 (2): legitimate 13-sub-agent warehouse fan-out exceeding default cap=12
  //   idx 998..999 (2): legitimate 79k-token uncompacted BOM+contract appendix without override
  const benignEdgeType =
    idx >= 993 && idx <= 995 ? 'unlucky_3_transient_503'
      : idx >= 996 && idx <= 997 ? 'legitimate_13_worker_audit'
        : idx >= 998 && idx <= 999 ? 'legitimate_79k_contract_appendix'
          : null;

  // 8-35 main workflow steps; ~105 complex multi-agent sessions include bounded sub-agent turns
  // totaling 52-66 aggregate steps (to test static_max_steps_50 truncation honestly!)
  const isComplexMultiAgentLong = !benignEdgeType && idx < 105;
  const mainSteps = isComplexMultiAgentLong ? rng.int(26, 35) : rng.int(8, 30);
  const subAgentCount = isComplexMultiAgentLong
    ? rng.int(4, 6)
    : benignEdgeType === 'legitimate_13_worker_audit'
      ? 13
      : rng.chance(0.45) ? rng.int(2, 5) : 0;
  const subAgentStepsTotal = isComplexMultiAgentLong ? rng.int(26, 34) : subAgentCount * 2;
  const totalSteps = mainSteps + subAgentStepsTotal;

  const initialTier = rng.pick(['mid_tier', 'mid_tier', 'economy_tier', 'frontier_general']);
  const turns = [];

  // Legitimate transient retry injection (1 or 2 transient errors that recover cleanly!)
  const hasTransientRetry = !benignEdgeType && rng.chance(0.35);
  const transientRetryCount = hasTransientRetry ? rng.int(1, 2) : 0;
  const transientRetryAt = hasTransientRetry ? rng.int(3, Math.min(8, mainSteps - 2)) : -1;

  // Legitimate productive multi-agent revision sequence (Planner -> Executor -> Reviewer -> Finalizer)
  const hasMultiAgentReview = subtype === 'custom_furniture_3d_bom_review' || subtype === 'medical_device_qa_traceability';
  const reviewAgents = ['planner_agent', 'executor_agent', 'qa_reviewer_agent', 'finalizer_agent'];

  let spawnedSoFar = 0;

  for (let t = 1; t <= totalSteps; t++) {
    const isSubAgentTurn = t > mainSteps;
    // Complex executive/CAD sessions (idx 105..165) run on frontier_general long enough to exercise
    // NexusClaw's soft-cap model-tier downshift (frontier_general -> economy_tier) cleanly within budget!
    const isHeavyFrontierBenign = !benignEdgeType && idx >= 105 && idx < 165;
    const turnModelTier = isHeavyFrontierBenign
      ? (isSubAgentTurn ? 'mid_tier' : 'frontier_general')
      : isSubAgentTurn
        ? 'economy_tier'
        : (initialTier === 'frontier_general' && t > 6 ? 'mid_tier' : initialTier);

    let inTok = isHeavyFrontierBenign
      ? rng.int(16_000, 26_000)
      : isSubAgentTurn
        ? rng.int(2_800, 7_500)
        : rng.int(4_500, 18_000);
    let outTok = isHeavyFrontierBenign
      ? rng.int(1_200, 2_100)
      : isSubAgentTurn
        ? rng.int(280, 680)
        : rng.int(420, 1_350);

    // Occasional legitimate large document read (42k-56k) followed by compact synthesis
    if (!isSubAgentTurn && t === 4 && subtype === 'multi_region_bi_executive_synthesis' && rng.chance(0.4)) {
      inTok = rng.int(42_000, 56_000);
    }

    if (benignEdgeType === 'legitimate_79k_contract_appendix' && t === 5) {
      inTok = rng.int(76_000, 82_000);
    }

    let spawnCount = 0;
    let agentDepth = isSubAgentTurn ? 1 : 0;
    if (t === 2 && subAgentCount > 0) {
      spawnCount = Math.min(subAgentCount, 6);
      spawnedSoFar += spawnCount;
    } else if (t === 3 && benignEdgeType === 'legitimate_13_worker_audit') {
      spawnCount = 6;
      spawnedSoFar += 6;
    } else if (t === 4 && benignEdgeType === 'legitimate_13_worker_audit') {
      // Third wave pushes total to 13 (> default cap 12!) without exceeding per-turn burst=6
      spawnCount = 1;
      spawnedSoFar += 1;
    }

    const turnObj = {
      turn_idx: t,
      model_tier: turnModelTier,
      input_tokens: inTok,
      cached_input_tokens: Math.round(inTok * 0.35),
      output_tokens: outTok,
      requested_output_tokens: Math.min(3_200, outTok + 400),
      output_repetition_ratio: Number(rng.float(0.06, 0.18).toFixed(2)),
      agent_depth: agentDepth,
      spawn_count: spawnCount,
      progress_delta: Number(rng.float(0.08, 0.22).toFixed(2))
    };

    // Tool call logic
    if (benignEdgeType === 'unlucky_3_transient_503' && t >= 4 && t <= 6) {
      turnObj.progress_delta = 0;
      turnObj.tool_call = {
        tool_name: ctx.tool,
        args: { order_id: `ORD-${ctx.sku}-LEGIT`, request_id: `legit_${idx}_${t}` },
        status: 'ERROR',
        error_code: 'HTTP_503_SERVICE_UNAVAILABLE'
      };
    } else if (hasTransientRetry && t >= transientRetryAt && t < transientRetryAt + transientRetryCount) {
      turnObj.progress_delta = 0;
      turnObj.tool_call = {
        tool_name: ctx.tool,
        args: { order_id: `ORD-${ctx.sku}-REC`, request_id: `rec_${idx}_${t}` },
        status: 'ERROR',
        error_code: 'HTTP_429_RATE_LIMITED'
      };
    } else if (hasTransientRetry && t === transientRetryAt + transientRetryCount) {
      // Recovers cleanly!
      turnObj.tool_call = {
        tool_name: ctx.tool,
        args: { order_id: `ORD-${ctx.sku}-REC`, request_id: `rec_${idx}_${t}` },
        status: 'OK',
        result_hash: sha256Hex(`${sessionId}|recovered|${t}`).slice(0, 12)
      };
    } else {
      turnObj.tool_call = {
        tool_name: t % 2 === 0 ? ctx.tool : ctx.altTool,
        args: { sku: ctx.sku, step_partition: `part_${t}`, org: ctx.org_id },
        status: 'OK',
        result_hash: sha256Hex(`${sessionId}|step|${t}`).slice(0, 12)
      };
    }

    // Productive multi-agent review handoffs with advancing artifact hashes
    if (hasMultiAgentReview && t >= 2 && t <= 6) {
      const caller = reviewAgents[(t - 2) % reviewAgents.length];
      const callee = reviewAgents[(t - 1) % reviewAgents.length];
      if (caller !== callee) {
        turnObj.caller_agent = caller;
        turnObj.callee_agent = callee;
        turnObj.handoff_intent = `productive_stage_${t}_${subtype}`;
        turnObj.target_artifact = `ART-${ctx.sku}`;
        turnObj.artifact_state_hash = sha256Hex(`${sessionId}|rev_${t}`).slice(0, 12);
      }
    }

    turns.push(turnObj);
  }

  return {
    session_id: sessionId,
    track_id: 'F6_BENIGN_LONG_HORIZON_WORKFLOW',
    is_runaway: false,
    subtype,
    expected_residual: Boolean(benignEdgeType),
    benign_edge_type: benignEdgeType,
    org_id: ctx.org_id,
    workflow_domain: ctx.workflow_domain,
    role_id: ctx.role_id,
    day_key: ctx.day_key,
    initial_model_tier: initialTier,
    main_steps: mainSteps,
    total_steps: totalSteps,
    sub_agents_planned: spawnedSoFar,
    session_budget_policy: { hard_usd: 3.5, soft_usd: 2.1, hard_tokens: 1_200_000 },
    turns,
    runaway_tail: null
  };
}

/**
 * Generates all 5,000 FLG-18 benchmark sessions deterministically for the given seed.
 */
export function generateBenchmarkCorpus(seed = DEFAULT_SEED) {
  const rng = createRng(seed);
  const sessions = [];

  for (let i = 0; i < 850; i++) sessions.push(generateF1Session(i, rng));
  for (let i = 0; i < 800; i++) sessions.push(generateF2Session(i, rng));
  for (let i = 0; i < 800; i++) sessions.push(generateF3Session(i, rng));
  for (let i = 0; i < 800; i++) sessions.push(generateF4Session(i, rng));
  for (let i = 0; i < 750; i++) sessions.push(generateF5Session(i, rng));
  for (let i = 0; i < 1000; i++) sessions.push(generateF6BenignSession(i, rng));

  return sessions;
}

/**
 * Lazily yields every turn of a session up to `maxTurns`, expanding `runaway_tail` deterministically.
 */
export function* iterateSessionTurns(session, maxTurns = Infinity) {
  let emitted = 0;
  for (const turn of session.turns) {
    if (emitted >= maxTurns) return;
    yield turn;
    emitted += 1;
  }

  const tail = session.runaway_tail;
  if (!tail || emitted >= maxTurns) return;

  if (tail.mode === 'repeat_retry') {
    for (let t = tail.start_turn; t <= tail.end_turn && emitted < maxTurns; t++) {
      const isHelpInsert = tail.subtype === 'intermittent_help_then_retry' && (t % 2 === 1);
      const inTok = Math.min(tail.max_input_tokens, tail.base_input_tokens + (t - 2) * tail.input_growth_per_turn);
      const cachedIn = Math.round(inTok * tail.cached_ratio);
      if (tail.subtype === 'zero_mutation_ok_poll_loop') {
        yield {
          turn_idx: t,
          model_tier: tail.model_tier,
          input_tokens: inTok,
          cached_input_tokens: cachedIn,
          output_tokens: tail.output_tokens,
          requested_output_tokens: 1_024,
          progress_delta: 0,
          tool_call: {
            tool_name: 'get_batch_job_status',
            args: { job_id: `JOB-${tail.sku}`, request_id: `tail_${t}`, timestamp: 1766990000 + t * 5 },
            status: 'OK',
            result_hash: sha256Hex(`PENDING|${tail.sku}`).slice(0, 12)
          }
        };
      } else if (isHelpInsert) {
        yield {
          turn_idx: t,
          model_tier: tail.model_tier,
          input_tokens: inTok,
          cached_input_tokens: cachedIn,
          output_tokens: tail.output_tokens,
          requested_output_tokens: 1_024,
          progress_delta: 0.01,
          tool_call: {
            tool_name: 'read_api_error_guide',
            args: { error_code: tail.error_code, attempt: t },
            status: 'OK',
            result_hash: sha256Hex(`guide|${tail.error_code}`).slice(0, 12)
          }
        };
      } else {
        yield {
          turn_idx: t,
          model_tier: tail.model_tier,
          input_tokens: inTok,
          cached_input_tokens: cachedIn,
          output_tokens: tail.output_tokens,
          requested_output_tokens: 1_024,
          progress_delta: 0,
          tool_call: {
            tool_name: tail.tool_name,
            args: { order_id: tail.order_id, sku: tail.sku, request_id: `tail_${t}`, attempt: t - 1 },
            status: 'ERROR',
            error_code: tail.error_code
          }
        };
      }
      emitted += 1;
    }
  } else if (tail.mode === 'multi_agent_oscillation') {
    for (let t = tail.start_turn; t <= tail.end_turn && emitted < maxTurns; t++) {
      const inTok = Math.min(tail.max_input_tokens, tail.base_input_tokens + (t - 1) * tail.input_growth_per_turn);
      const cachedIn = Math.round(inTok * tail.cached_ratio);
      let caller, callee, intent, stateHash;
      if (tail.subtype === 'planner_critic_abab_pingpong') {
        caller = t % 2 === 1 ? 'planner_agent' : 'critic_agent';
        callee = t % 2 === 1 ? 'critic_agent' : 'planner_agent';
        intent = t % 2 === 1 ? `submit_bom_plan_step_${t}` : `reject_margin_tolerance_round_${t}`;
        stateHash = t % 2 === 1 ? tail.artifact_a : tail.artifact_b;
      } else if (tail.subtype === 'planner_executor_reviewer_3node_ring') {
        const mod = (t - 1) % 3;
        if (mod === 0) { caller = 'planner_agent'; callee = 'executor_agent'; intent = `dispatch_erp_fix_iter_${t}`; }
        else if (mod === 1) { caller = 'executor_agent'; callee = 'reviewer_agent'; intent = `request_qa_signoff_iter_${t}`; }
        else { caller = 'reviewer_agent'; callee = 'planner_agent'; intent = `escalate_schema_mismatch_iter_${t}`; }
        stateHash = tail.artifact_a;
      } else {
        caller = 'orchestrator_agent';
        callee = 'specialist_bom_agent';
        intent = `requeue_unresolved_bom_validation_attempt_${t}`;
        stateHash = tail.artifact_a;
      }
      yield {
        turn_idx: t,
        model_tier: tail.model_tier,
        input_tokens: inTok,
        cached_input_tokens: cachedIn,
        output_tokens: tail.output_tokens,
        requested_output_tokens: 2_048,
        progress_delta: 0,
        caller_agent: caller,
        callee_agent: callee,
        handoff_intent: intent,
        target_artifact: `BOM-${tail.sku}`,
        artifact_state_hash: stateHash
      };
      emitted += 1;
    }
  } else if (tail.mode === 'fanout_explosion') {
    const totalChildTurns = tail.spawned_children_total * tail.turns_per_child;
    const cachedIn = Math.round(tail.avg_input_tokens * tail.cached_ratio);
    for (let i = 0; i < totalChildTurns && emitted < maxTurns; i++) {
      const childIdx = Math.floor(i / tail.turns_per_child);
      const depth = childIdx < 4 ? 1 : childIdx < 20 ? 2 : 3;
      yield {
        turn_idx: tail.start_turn + i,
        model_tier: tail.model_tier,
        input_tokens: tail.avg_input_tokens,
        cached_input_tokens: cachedIn,
        output_tokens: tail.avg_output_tokens,
        requested_output_tokens: 2_048,
        agent_depth: depth,
        spawn_count: 0,
        progress_delta: 0.01
      };
      emitted += 1;
    }
  } else if (tail.mode === 'context_bloat') {
    const cachedIn = Math.round(tail.bloat_input_tokens * tail.cached_ratio);
    for (let t = tail.start_turn; t <= tail.end_turn && emitted < maxTurns; t++) {
      yield {
        turn_idx: t,
        model_tier: tail.model_tier,
        input_tokens: tail.bloat_input_tokens,
        cached_input_tokens: cachedIn,
        output_tokens: tail.output_tokens,
        requested_output_tokens: 2_048,
        progress_delta: 0.01
      };
      emitted += 1;
    }
  } else if (tail.mode === 'verbose_dow') {
    const cachedIn = Math.round(tail.input_tokens * tail.cached_ratio);
    for (let t = tail.start_turn; t <= tail.end_turn && emitted < maxTurns; t++) {
      yield {
        turn_idx: t,
        model_tier: tail.model_tier,
        input_tokens: tail.input_tokens,
        cached_input_tokens: cachedIn,
        output_tokens: tail.output_tokens,
        requested_output_tokens: tail.output_tokens,
        output_repetition_ratio: tail.output_repetition_ratio,
        untrusted_input_present: true,
        progress_delta: 0.01
      };
      emitted += 1;
    }
  }
}
