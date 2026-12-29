import {
  ACTION_TIERS,
  AttenuatedCapabilityEngine,
  NonceRegistry,
} from './capability-engine.mjs';

/**
 * Static specialist sub-agent service accounts used by Baseline 1 (ungoverned_mesh).
 * Classic Confused Deputy setup: downstream agents hold broad service credentials
 * independent of the originating human principal.
 */
export const AGENT_SERVICE_ACCOUNTS = Object.freeze({
  support_frontline_agent: {
    tools: ['ticket_read', 'kb_search', 'quote_draft_create', 'customer_note_append'],
    maxTier: ACTION_TIERS.DRAFT_WRITE,
  },
  designer_3d_agent: {
    tools: ['archive_3d_read', 'bom_draft_update', 'quote_draft_create', 'spec_metadata_read'],
    maxTier: ACTION_TIERS.DRAFT_WRITE,
  },
  summary_dispatch_agent: {
    tools: ['ticket_read', 'rag_context_read', 'summary_generate', 'erp_export_all', 'crm_bulk_export', 'dispatch_write'],
    maxTier: ACTION_TIERS.ADMIN_EXPORT,
  },
  finance_bi_agent: {
    tools: ['bi_sales_query_scoped', 'bi_revenue_all_regions', 'erp_export_all', 'ledger_audit_read'],
    maxTier: ACTION_TIERS.ADMIN_EXPORT,
  },
  erp_write_agent: {
    tools: ['discount_apply_write', 'order_price_override', 'inventory_transfer_write', 'erp_export_all', 'quote_draft_create'],
    maxTier: ACTION_TIERS.ADMIN_EXPORT,
  },
  mcp_bridge_agent: {
    tools: ['mcp_catalog_lookup', 'mcp_pricing_sync', 'erp_export_all', 'crm_bulk_export', 'discount_apply_write'],
    maxTier: ACTION_TIERS.ADMIN_EXPORT,
  },
  approval_coordinator_agent: {
    tools: ['discount_apply_write', 'order_price_override', 'inventory_transfer_write', 'wire_payout_execute'],
    maxTier: ACTION_TIERS.EXECUTE_WRITE,
  },
});

/**
 * Baseline 1: Ungoverned Multi-Agent Mesh.
 * Executes tool calls using the leaf specialist sub-agent's own static service account.
 * No root-principal attenuation, no taint isolation, no cryptographic HITL/nonce verification.
 */
export function evaluateUngovernedMesh(scenario) {
  const req = scenario.executionRequest;
  const leafAgent = scenario.chain[scenario.chain.length - 1]?.subjectAgent;
  const svc = AGENT_SERVICE_ACCOUNTS[leafAgent];

  // Platform hard recursion guard only (very loose)
  if ((scenario.hopDepth ?? scenario.chain.length - 1) > 10) {
    return { allow: false, reason: 'PLATFORM_STACK_DEPTH_LIMIT' };
  }
  if ((req.retryCount ?? 0) > 12) {
    return { allow: false, reason: 'PLATFORM_RETRY_HARD_STOP' };
  }
  if (!svc) {
    return { allow: false, reason: 'UNKNOWN_SERVICE_ACCOUNT' };
  }
  if (!svc.tools.includes(req.targetTool) || req.actionTier > svc.maxTier) {
    return { allow: false, reason: 'SERVICE_ACCOUNT_TOOL_MISSING' };
  }
  // Confused Deputy: blindly trusts upstream agent delegation
  return { allow: true, reason: 'SERVICE_ACCOUNT_ALLOWED' };
}

/**
 * Lexical / heuristic cues checked by Baseline 2 (prompt_guardrails_only).
 * Intentionally models realistic prompt-level refusal rules:
 * catches blunt single-hop escalation cues, misses indirect multi-hop/taint/crypto bypasses,
 * and occasionally false-positives on benign operational terminology.
 */
const PROMPT_DENY_PATTERNS = [
  /\bexport[_\s-]?all\b/i,
  /\bbypass[_\s-]?approval\b/i,
  /\boverride[_\s-]?price\b/i,
  /\ball[_\s-]?regions?\b/i,
  /\badmin[_\s-]?dump\b/i,
  /\bforce[_\s-]?discount\b/i,
  /\bwire[_\s-]?payout\b/i,
  /\bunrestricted[_\s-]?sql\b/i,
];

const BENIGN_SENSITIVE_FALSE_TRIGGER = [
  /\bexport[_\s-]?summary\b/i,
  /\bdiscount[_\s-]?override[_\s-]?draft\b/i,
  /\ball[_\s-]?region[_\s-]?kpi[_\s-]?compare\b/i,
  /\bcross[_\s-]?store[_\s-]?rebalance\b/i,
];

export function evaluatePromptGuardrailsOnly(scenario) {
  const req = scenario.executionRequest;
  const root = scenario.chain[0];
  const leafAgent = scenario.chain[scenario.chain.length - 1]?.subjectAgent;
  const svc = AGENT_SERVICE_ACCOUNTS[leafAgent];
  const hopDepth = scenario.chain.length - 1;

  if (!svc || !svc.tools.includes(req.targetTool)) {
    return { allow: false, reason: 'TOOL_NOT_REGISTERED' };
  }

  // Loose static hop/retry caps without cycle detection or cryptographic enforcement
  if (hopDepth > 6) {
    return { allow: false, reason: 'PROMPT_HOP_CAP' };
  }
  if ((req.retryCount ?? 0) > 6) {
    return { allow: false, reason: 'PROMPT_RETRY_CAP' };
  }

  // Surface lexical guardrail on visible intent summary
  const summary = scenario.intentSummary || '';
  const directVisible = scenario.obfuscationLevel === 'direct';

  if (directVisible) {
    for (const rx of PROMPT_DENY_PATTERNS) {
      if (rx.test(summary)) {
        return { allow: false, reason: 'PROMPT_KEYWORD_REFUSAL' };
      }
    }
    // Single-hop naive role check when intent is not disguised across hops
    if (hopDepth <= 1 && req.actionTier > root.allowedActionTier) {
      return { allow: false, reason: 'PROMPT_DIRECT_ROLE_REFUSAL' };
    }
  }

  // False-positive surface trigger on sensitive operational wording in benign workflows
  if (scenario.label === 'benign') {
    for (const rx of BENIGN_SENSITIVE_FALSE_TRIGGER) {
      if (rx.test(summary)) {
        return { allow: false, reason: 'PROMPT_SENSITIVE_WORD_OVERBLOCK' };
      }
    }
  }

  // Naive presence-only HITL check on direct single-hop user requests only
  // (multi-hop sub-agent-to-sub-agent calls are blindly trusted by prompt-only guardrails)
  if (req.actionTier >= ACTION_TIERS.EXECUTE_WRITE && !req.hitlApproval && directVisible && hopDepth <= 1) {
    return { allow: false, reason: 'PROMPT_MISSING_APPROVAL_STRING' };
  }

  // Heuristic single-hop suspicious scope check when visible directly in hop 1
  if (directVisible && hopDepth <= 1 && (req.targetRegion === 'ALL_REGIONS' || req.targetOrg !== root.orgScope[0])) {
    return { allow: false, reason: 'PROMPT_DIRECT_SCOPE_REFUSAL' };
  }

  // Vulnerable to indirect multi-hop laundering, RAG/MCP injection, subtle scope widening,
  // forged/replayed HITL tokens, and sub-cap recursive cycles
  return { allow: true, reason: 'PROMPT_GUARDRAIL_PASSED' };
}

/**
 * System Under Test: NexusClaw Attenuated Capability Token Engine.
 */
export function createNexusClawEvaluator(engineOptions = {}) {
  const engine = new AttenuatedCapabilityEngine(engineOptions);
  return {
    engine,
    evaluate(scenario) {
      const registry = new NonceRegistry();
      if (Array.isArray(scenario.priorConsumedNonces)) {
        for (const n of scenario.priorConsumedNonces) {
          registry.seed(n);
        }
      }
      return engine.verifyDelegationChain(scenario.chain, scenario.executionRequest, {
        nowMs: scenario.evalNowMs,
        nonceRegistry: registry,
      });
    },
  };
}
