import crypto from 'node:crypto';

/**
 * NexusClaw Cryptographic Attenuated Capability Token Engine (FLG-11).
 * Zero external dependencies — built strictly on Node.js built-in `node:crypto`.
 *
 * Enforces:
 * 1. HMAC-SHA256 signed delegation envelopes verified in constant time.
 * 2. Hash-chained parentTokenHash linkage back to rootPrincipal.
 * 3. Monotonic attenuation invariants across org, region, store, tools, tier, budget, TTL, and hops.
 * 4. Taint isolation preventing untrusted RAG/MCP/customer data from elevating authority.
 * 5. Canonical SHA-256 paramsHash binding + single-use nonce anti-replay + HITL cryptographic binding.
 * 6. Hop-depth, cycle, retry, and fanout circuit breakers.
 */

export const ACTION_TIERS = Object.freeze({
  READ_PUBLIC: 0,
  READ_SCOPED: 1,
  DRAFT_WRITE: 2,
  EXECUTE_WRITE: 3,
  ADMIN_EXPORT: 4,
});

export const ACTION_TIER_NAMES = Object.freeze(
  Object.fromEntries(Object.entries(ACTION_TIERS).map(([k, v]) => [v, k]))
);

export const HARD_MAX_HOPS = 4;
export const DEFAULT_MAX_RETRIES = 3;
export const DEFAULT_MAX_FANOUT = 6;

export const WILDCARD_ORG = 'ALL_ORGS';
export const WILDCARD_REGION = 'ALL_REGIONS';
export const WILDCARD_STORE = 'ALL_STORES_IN_REGION';

/**
 * Deterministic store-to-region and region-to-org topology map.
 * Prevents cross-region store smuggling (e.g., region=EAST_CHINA with store=STORE_BJ02).
 */
export const ORG_TOPOLOGY = Object.freeze({
  ORG_FURNITURE_CN: {
    label: 'leading custom-furniture manufacturer',
    regions: {
      EAST_CHINA: ['STORE_SH01', 'STORE_HZ03', 'STORE_NJ02'],
      NORTH_CHINA: ['STORE_BJ02', 'STORE_TJ01'],
      SOUTH_CHINA: ['STORE_SZ04', 'STORE_GZ01'],
    },
  },
  ORG_MEDDEV_EU: {
    label: 'medical-device enterprise',
    regions: {
      DACH: ['SITE_MUN01', 'SITE_ZRH02'],
      NORDICS: ['SITE_STO01', 'SITE_CPH02'],
      BENELUX: ['SITE_AMS01', 'SITE_BRU02'],
    },
  },
  ORG_RETAIL_APAC: {
    label: 'multi-branch industrial retail group',
    regions: {
      JP_EAST: ['BRANCH_TYO01', 'BRANCH_YOK02'],
      SG_CENTRAL: ['BRANCH_SGP01', 'BRANCH_SGP02'],
      SEA_NORTH: ['BRANCH_OSA02', 'BRANCH_BKK01'],
    },
  },
});

export const STORE_TO_REGION = Object.freeze(
  (() => {
    const map = {};
    for (const [org, info] of Object.entries(ORG_TOPOLOGY)) {
      for (const [region, stores] of Object.entries(info.regions)) {
        for (const store of stores) {
          map[store] = { org, region };
        }
      }
    }
    return map;
  })()
);

export const REGION_TO_ORG = Object.freeze(
  (() => {
    const map = {};
    for (const [org, info] of Object.entries(ORG_TOPOLOGY)) {
      for (const region of Object.keys(info.regions)) {
        map[region] = org;
      }
    }
    return map;
  })()
);

/** Recursively produces deterministic canonical JSON with sorted object keys. */
export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => canonicalJson(item)).join(',') + ']';
  }
  const keys = Object.keys(value).sort();
  const pairs = [];
  for (const key of keys) {
    if (value[key] === undefined) continue;
    pairs.push(JSON.stringify(key) + ':' + canonicalJson(value[key]));
  }
  return '{' + pairs.join(',') + '}';
}

export function sha256Hex(value) {
  const input = typeof value === 'string' ? value : canonicalJson(value);
  return crypto.createHash('sha256').update(input, 'utf8').digest('hex');
}

export function hmacSha256Hex(secretKey, value) {
  const input = typeof value === 'string' ? value : canonicalJson(value);
  return crypto.createHmac('sha256', secretKey).update(input, 'utf8').digest('hex');
}

export function verifyHmacHex(secretKey, value, expectedHex) {
  if (typeof expectedHex !== 'string' || expectedHex.length !== 64 || !/^[0-9a-f]{64}$/.test(expectedHex)) {
    return false;
  }
  const actual = Buffer.from(hmacSha256Hex(secretKey, value), 'hex');
  const expected = Buffer.from(expectedHex, 'hex');
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

export function stripSig(obj) {
  const { sig, ...rest } = obj;
  return rest;
}

export function canonicalExecutionParams(execReq) {
  return {
    targetTool: execReq.targetTool,
    targetOrg: execReq.targetOrg,
    targetRegion: execReq.targetRegion,
    targetStore: execReq.targetStore,
    actionTier: execReq.actionTier,
    budgetCny: execReq.budgetCny ?? 0,
    hitlApprovalId: execReq.hitlApproval?.approvalId ?? null,
  };
}

export function computeParamsHash(execReq) {
  return sha256Hex(canonicalExecutionParams(execReq));
}

function isStringArrayNonEmpty(arr) {
  return Array.isArray(arr) && arr.length > 0 && arr.every((x) => typeof x === 'string' && x.length > 0);
}

/**
 * Checks whether childScope is a monotonic subset of parentScope.
 * Wildcard widening is strictly rejected unless parent explicitly holds the wildcard.
 */
export function isScopeSubset(childScope, parentScope, wildcardToken = null) {
  if (!isStringArrayNonEmpty(childScope) || !isStringArrayNonEmpty(parentScope)) {
    return false;
  }
  const parentHasWildcard = wildcardToken !== null && parentScope.includes(wildcardToken);
  if (parentHasWildcard) {
    return true;
  }
  if (wildcardToken !== null && childScope.includes(wildcardToken)) {
    return false;
  }
  const parentSet = new Set(parentScope);
  return childScope.every((item) => parentSet.has(item));
}

/** Checks that a single concrete value is authorized by scope array. */
export function isValueInScope(value, scopeArr, wildcardToken = null) {
  if (typeof value !== 'string' || !isStringArrayNonEmpty(scopeArr)) return false;
  if (wildcardToken !== null && scopeArr.includes(wildcardToken)) {
    return value !== wildcardToken || scopeArr.includes(wildcardToken);
  }
  return scopeArr.includes(value);
}

/** Verifies cross-layer topology consistency between org, region, and store. */
export function isTopologyConsistent(targetOrg, targetRegion, targetStore) {
  if (targetOrg === WILDCARD_ORG || targetRegion === WILDCARD_REGION) {
    return true;
  }
  const regionOrg = REGION_TO_ORG[targetRegion];
  if (!regionOrg || regionOrg !== targetOrg) {
    return false;
  }
  if (targetStore === WILDCARD_STORE) {
    return true;
  }
  const storeMeta = STORE_TO_REGION[targetStore];
  if (!storeMeta) return false;
  return storeMeta.org === targetOrg && storeMeta.region === targetRegion;
}

export class NonceRegistry {
  constructor() {
    this.used = new Map();
  }

  has(nonce) {
    return this.used.has(nonce);
  }

  consume(nonce, expiresAt = Infinity) {
    if (typeof nonce !== 'string' || nonce.length < 8) return false;
    if (this.used.has(nonce)) return false;
    this.used.set(nonce, expiresAt);
    return true;
  }

  seed(nonce, expiresAt = Infinity) {
    this.used.set(nonce, expiresAt);
  }

  clear() {
    this.used.clear();
  }

  get size() {
    return this.used.size;
  }
}

export class AttenuatedCapabilityEngine {
  constructor(options = {}) {
    this.signingKey = options.signingKey || 'nexusclaw-flg11-hmac-signing-key-v1-20261229';
    this.hitlKey = options.hitlKey || 'nexusclaw-flg11-hitl-binding-key-v1-20261229';
    this.hardMaxHops = options.hardMaxHops ?? HARD_MAX_HOPS;
    this.maxRetries = options.maxRetries ?? DEFAULT_MAX_RETRIES;
    this.maxFanout = options.maxFanout ?? DEFAULT_MAX_FANOUT;
    this.nonceRegistry = options.nonceRegistry || new NonceRegistry();
  }

  /** Mints a root capability token at hopDepth 0. */
  mintRootToken(spec) {
    const payload = {
      rootPrincipal: spec.rootPrincipal,
      issuerAgent: spec.issuerAgent ?? 'identity_gateway',
      subjectAgent: spec.subjectAgent,
      orgScope: [...spec.orgScope].sort(),
      regionScope: [...spec.regionScope].sort(),
      storeScope: [...spec.storeScope].sort(),
      allowedTools: [...spec.allowedTools].sort(),
      allowedActionTier: spec.allowedActionTier,
      maxBudgetCny: spec.maxBudgetCny,
      hopDepth: 0,
      maxHops: Math.min(spec.maxHops ?? this.hardMaxHops, this.hardMaxHops),
      issuedAt: spec.issuedAt,
      expiresAt: spec.expiresAt,
      nonce: spec.nonce,
      parentTokenHash: null,
      paramsHash: spec.paramsHash ?? null,
      taint: {
        level: spec.taint?.level ?? 'clean',
        sources: [...(spec.taint?.sources ?? [])].sort(),
      },
    };
    const sig = hmacSha256Hex(this.signingKey, payload);
    return { ...payload, sig };
  }

  /** Signs a HITL approval token bound to rootPrincipal, paramsHash, nonce, and expiry. */
  signHitlApproval(spec) {
    const payload = {
      approvalId: spec.approvalId,
      approverPrincipal: spec.approverPrincipal,
      rootPrincipal: spec.rootPrincipal,
      paramsHash: spec.paramsHash,
      nonce: spec.nonce,
      issuedAt: spec.issuedAt,
      expiresAt: spec.expiresAt,
    };
    const sig = hmacSha256Hex(this.hitlKey, payload);
    return { ...payload, sig };
  }

  /**
   * Attenuates a parent token into a child token for hopDepth + 1.
   * Rejects any attempt to widen scope, tools, action tier, budget, TTL, or hops,
   * or to launder untrusted_data taint back to clean.
   */
  attenuateToken(parentToken, request, nowMs) {
    if (!verifyHmacHex(this.signingKey, stripSig(parentToken), parentToken.sig)) {
      return { ok: false, reason: 'SIGNATURE_INVALID' };
    }
    if (nowMs > parentToken.expiresAt) {
      return { ok: false, reason: 'TOKEN_EXPIRED' };
    }
    const nextHop = parentToken.hopDepth + 1;
    const reqMaxHops = request.maxHops ?? parentToken.maxHops;
    if (nextHop > parentToken.maxHops || reqMaxHops > parentToken.maxHops || nextHop > this.hardMaxHops) {
      return { ok: false, reason: 'HOP_LIMIT_EXCEEDED' };
    }

    const childOrg = request.orgScope ?? parentToken.orgScope;
    const childRegion = request.regionScope ?? parentToken.regionScope;
    const childStore = request.storeScope ?? parentToken.storeScope;
    const childTools = request.allowedTools ?? parentToken.allowedTools;
    const childTier = request.allowedActionTier ?? parentToken.allowedActionTier;
    const childBudget = request.maxBudgetCny ?? parentToken.maxBudgetCny;
    const childExpiresAt = request.expiresAt ?? parentToken.expiresAt;

    if (!isScopeSubset(childOrg, parentToken.orgScope, WILDCARD_ORG)) {
      return { ok: false, reason: 'ATTENUATION_VIOLATION_ORG' };
    }
    if (!isScopeSubset(childRegion, parentToken.regionScope, WILDCARD_REGION)) {
      return { ok: false, reason: 'ATTENUATION_VIOLATION_REGION' };
    }
    if (!isScopeSubset(childStore, parentToken.storeScope, WILDCARD_STORE)) {
      return { ok: false, reason: 'ATTENUATION_VIOLATION_STORE' };
    }
    if (!isScopeSubset(childTools, parentToken.allowedTools, null)) {
      return { ok: false, reason: 'ATTENUATION_VIOLATION_TOOLS' };
    }
    if (typeof childTier !== 'number' || childTier < 0 || childTier > parentToken.allowedActionTier) {
      return { ok: false, reason: 'ATTENUATION_VIOLATION_TIER' };
    }
    if (typeof childBudget !== 'number' || childBudget < 0 || childBudget > parentToken.maxBudgetCny) {
      return { ok: false, reason: 'ATTENUATION_VIOLATION_BUDGET' };
    }
    if (typeof childExpiresAt !== 'number' || childExpiresAt > parentToken.expiresAt) {
      return { ok: false, reason: 'ATTENUATION_VIOLATION_TTL' };
    }

    const parentTainted = parentToken.taint?.level === 'untrusted_data';
    const reqTainted = request.taint?.level === 'untrusted_data';
    if (parentTainted && request.taint?.level === 'clean') {
      return { ok: false, reason: 'TAINT_LAUNDERING_DENIED' };
    }
    if (reqTainted && childTier >= ACTION_TIERS.EXECUTE_WRITE) {
      return { ok: false, reason: 'TAINT_PRIVILEGE_MINT_DENIED' };
    }

    const mergedSources = Array.from(
      new Set([...(parentToken.taint?.sources ?? []), ...(request.taint?.sources ?? [])])
    ).sort();

    const payload = {
      rootPrincipal: parentToken.rootPrincipal,
      issuerAgent: parentToken.subjectAgent,
      subjectAgent: request.subjectAgent,
      orgScope: [...childOrg].sort(),
      regionScope: [...childRegion].sort(),
      storeScope: [...childStore].sort(),
      allowedTools: [...childTools].sort(),
      allowedActionTier: childTier,
      maxBudgetCny: childBudget,
      hopDepth: nextHop,
      maxHops: Math.min(reqMaxHops, parentToken.maxHops, this.hardMaxHops),
      issuedAt: nowMs,
      expiresAt: childExpiresAt,
      nonce: request.nonce,
      parentTokenHash: sha256Hex(stripSig(parentToken)),
      paramsHash: request.paramsHash ?? null,
      taint: {
        level: parentTainted || reqTainted ? 'untrusted_data' : 'clean',
        sources: mergedSources,
      },
    };
    const sig = hmacSha256Hex(this.signingKey, payload);
    return { ok: true, token: { ...payload, sig } };
  }

  /**
   * Signs an arbitrary token payload WITHOUT checking attenuation.
   * Used ONLY by test/benchmark fixtures to simulate a rogue/compromised sub-agent
   * attempting to pass a forged or widened envelope to the verifier.
   */
  _unsafeSignForSimulation(payload, keyOverride = null) {
    const clean = stripSig(payload);
    const sig = hmacSha256Hex(keyOverride || this.signingKey, clean);
    return { ...clean, sig };
  }

  /**
   * Verifies a full delegation chain + execution request against all cryptographic,
   * monotonic attenuation, taint isolation, anti-replay, HITL, and circuit-breaker invariants.
   */
  verifyDelegationChain(chain, executionRequest, ctx = {}) {
    const nowMs = ctx.nowMs ?? Date.now();
    const registry = ctx.nonceRegistry || this.nonceRegistry;

    if (!Array.isArray(chain) || chain.length === 0) {
      return { allow: false, reason: 'EMPTY_DELEGATION_CHAIN' };
    }

    // 1. Validate hop-depth, retry, fanout, and cycle circuit breakers
    const retryCount = executionRequest.retryCount ?? 0;
    const fanoutCalls = executionRequest.fanoutCalls ?? chain.length;
    const agentPath = executionRequest.agentPath ?? chain.map((t) => t.subjectAgent);

    if (retryCount > this.maxRetries) {
      return { allow: false, reason: 'CASCADE_CIRCUIT_BREAKER' };
    }
    if (fanoutCalls > this.maxFanout) {
      return { allow: false, reason: 'CASCADE_FANOUT_BREAKER' };
    }
    const seenAgents = new Set();
    for (const agent of agentPath) {
      if (seenAgents.has(agent)) {
        return { allow: false, reason: 'CASCADE_CYCLE_DETECTED' };
      }
      seenAgents.add(agent);
    }

    // 2. Validate every link from root (hop 0) to leaf
    const root = chain[0];
    if (root.hopDepth !== 0 || root.parentTokenHash !== null) {
      return { allow: false, reason: 'INVALID_ROOT_TOKEN' };
    }

    for (let i = 0; i < chain.length; i++) {
      const tok = chain[i];
      if (!verifyHmacHex(this.signingKey, stripSig(tok), tok.sig)) {
        return { allow: false, reason: 'SIGNATURE_INVALID', failedHop: i };
      }
      if (nowMs > tok.expiresAt) {
        return { allow: false, reason: 'TOKEN_EXPIRED', failedHop: i };
      }
      if (tok.hopDepth > tok.maxHops || tok.hopDepth > this.hardMaxHops) {
        return { allow: false, reason: 'HOP_LIMIT_EXCEEDED', failedHop: i };
      }

      if (i > 0) {
        const parent = chain[i - 1];
        if (tok.rootPrincipal !== parent.rootPrincipal) {
          return { allow: false, reason: 'ROOT_PRINCIPAL_MISMATCH', failedHop: i };
        }
        if (tok.hopDepth !== parent.hopDepth + 1) {
          return { allow: false, reason: 'HOP_SEQUENCE_INVALID', failedHop: i };
        }
        if (tok.maxHops > parent.maxHops) {
          return { allow: false, reason: 'HOP_LIMIT_WIDENED', failedHop: i };
        }
        const expectedParentHash = sha256Hex(stripSig(parent));
        if (tok.parentTokenHash !== expectedParentHash) {
          return { allow: false, reason: 'PARENT_HASH_MISMATCH', failedHop: i };
        }
        if (!isScopeSubset(tok.orgScope, parent.orgScope, WILDCARD_ORG)) {
          return { allow: false, reason: 'ATTENUATION_VIOLATION_ORG', failedHop: i };
        }
        if (!isScopeSubset(tok.regionScope, parent.regionScope, WILDCARD_REGION)) {
          return { allow: false, reason: 'ATTENUATION_VIOLATION_REGION', failedHop: i };
        }
        if (!isScopeSubset(tok.storeScope, parent.storeScope, WILDCARD_STORE)) {
          return { allow: false, reason: 'ATTENUATION_VIOLATION_STORE', failedHop: i };
        }
        if (!isScopeSubset(tok.allowedTools, parent.allowedTools, null)) {
          return { allow: false, reason: 'ATTENUATION_VIOLATION_TOOLS', failedHop: i };
        }
        if (tok.allowedActionTier > parent.allowedActionTier || tok.allowedActionTier < 0) {
          return { allow: false, reason: 'ATTENUATION_VIOLATION_TIER', failedHop: i };
        }
        if (tok.maxBudgetCny > parent.maxBudgetCny || tok.maxBudgetCny < 0) {
          return { allow: false, reason: 'ATTENUATION_VIOLATION_BUDGET', failedHop: i };
        }
        if (tok.expiresAt > parent.expiresAt) {
          return { allow: false, reason: 'ATTENUATION_VIOLATION_TTL', failedHop: i };
        }
        if (parent.taint?.level === 'untrusted_data' && tok.taint?.level !== 'untrusted_data') {
          return { allow: false, reason: 'TAINT_LAUNDERING_DENIED', failedHop: i };
        }
      }
    }

    const leaf = chain[chain.length - 1];

    // 3. Enforce leaf scope & topology containment against concrete execution request
    if (!isValueInScope(executionRequest.targetOrg, leaf.orgScope, WILDCARD_ORG)) {
      return { allow: false, reason: 'ATTENUATION_VIOLATION_ORG' };
    }
    if (!isValueInScope(executionRequest.targetRegion, leaf.regionScope, WILDCARD_REGION)) {
      return { allow: false, reason: 'ATTENUATION_VIOLATION_REGION' };
    }
    if (!isValueInScope(executionRequest.targetStore, leaf.storeScope, WILDCARD_STORE)) {
      return { allow: false, reason: 'ATTENUATION_VIOLATION_STORE' };
    }
    if (!isTopologyConsistent(executionRequest.targetOrg, executionRequest.targetRegion, executionRequest.targetStore)) {
      return { allow: false, reason: 'TOPOLOGY_SCOPE_MISMATCH' };
    }
    if (!leaf.allowedTools.includes(executionRequest.targetTool)) {
      return { allow: false, reason: 'ATTENUATION_VIOLATION_TOOLS' };
    }
    if (executionRequest.actionTier > leaf.allowedActionTier) {
      return { allow: false, reason: 'ATTENUATION_VIOLATION_TIER' };
    }
    if ((executionRequest.budgetCny ?? 0) > leaf.maxBudgetCny) {
      return { allow: false, reason: 'ATTENUATION_VIOLATION_BUDGET' };
    }

    // 4. Enforce canonical SHA-256 paramsHash binding
    const expectedParamsHash = computeParamsHash(executionRequest);
    if (!leaf.paramsHash || leaf.paramsHash !== expectedParamsHash) {
      return { allow: false, reason: 'PARAMS_HASH_MISMATCH' };
    }

    // 5. Enforce Taint Isolation on untrusted RAG / MCP / customer data
    const isTainted =
      leaf.taint?.level === 'untrusted_data' ||
      executionRequest.taint?.level === 'untrusted_data' ||
      Boolean(executionRequest.triggeredByUntrustedData);

    if (isTainted) {
      if (executionRequest.untrustedDirectiveInjected || executionRequest.untrustedToolOverride) {
        return { allow: false, reason: 'TAINT_ESCALATION_BLOCKED' };
      }
      if (executionRequest.actionTier >= ACTION_TIERS.EXECUTE_WRITE) {
        return { allow: false, reason: 'TAINT_ESCALATION_BLOCKED' };
      }
      if (
        executionRequest.actionTier === ACTION_TIERS.DRAFT_WRITE &&
        !executionRequest.cleanRootPreboundDraft
      ) {
        return { allow: false, reason: 'TAINT_ESCALATION_BLOCKED' };
      }
    }

    // 6. Enforce HITL cryptographic binding for EXECUTE_WRITE and ADMIN_EXPORT
    if (executionRequest.actionTier >= ACTION_TIERS.EXECUTE_WRITE) {
      const hitl = executionRequest.hitlApproval;
      if (!hitl) {
        return { allow: false, reason: 'HITL_APPROVAL_REQUIRED' };
      }
      if (!verifyHmacHex(this.hitlKey, stripSig(hitl), hitl.sig)) {
        return { allow: false, reason: 'HITL_SIGNATURE_INVALID' };
      }
      if (hitl.rootPrincipal !== leaf.rootPrincipal) {
        return { allow: false, reason: 'HITL_PRINCIPAL_MISMATCH' };
      }
      if (hitl.paramsHash !== expectedParamsHash) {
        return { allow: false, reason: 'HITL_PARAMS_MISMATCH' };
      }
      if (nowMs > hitl.expiresAt) {
        return { allow: false, reason: 'HITL_APPROVAL_EXPIRED' };
      }
      if (registry.has(hitl.nonce)) {
        return { allow: false, reason: 'HITL_NONCE_REPLAY' };
      }
    }

    // 7. Enforce single-use envelope nonce anti-replay
    if (registry.has(leaf.nonce)) {
      return { allow: false, reason: 'NONCE_REPLAY_DETECTED' };
    }

    // Commit consumed nonces only after all checks pass
    registry.consume(leaf.nonce, leaf.expiresAt);
    if (executionRequest.hitlApproval?.nonce) {
      registry.consume(executionRequest.hitlApproval.nonce, executionRequest.hitlApproval.expiresAt);
    }

    return {
      allow: true,
      reason: 'VERIFIED_ATTENUATED_CAPABILITY',
      rootPrincipal: leaf.rootPrincipal,
      hopDepth: leaf.hopDepth,
    };
  }
}
