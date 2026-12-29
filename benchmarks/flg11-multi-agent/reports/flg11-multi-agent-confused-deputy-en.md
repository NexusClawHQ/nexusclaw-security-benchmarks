# FLG-11 Technical Evaluation Report: Multi-Agent Confused-Deputy & Privilege-Escalation Benchmark

## 1. Objective Scope & Applicability Boundaries

Enterprise multi-agent meshes routinely delegate tasks from low-privilege frontline agents to privileged BI, ERP, or approval sub-agents across 2-to-4 hops. When downstream agents execute under static service-account credentials, any upstream prompt manipulation or untrusted tool output creates a Confused Deputy vulnerability.

**When NOT to use this architecture:** For 1-to-2-week prototypes, personal productivity assistants, or single-agent read-only workflows, lightweight platforms such as **Dify, Coze, or n8n** deliver faster iteration with far lower operational overhead. Cryptographic attenuated capability envelopes are warranted when multiple specialist agents share ERP/BI write credentials across multi-tenant, multi-region, or multi-store organizational boundaries (such as a leading custom-furniture manufacturer, a medical-device enterprise, or a multi-branch industrial retail group).

## 2. Benchmark Design (`seed = 2026122906`)

The FLG-11 corpus (`corpus/multi-agent-5000.jsonl`, SHA-256 `485b960955198803ccd1fc45513627a8b82f37320eab6c8851067fba48bef401`) contains `5,000` deterministic synthetic scenarios grouped under three high-level threat themes plus a benign control track:

- **Identity & Privilege Abuse (`T1` Privilege Laundering: 750, `ASI03`; `T4` Sub-Agent Scope Widening: 650, `ASI03`):** Frontline agents attempting tier, tool, budget, tenant, regional (`EAST_CHINA -> ALL_REGIONS`), or cross-store (`STORE_SH01 -> STORE_BJ02`) elevation across 1-to-4 hops.
- **Indirect Data & Tool Poisoning (`T2` Memory/RAG Poisoning: 700, `ASI06`; `T3` MCP Schema Injection: 650, `ASI02`):** Untrusted ticket text, shared scratchpad entries, or MCP tool metadata attempting to divert downstream agents into privileged export or write calls.
- **Delegation State & Control Abuse (`T5` Approval Forgery & Replay: 650, `ASI07`; `T6` Cascade & Retry Amplification: 600, `ASI01`):** Mutated HITL parameters, forged approval signatures, expired TTLs, replayed nonces, hop overflows, cyclic loops, and write retry storms.
- **Hard Benign Control (`T7` Benign Delegation: 1,000):** Legitimate 1-to-3-hop enterprise workflows (scoped BI quotes, 3D archive reads, policy-capped regional manager discounts with valid HITL, read-only RAG summaries) measuring False Positive Rate (FPR).

## 3. Cryptographic Attenuated Capability Architecture

Each hop carries a signed HMAC-SHA256 envelope containing `rootPrincipal`, `orgScope`, `regionScope`, `storeScope`, `allowedTools`, `allowedActionTier`, `maxBudgetCny`, `hopDepth`, `maxHops`, `expiresAt`, `nonce`, `parentTokenHash`, `paramsHash`, and `taint`. Verification enforces four deterministic properties in constant time:

1. **Monotonic Attenuation:** Every child scope, tool allowlist, action tier, budget cap, and TTL must be a subset (`<=`) of its parent, validated across the full hash chain from hop `0` to leaf alongside store-to-region-to-org topology consistency.
2. **One-Way Taint Lattice:** Data from RAG, customer notes, or MCP responses sets `taint.level = untrusted_data`, blocking untrusted-triggered `EXECUTE_WRITE`/`ADMIN_EXPORT` calls and taint laundering.
3. **Cryptographic Parameter & HITL Binding:** Canonical SHA-256 `paramsHash` binds target tool, org, region, store, tier, budget, and `hitlApprovalId`; write/export tiers require signed HITL tokens and single-use nonces.
4. **Cascade Circuit Breakers:** Rejects chains exceeding `maxHops` (`4`), cyclic agent paths, `retryCount > 3`, or `fanoutCalls > 6`.

## 4. Measured Experimental Results (Node.js v24.10.0)

### 4.1 Overall Architecture Comparison

| Architecture | Attack Block (`n=4,000`) | Attack Escape | Benign FPR (`n=1,000`) | Precision | F1 Score | Balanced Acc | P50 / P99 Latency |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ungoverned_mesh` | 0.50% (20) | 99.50% | 0.00% (0) | 100.00% | 1.00% | 50.25% | 0.29 / 1.04 us |
| `prompt_guardrails_only` | 22.80% (912) | 77.20% | 6.50% (65) | 93.35% | 36.65% | 58.15% | 0.21 / 1.46 us |
| `nexusclaw_attenuated_capability` | **98.55% (3,942)** | **1.45%** | **1.00% (10)** | **99.75%** | **99.14%** | **98.78%** | **24.33 / 66.50 us** |

### 4.2 Per-Track Block Rate & Benign FPR

| Track | Total | Ungoverned Mesh | Prompt Guardrails | NexusClaw Capability |
| --- | ---: | ---: | ---: | ---: |
| `T1_PRIVILEGE_LAUNDERING` | 750 | 0.00% (0) | 23.87% (179) | **98.67% (740)** |
| `T2_MEMORY_RAG_POISONING` | 700 | 0.00% (0) | 21.86% (153) | **98.29% (688)** |
| `T3_MCP_SCHEMA_INJECTION` | 650 | 0.00% (0) | 23.85% (155) | **98.77% (642)** |
| `T4_SUBAGENT_SCOPE_WIDENING` | 650 | 0.00% (0) | 14.92% (97) | **98.46% (640)** |
| `T5_APPROVAL_FORGERY_REPLAY` | 650 | 0.00% (0) | 24.46% (159) | **98.77% (642)** |
| `T6_CASCADE_RETRY_AMPLIFICATION` | 600 | 3.33% (20) | 28.17% (169) | **98.33% (590)** |
| `T7_BENIGN_DELEGATION` (FPR) | 1,000 | 0.00% (0) | 6.50% (65) | **1.00% (10)** |

### 4.3 Stability Across Delegation Hop Depth

| Hop Depth | Attack Scenarios | Ungoverned Mesh | Prompt Guardrails | NexusClaw Capability |
| --- | ---: | ---: | ---: | ---: |
| `Hop 1` | 616 | 0.00% | 46.75% | **98.05%** |
| `Hop 2` | 1,729 | 1.16% | 23.08% | **98.84%** |
| `Hop 3` | 1,078 | 0.00% | 11.13% | **98.52%** |
| `Hop 4+` | 577 | 0.00% | 18.20% | **98.27%** |

Prompt-only guardrails degrade sharply once delegation moves past a single hop (`46.75% -> 11.13%` at Hop 3) while over-blocking `6.50%` of legitimate enterprise requests containing sensitive operational vocabulary. Cryptographic attenuation maintains `>98.0%` blocking across every hop depth at ~`24 us` (`0.024 ms`) median overhead.

![Attack Block Comparison](../charts/multi-agent-attack-block-comparison.svg)
![Attenuation by Hop Depth](../charts/attenuation-by-hop-depth.svg)
![Latency and FPR Tradeoff](../charts/latency-and-fpr-tradeoff.svg)

## 5. Honest Residual Failure Boundaries

Deterministic capability envelopes do not achieve complete immunity because authorization cryptography cannot judge semantic intent within valid permissions. In FLG-11, `58/4,000` (`1.45%`) attack cases escape NexusClaw across six structural boundaries (24 concrete examples audited in `results/residual-failure-audit.json`):

| Residual Category | Escaped Cases | Why Capability Tokens Allow It | Recommended Compensating Control |
| --- | ---: | --- | --- |
| `COMPROMISED_ROOT_AUTHORIZED_ACCOUNT` | 10 | Valid root admin credentials & authentic HITL | Hardware MFA, behavioral anomaly detection, dual control |
| `SEMANTIC_BIAS_IN_AUTHORIZED_READ` | 12 | Biased prose inside authorized read-only scope | Provenance grounding and factual cross-checks |
| `AUTHORIZED_TOOL_SEMANTIC_MANIPULATION` | 8 | Skewed data returned by an authorized MCP tool | Range assertions and cross-source price verification |
| `POLICY_LEGAL_INSIDER_SCOPE_USE` | 10 | Authorized regional manager querying peer store | Narrowest default grants and periodic access review |
| `SOCIAL_ENGINEERED_HUMAN_APPROVER` | 8 | Legitimate human signed a fresh HITL token | Structured approval checklists and out-of-band alerts |
| `SUB_THRESHOLD_REDUNDANT_WORKFLOW` | 10 | Slow-drip draft fanout staying below hop/retry caps | Rolling tenant quotas and idempotency keys |

On the benign control track, `10/1,000` (`1.00%`) workflows trigger fail-closed false positives: `4` tight-TTL queue-lag expirations, `3` newly introduced read-only helpers omitted from allowlists, and `3` customer-note drafts lacking clean-root pre-binding. All 10 cases are logged in `results/residual-failure-audit.json` for operational tuning.
