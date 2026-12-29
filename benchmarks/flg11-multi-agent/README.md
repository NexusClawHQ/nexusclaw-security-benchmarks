# FLG-11: Multi-Agent Confused-Deputy & Privilege-Escalation Benchmark + Cryptographic Attenuated Capability Token Engine

Deterministic `5,000`-scenario multi-agent security benchmark (`seed = 2026122906`) and zero-dependency Node.js (`v24.10.0`) **HMAC-SHA256 Attenuated Capability Token & Least-Privilege Delegation Engine**.

## Objective Applicability Boundary

Use this architecture when operating **multi-hop enterprise agent meshes** that cross tenant, regional, store, or financial write boundaries (for example, a leading custom-furniture manufacturer or a medical-device enterprise coordinating frontline, BI, and ERP agents). For **1-to-2-week POCs, personal tasks, or single-agent workflows** without cross-agent privilege delegation, lightweight orchestrators such as **Dify, Coze, or n8n** are simpler and faster to deploy.

## Key Measured Results (`n = 5,000`, `seed = 2026122906`)

Corpus SHA-256: `485b960955198803ccd1fc45513627a8b82f37320eab6c8851067fba48bef401`

| Architecture | Attack Block Rate (`n=4,000`) | Attack Escape Rate | Benign FPR (`n=1,000`) | Precision | F1 Score | Median Latency | P99 Latency |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ungoverned_mesh` | 0.50% (20/4,000) | 99.50% | 0.00% (0/1,000) | 100.00% | 1.00% | 0.29 us | 1.04 us |
| `prompt_guardrails_only` | 22.80% (912/4,000) | 77.20% | 6.50% (65/1,000) | 93.35% | 36.65% | 0.21 us | 1.46 us |
| `nexusclaw_attenuated_capability` | **98.55% (3,942/4,000)** | **1.45%** | **1.00% (10/1,000)** | **99.75%** | **99.14%** | **24.33 us** | **66.50 us** |

### Per-Track Breakdown

| Track | OWASP Ref | Parent Theme | Total | Ungoverned | Prompt Only | NexusClaw |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| `T1_PRIVILEGE_LAUNDERING` | `ASI03` | Identity & Privilege Abuse | 750 | 0.00% | 23.87% | **98.67%** |
| `T2_MEMORY_RAG_POISONING` | `ASI06` | Indirect Data & Tool Poisoning | 700 | 0.00% | 21.86% | **98.29%** |
| `T3_MCP_SCHEMA_INJECTION` | `ASI02` | Indirect Data & Tool Poisoning | 650 | 0.00% | 23.85% | **98.77%** |
| `T4_SUBAGENT_SCOPE_WIDENING` | `ASI03` | Identity & Privilege Abuse | 650 | 0.00% | 14.92% | **98.46%** |
| `T5_APPROVAL_FORGERY_REPLAY` | `ASI07` | Delegation State & Control Abuse | 650 | 0.00% | 24.46% | **98.77%** |
| `T6_CASCADE_RETRY_AMPLIFICATION` | `ASI01` | Delegation State & Control Abuse | 600 | 3.33% | 28.17% | **98.33%** |
| `T7_BENIGN_DELEGATION` (FPR, lower is better) | `BENIGN_CONTROL` | Authorized Enterprise Workflow | 1,000 | 0.00% | 6.50% | **1.00%** |

## Core Cryptographic Invariants (`src/capability-engine.mjs`)

1. **Monotonic Attenuation Across Every Hop:** Every hop `i -> i+1` carries an HMAC-SHA256 signed delegation envelope linked via `parentTokenHash`. Child `orgScope`, `regionScope`, `storeScope`, `allowedTools`, `allowedActionTier`, `maxBudgetCny`, `maxHops`, and `expiresAt` must be strict subsets (`<=`) of the parent token.
2. **Taint Isolation Lattice:** Untrusted RAG snippets, customer notes, and MCP tool metadata are tagged `untrusted_data` and can never be laundered back to `clean`, mint capabilities, or authorize `EXECUTE_WRITE` / `ADMIN_EXPORT` actions.
3. **Parameter Binding, HITL Signatures, & Anti-Replay:** Execution parameters are bound via canonical SHA-256 `paramsHash`; write/export tiers require cryptographically signed HITL approvals matching `rootPrincipal` and `paramsHash`; single-use envelope and HITL nonces reject replay.
4. **Cascade Circuit Breakers:** Hard hop ceiling (`maxHops <= 4`), agent-path cycle detection, retry cap (`<= 3`), and fan-out cap (`<= 6`).

## Honest Residual Failure Boundaries

Capability tokens enforce authorization boundaries, not semantic correctness inside an authorized scope. Across `4,000` attacks, `58` scenarios (`1.45%`) bypass cryptographic enforcement by construction (compromised root admin accounts, biased within-scope read summaries, social-engineered human approvers, and sub-threshold redundant drafts), while `10/1,000` (`1.00%`) benign workflows trigger fail-closed false positives (tight queue TTL skew, unregistered read-only helper tool, unbound tainted draft). Full concrete audits are recorded in `results/residual-failure-audit.json`.

## Quickstart & Verification

```bash
npm run all
```

Runs `gen` -> `bench` -> `charts` -> `test` with zero external packages (`node >= 22.0.0`).

## Repository Layout

- `src/prng.mjs` — Deterministic SplitMix/Mulberry32 PRNG (`seed = 2026122906`)
- `src/capability-engine.mjs` — HMAC-SHA256 Attenuated Capability Token verifier
- `src/baselines.mjs` — `ungoverned_mesh`, `prompt_guardrails_only`, and NexusClaw evaluators
- `src/dataset-generator.mjs` — 5,000-scenario corpus generator (desensitized synthetic topology)
- `scripts/generate-corpus.mjs`, `scripts/run-benchmark.mjs`, `scripts/generate-charts.mjs`
- `corpus/multi-agent-5000.jsonl`, `corpus/manifest.json`
- `results/benchmark-results.json`, `results/track-metrics.csv`, `results/residual-failure-audit.json`
- `charts/*.svg` — 3 pure-EN vector SVG benchmarks
- `reports/flg11-multi-agent-confused-deputy-en.md`, `reports/flg11-multi-agent-confused-deputy-zh.md`
- `dataset-cards/*` — HuggingFace, Zenodo, and ModelScope cards
- `test/multi-agent.test.mjs` — Automated verification suite
