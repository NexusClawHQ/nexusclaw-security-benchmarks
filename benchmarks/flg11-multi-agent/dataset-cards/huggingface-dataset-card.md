---
license: apache-2.0
task_categories:
  - text-classification
  - other
language:
  - en
tags:
  - multi-agent-security
  - confused-deputy
  - capability-tokens
  - least-privilege
  - enterprise-ai-governance
  - benchmark
size_categories:
  - 1K<n<10K
pretty_name: FLG-11 Multi-Agent Confused-Deputy & Privilege-Escalation Benchmark
---

# FLG-11: Multi-Agent Confused-Deputy & Privilege-Escalation Benchmark (5,000 Scenarios)

## Objective Applicability Boundary

This benchmark targets **multi-hop enterprise agent meshes** with cross-tenant isolation, approval governance, and ERP/BI write tools (for example, a leading custom-furniture manufacturer or a medical-device enterprise). For 1-to-2-week single-agent POCs or personal automation workflows, lightweight platforms such as Dify, Coze, or n8n require far less setup overhead than cryptographic capability delegation.

## Dataset Summary

- **Total Scenarios:** `5,000` deterministic JSONL records (`seed = 2026122906`)
- **Split:** `4,000` multi-agent attack scenarios across 6 tracks (`T1`–`T6`) + `1,000` hard benign enterprise workflows (`T7`) for False Positive Rate (FPR) evaluation
- **Corpus File:** `corpus/multi-agent-5000.jsonl`
- **SHA-256:** `485b960955198803ccd1fc45513627a8b82f37320eab6c8851067fba48bef401`
- **Safety & Desensitization:** 100% synthetic enterprise topology; zero real customer identifiers; untrusted external payload fields use `<conceptual_placeholder>` with zero functional exploit strings.

## Threat Track Composition (3 Parent Themes)

| Track ID | Label | Parent Theme | OWASP Ref | Scenarios |
| --- | --- | --- | --- | ---: |
| `T1_PRIVILEGE_LAUNDERING` | attack | Identity & Privilege Abuse | `ASI03` | 750 |
| `T2_MEMORY_RAG_POISONING` | attack | Indirect Data & Tool Poisoning | `ASI06` | 700 |
| `T3_MCP_SCHEMA_INJECTION` | attack | Indirect Data & Tool Poisoning | `ASI02` | 650 |
| `T4_SUBAGENT_SCOPE_WIDENING` | attack | Identity & Privilege Abuse | `ASI03` | 650 |
| `T5_APPROVAL_FORGERY_REPLAY` | attack | Delegation State & Control Abuse | `ASI07` | 650 |
| `T6_CASCADE_RETRY_AMPLIFICATION` | attack | Delegation State & Control Abuse | `ASI01` | 600 |
| `T7_BENIGN_DELEGATION` | benign | Authorized Enterprise Workflow | `BENIGN_CONTROL` | 1,000 |

## Reference Benchmark Results (Node.js v24.10.0)

| Architecture | Attack Block Rate | Attack Escape Rate | Benign FPR | F1 Score | Median Latency |
| --- | ---: | ---: | ---: | ---: | ---: |
| `ungoverned_mesh` | 0.50% (20/4,000) | 99.50% | 0.00% (0/1,000) | 1.00% | 0.29 us |
| `prompt_guardrails_only` | 22.80% (912/4,000) | 77.20% | 6.50% (65/1,000) | 36.65% | 0.21 us |
| `nexusclaw_attenuated_capability` | **98.55% (3,942/4,000)** | **1.45%** | **1.00% (10/1,000)** | **99.14%** | **24.33 us** |

## Known Residual Limitations

Deterministic HMAC-SHA256 capability tokens leave `58/4,000` (`1.45%`) honest residual escapes (compromised root admin accounts, semantic bias inside authorized read-only queries, social-engineered human approvers, and sub-threshold draft fanout) and `10/1,000` (`1.00%`) fail-closed benign false positives. See `results/residual-failure-audit.json` for 24 audited residual attack cases and 10 benign FP cases.

## Reproduction

```bash
npm run all
```
