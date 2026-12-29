# Security Policy — nexusclaw-security-benchmarks

## Supported Versions

| Component | Supported Version | Status |
| --- | --- | --- |
| `benchmarks/flg04-v1-security` | `1.0.x` | Supported |
| `benchmarks/flg02-rsi-sandbox` | `1.0.x` | Supported |
| `benchmarks/flg11-multi-agent` | `1.0.x` | Supported |
| `benchmarks/flg13-rag-acl` | `1.0.x` | Supported |
| `benchmarks/sqlite-live-dw` | `1.0.x` | Supported |
| `benchmarks/flg15-multimodal-redaction` | `1.0.x` | Supported |
| `benchmarks/flg17-coding-agent-shell` | `1.0.x` | Supported |
| `benchmarks/flg18-finops-dow-breaker` | `1.0.x` | Supported |
| `benchmarks/flg19-browser-agent-sandbox` | `1.0.x` | Supported |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities (such as PII redaction escapes, SQL AST firewall bypasses, capability attenuation breaks, ACL leaks, or hash-chain collisions) in public GitHub issues.

Report them confidentially via one of the following channels:

1. **GitHub Security Advisories:** Use this repository's private "Report a vulnerability" workflow.
2. **Email:** Send a report to `security@nexusclaw.cn` with subject prefix `[SECURITY][nexusclaw-security-benchmarks]`.

### What to Include

- Affected component and exact release tag or commit SHA.
- Minimal reproducible synthetic test vector demonstrating the bypass (never submit real customer PII).
- Expected security invariant vs observed result.
- Output of local verification command (`bash scripts/run-all-benchmarks.sh`).

## Disclosure Timeline

- **Acknowledgment:** Within 2 business days.
- **Triage & Severity Classification:** Within 5 business days.
- **Patch & Permanent Regression Test:** Target 14 days for high/critical issues; confirmed bypasses are added as deterministic regression tests prior to public disclosure.

## Operational Security Boundaries

These open-source modules enforce deterministic application-layer governance invariants. In production enterprise environments, pair them with network egress controls, least-privilege database roles, KMS-backed key management, and durable WORM audit storage.
