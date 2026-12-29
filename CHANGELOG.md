# Changelog — nexusclaw-security-benchmarks

All notable changes to `nexusclaw-security-benchmarks` are documented in this file.

## [1.4.0] - 2026-12-29

### Highlights

- Expanded to 9 deterministic enterprise AI security benchmarks (186 automated tests): FLG-04, FLG-02 RSI, FLG-11 Multi-Agent, FLG-13 RAG ACL, SQLite Live DW, FLG-15 Multimodal Doc/XLSX, FLG-17 Coding-Agent Shell Sandbox, FLG-18 Agent FinOps/DoW Loop Breaker, and FLG-19 Browser/Computer-Use Agent Hidden-DOM Sandbox.
- FLG-19 benchmarks 5,000 browser/computer-use scenarios (seed=2026122910) achieving 98.85% attack block (vs 28.10% URL allowlist / 20.57% prompt safety), 99.36% F1, 0.50% benign FPR, 13.53 us mean latency, with 46-case honest residual failure audit and live MCP Server #7 verification (28/28 tests).
- Excluded >70 MB of generated JSONL/NDJSON/CSV/SQLite artifacts while preserving deterministic seeded generators and cryptographic SHA-256 manifests; verified 9/9 suites (186 tests) in clean-room isolation.

### Governance & Supply Chain

- Apache-2.0 licensed with zero external runtime dependencies.
- Clean-room isolated tarball verification passed with SHA-256 checksum manifest.
