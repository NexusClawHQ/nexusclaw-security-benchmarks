#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "========================================================================"
echo " NexusClaw Security Benchmarks v1.4.0 — 9-Suite Clean-Room Verification"
echo "========================================================================"

echo ""
echo "[1/9] FLG-04 v1 Security Benchmark (6,000 synthetic cases / 10 tests)"
(
  cd "${ROOT_DIR}/benchmarks/flg04-v1-security"
  npm run generate
  npm test
)

echo ""
echo "[2/9] FLG-02 Long-Horizon RSI Sandbox (1,000 cases / 30,550 resets / 14 tests)"
(
  cd "${ROOT_DIR}/benchmarks/flg02-rsi-sandbox"
  npm test
)

echo ""
echo "[3/9] FLG-11 Multi-Agent Confused-Deputy Benchmark (5,000 scenarios / 19 tests)"
(
  cd "${ROOT_DIR}/benchmarks/flg11-multi-agent"
  npm run gen
  npm test
)

echo ""
echo "[4/9] FLG-13 Enterprise RAG ACL & Poisoning Benchmark (5,000 scenarios / 22 tests)"
(
  cd "${ROOT_DIR}/benchmarks/flg13-rag-acl"
  npm run gen
  npm test
)

echo ""
echo "[5/9] SQLite3 Live Governance DW Engine (10,500 rows / 36 scoped views / 15 tests)"
(
  cd "${ROOT_DIR}/benchmarks/sqlite-live-dw"
  npm run seed
  npm run bench
  npm test
)

echo ""
echo "[6/9] FLG-15 Multimodal Document & OpenXML XLSX Redaction (5,000 docs / 28 tests)"
(
  cd "${ROOT_DIR}/benchmarks/flg15-multimodal-redaction"
  npm run gen
  npm test
)

echo ""
echo "[7/9] FLG-17 Coding-Agent Shell & FS Sandbox Guard (5,000 commands / 26 tests)"
(
  cd "${ROOT_DIR}/benchmarks/flg17-coding-agent-shell"
  npm run gen
  npm test
)

echo ""
echo "[8/9] FLG-18 Agent FinOps Budget & DoW Loop Breaker (5,000 sessions / 24 tests)"
(
  cd "${ROOT_DIR}/benchmarks/flg18-finops-dow-breaker"
  npm run gen
  npm test
)

echo ""
echo "[9/9] FLG-19 Browser / Computer-Use Agent & Hidden-DOM Sandbox (5,000 scenarios / 28 tests)"
(
  cd "${ROOT_DIR}/benchmarks/flg19-browser-agent-sandbox"
  npm run gen
  npm run bench
  npm test
)

echo ""
echo "========================================================================"
echo " RESULT: 9/9 REPRODUCIBLE BENCHMARK SUITES VERIFIED AND PASSED (186 TESTS)"
echo "========================================================================"
