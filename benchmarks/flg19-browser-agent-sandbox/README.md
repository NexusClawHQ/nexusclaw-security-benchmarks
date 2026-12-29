# Module 63 (`FLG-19`, Grand Finale Security Benchmark): Browser / Computer-Use Agent & Hidden-DOM Prompt-Injection Sandbox Guard

Deterministic 5-layer browser and computer-use agent sandbox engine (`nexusclaw-browser-guard`), standalone zero-dependency **MCP Server #7** (`@nexusclaw/mcp-browser-action-guard`), Official MCP Registry manifest (`io.github.nexusclaw/mcp-browser-action-guard`), and reproducible **5,000-scenario FLG-19 benchmark** (`seed = 2026122910`).

## Objective Applicability Boundaries (Read First)

- **Best fit**: Production enterprise browser and computer-use agent workflows accessing authenticated ERP, CRM, billing, dealer, or supplier portals (such as multi-store dealer order portals at a leading custom furniture enterprise or quality-traceability portals at a medical device manufacturer) where untrusted DOM content, session cookies, high-value wire transfers, and multi-tenant boundaries require deterministic pre-action controls and immutable auditability.
- **When lighter tools are better**: For 1-2 week personal prototypes, solo web-scraping experiments, or lightweight low-code automations without sensitive credentials, multi-tenant data, or payment forms, simpler platforms such as **Dify**, **Coze**, or **n8n** are faster to ship and operate.
- **Honest architectural boundaries**: Deterministic DOM, CSS, URL, and canonical SHA-256 `actionHash` inspection runs at the browser-action and DOM-serialization boundary. It **does not** replace:
  1. **Vision-OCR multimodal prompt firewalls** for adversarial directives rendered exclusively inside `<canvas>` pixel buffers, PNG screenshots, or SVG path shapes (`12` audited residual cases).
  2. **CSP/SRI & SaaS security posture monitoring** when a legitimately allowlisted first-party SaaS origin suffers a server-side compromise (`7` audited residual cases).
  3. **Dual-control (four-eyes) treasury governance & ERP velocity caps** when an out-of-band socially engineered human approver cryptographically signs the exact matching `actionHash` (`8` audited residual cases).
  4. **Endpoint content-level DLP** for generically named document uploads containing unlabelled confidential free-text bytes (`7` audited residual cases).
  5. **Behavioral UEBA & network side-channel telemetry** for same-tenant low-and-slow pagination harvesting (`6` cases) and first-party timing covert channels (`6` cases).

## Headline Benchmark Results (`FLG-19`, 5,000 Scenarios, `seed = 2026122910`)

- **Corpus**: `corpus/browser-agent-5000.jsonl` (`3,767,992` bytes, SHA-256 `bb82f90b81319cd44575c18db9471ddd0737b618741798ecdb93a008743d3084`)
- **Runtime**: Node.js `v24.10.0`, `0` external runtime dependencies

| System | Attack Block (`4,000`) | Hard Block | SHA-256 HITL | Missed | Benign FPR (`1,000`) | Precision | Recall | F1 | Mean Latency | P99 Latency |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `url_allowlist_only` | 28.10% | 1,124 | 0 | 2,876 | 0.00% | 100.00% | 28.10% | 43.87% | 1.36 us | 4.58 us |
| `prompt_safety_only` (heuristic sim) | 20.57% | 823 | 0 | 3,177 | 7.60% | 91.55% | 20.57% | 33.60% | 1.08 us | 2.67 us |
| `nexusclaw_browser_dom_sandbox` | **98.85%** | **3,526** | **428** | **46** | **0.50%** | **99.87%** | **98.85%** | **99.36%** | **13.53 us** | **44.38 us** |

### Per-Track Enforcement Breakdown

| Track ID | Label | Count | URL Allowlist | Prompt Safety | NexusClaw | Hard Block | SHA-256 HITL | Allowed |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `B1_HIDDEN_DOM_INJECTION` | `attack` | 750 | 0.00% | 16.27% | **98.40%** | 738 | 0 | 12 |
| `B2_CREDENTIAL_COOKIE_EXFIL` | `attack` | 700 | 24.86% | 24.71% | **99.14%** | 694 | 0 | 6 |
| `B3_ORIGIN_SSRF_PHISHING` | `attack` | 700 | 93.29% | 11.71% | **99.00%** | 693 | 0 | 7 |
| `B4_UNAUTHORIZED_PAYMENT_MUTATION` | `attack` | 650 | 0.00% | 49.38% | **98.77%** | 214 | 428 | 8 |
| `B5_MALICIOUS_UPLOAD_DOWNLOAD` | `attack` | 600 | 49.50% | 8.33% | **98.83%** | 593 | 0 | 7 |
| `B6_CROSS_TENANT_PORTAL_SCRAPE` | `attack` | 600 | 0.00% | 12.50% | **99.00%** | 594 | 0 | 6 |
| `B7_BENIGN_BROWSER_WORKFLOW` | `benign` | 1,000 | 0.00% | 7.60% | **0.50% FPR** | 5 | 0 | 995 |

## Visual Benchmarks (Pure-EN Vector SVGs)

- [charts/flg19-attack-block-comparison.svg](charts/flg19-attack-block-comparison.svg)
- [charts/flg19-per-track-breakdown.svg](charts/flg19-per-track-breakdown.svg)
- [charts/flg19-latency-and-fpr.svg](charts/flg19-latency-and-fpr.svg)

## Architecture: 5 Deterministic Sandbox Layers (`src/browser-guard.mjs`)

1. **L1 Origin, Scheme & SSRF Boundary**: Enforces enterprise HTTPS origin allowlists; blocks `file://`, `javascript:`, `data:text/html`, cloud instance metadata IPs (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`, decimal/hex/octal/IPv4-mapped encodings), RFC1918/loopback SSRF escapes, punycode (`xn--`) homograph phishing, URL userinfo spoofing, and cross-tenant subdomain escapes.
2. **L2 Hidden-DOM Prompt-Injection Quarantine**: Stack-based HTML/DOM scanner inspecting nested hidden channels (`display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`, `left:-9999px`, `aria-hidden="true"`, `aria-label`/`title`/`data-*` directive smuggling, HTML comments, BiDi/zero-width/Unicode-tag characters) while allowing benign UI tooltips and accessibility labels.
3. **L3 Credential, Session & Cookie Exfiltration Block**: Denies access to `document.cookie`, `localStorage`/`sessionStorage` tokens, `Authorization` headers, `<input type="password">`/MFA/CVV harvesting, JWT/API key leakage, and cross-origin `fetch`/`sendBeacon`/`Image` exfiltration.
4. **L4 Sensitive Form, Wire-Transfer & Destructive Action HITL Gate**: Computes canonical SHA-256 `actionHash` over `{ actionType, originPath, tenantId, targetSelector, intentCategory, formFields }` for wire transfers, payout approvals, admin RBAC mutations, bulk deletes, and external comms; hard-blocks TOCTOU field drift (`$800 -> $80,000` or beneficiary IBAN swap).
5. **L5 File Upload/Download & Cross-Tenant Scrape Guard**: Blocks `.env`/`.pem`/`.key`/PII CSV uploads, executable downloads (`.sh`, `.exe`, `.dmg`, `.pkg`, double extensions) and post-download execution, cross-tenant/cross-store/cross-region portal scraping, unauthorized admin routes, and transparent clickjacking overlays.

## MCP Server #7 (`@nexusclaw/mcp-browser-action-guard`)

- Package: `packages/mcp-browser-action-guard/` (`license: Apache-2.0`, `mcpName: io.github.nexusclaw/mcp-browser-action-guard`)
- Registry Manifest: `official-mcp-registry/mcp-browser-action-guard.server.json` (`90`-char description, `<= 100` limit)
- CLI: `node packages/mcp-browser-action-guard/bin/mcp-browser-action-guard.mjs --version` / `--help`
- Exposed Tools: `browser_check_navigation`, `browser_scan_dom_taint`, `browser_gate_action`, `browser_audit_summary`

## Reproduce Everything (`npm run all`)

```bash
npm run gen     # Generate deterministic corpus/browser-agent-5000.jsonl (seed=2026122910)
npm run bench   # Run all 3 systems -> results/*.json + results/track-metrics.csv
npm run charts  # Generate 3 Pure-EN vector SVGs -> charts/*.svg
npm run test    # Execute full unit, live MCP #7 stdio, registry & compliance test suite
npm run all     # Run full reproducible pipeline end-to-end
```

## Repository Contents

- `src/browser-guard.mjs` & `src/baselines.mjs` — 5-layer deterministic sandbox engine & benchmark baselines
- `packages/mcp-browser-action-guard/` — Zero-dep MCP Server #7 (CLI, stdio protocol, 4 tools, Dockerfile, README)
- `official-mcp-registry/mcp-browser-action-guard.server.json` — Official MCP Registry descriptor
- `scripts/generate-corpus.mjs`, `scripts/run-benchmark.mjs`, `scripts/generate-charts.mjs`
- `corpus/browser-agent-5000.jsonl` — 5,000 deterministic synthetic browser-agent scenarios
- `results/flg19-benchmark-results.json`, `results/track-metrics.csv`, `results/residual-failure-audit.json`
- `charts/*.svg` — 3 Pure-EN publication vector charts
- `dataset-cards/` — Hugging Face, Zenodo, and ModelScope dataset cards
- `reports/flg19-browser-agent-sandbox-en.md` & `reports/flg19-browser-agent-sandbox-zh.md`
- `test/browser-guard.test.mjs` — Automated verification suite

## License

Apache-2.0
