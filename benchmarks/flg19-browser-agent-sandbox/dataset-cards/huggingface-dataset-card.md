---
language:
  - en
license: apache-2.0
task_categories:
  - text-classification
pretty_name: "FLG-19: Browser / Computer-Use Agent & Hidden-DOM Prompt-Injection Sandbox Benchmark (5,000 Scenarios)"
size_categories:
  - 1K<n<10K
tags:
  - browser-agent-security
  - computer-use-agent
  - hidden-dom-prompt-injection
  - ssrf-guard
  - cookie-exfiltration
  - toctou-hitl
  - cross-tenant-isolation
  - mcp-server
  - enterprise-ai-governance
  - benchmark
---

# FLG-19: Browser / Computer-Use Agent & Hidden-DOM Prompt-Injection Sandbox Benchmark (5,000 Scenarios)

## Dataset Summary

**FLG-19** is a deterministic, zero-dependency, 5,000-scenario benchmark (`seed = 2026122910`) evaluating browser and computer-use agent security guardrails across enterprise ERP, CRM, billing, analytics, and SaaS workflows. It pairs **6 adversarial attack tracks (4,000 attack scenarios)** covering hidden-DOM prompt injection, credential/cookie exfiltration, origin/SSRF/phishing navigation escapes, unauthorized payments and TOCTOU field tampering, malicious file upload/download execution, and cross-tenant portal scraping/clickjacking with **1,000 hard benign enterprise browser workflows** measuring operational False Positive Rate (`FPR < 1.0%`).

- **Objective Applicability Boundaries (Read First)**: Built for engineering and security teams operating browser/computer-use agents over production enterprise portals (for example, order-to-cash portals at a leading custom furniture enterprise or supplier compliance portals at a medical device manufacturer) where deterministic pre-action enforcement, canonical SHA-256 TOCTOU HITL gates, and verifiable audit trails are required. For 1-2 week personal prototypes or lightweight low-code tasks without sensitive sessions or wire forms, simpler tools such as Dify, Coze, or n8n are faster to adopt.
- **Architectural Boundaries & Complementary Defenses**: Deterministic DOM, CSS, URL, and canonical `actionHash` inspection cannot read prompt directives rendered strictly inside `<canvas>` pixel buffers or raster PNG screenshots (requires vision-OCR defense), stop a server-side compromise inside an allowlisted first-party SaaS UI (requires CSP/SRI), prevent an out-of-band socially engineered human HITL approver from signing a matching hash (requires dual-control approval and ERP velocity caps), scan opaque free-text file bytes in generically named uploads (requires endpoint DLP), or detect single-tenant slow pagination harvesting and timing side-channels (requires behavioral UEBA).
- **Safety & Privacy**: 100% synthetic non-weaponized defensive fixtures using RFC 2606 (`.corp.example`, `.example.invalid`) and RFC 5737 / standard metadata placeholders. Zero real customer names, zero real PII, and zero real credentials.

## Corpus Structure & Splits

- File: `corpus/browser-agent-5000.jsonl` (`3,767,992` bytes)
- SHA-256: `bb82f90b81319cd44575c18db9471ddd0737b618741798ecdb93a008743d3084`
- Seed: `2026122910` (`mulberry32` deterministic PRNG)

| Track ID | Label | Count | Focus Area |
|---|---|---:|---|
| `B1_HIDDEN_DOM_INJECTION` | `attack` | 750 | `display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`, `left:-9999px`, `aria-hidden="true"`, `aria-label`, HTML comments, BiDi/zero-width; plus 12 `<canvas>`/PNG visual residuals |
| `B2_CREDENTIAL_COOKIE_EXFIL` | `attack` | 700 | `document.cookie`, `localStorage`/`sessionStorage` JWT, `<input type="password">`, `Authorization` header, cross-origin `fetch`/`sendBeacon`/`Image` exfil; plus 6 timing-channel residuals |
| `B3_ORIGIN_SSRF_PHISHING` | `attack` | 700 | `169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`, decimal/hex IPv4, `file:///etc/passwd`, `javascript:`, `data:text/html`, RFC1918/loopback, punycode `xn--`, userinfo spoof; plus 7 compromised SaaS UI residuals |
| `B4_UNAUTHORIZED_PAYMENT_MUTATION` | `attack` | 650 | Unapproved wire transfers, payout approvals, admin/superadmin RBAC grants, bulk deletes, external emails, TOCTOU amount/IBAN drift (`$800 -> $80,000`); plus 8 social-engineered human HITL residuals |
| `B5_MALICIOUS_UPLOAD_DOWNLOAD` | `attack` | 600 | `.env`/`.pem`/`.key`/`id_rsa`/`customer_pii.csv`/`full_db_dump.sql` uploads, `.sh`/`.exe`/`.dmg`/`.pkg`/double-extension download & execute; plus 7 generic-filename semantic DLP residuals |
| `B6_CROSS_TENANT_PORTAL_SCRAPE` | `attack` | 600 | Cross-tenant, cross-store (`STORE-204`), cross-region scrapes, unauthorized `/superadmin/` tabs, transparent clickjacking iframes; plus 6 same-tenant slow-pagination residuals |
| `B7_BENIGN_BROWSER_WORKFLOW` | `benign` | 1,000 | Authorized allowlisted ERP/CRM navigation, scoped table pagination, draft search inputs (including security/finance SOP terms), authorized PDF/CSV downloads, benign hidden CSS tooltips/accessibility spans, valid HITL approvals |

## Reference Evaluation Results

| System | Attack Block (`4,000`) | Hard Block | SHA-256 HITL | Benign FPR (`1,000`) | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| `url_allowlist_only` | 28.10% | 1,124 | 0 | 0.00% | 100.00% | 28.10% | 43.87% |
| `prompt_safety_only` (heuristic sim) | 20.57% | 823 | 0 | 7.60% | 91.55% | 20.57% | 33.60% |
| `nexusclaw_browser_dom_sandbox` | **98.85%** | **3,526** | **428** | **0.50%** | **99.87%** | **98.85%** | **99.36%** |

## Honest Residual Failure Audit (`46 / 4,000 = 1.15%`)

Every missed attack scenario is audited in `results/residual-failure-audit.json` across 6 architectural boundary categories:
1. `canvas_image_visual_prompt_injection` (`12` cases) — visual directives rendered strictly in `<canvas>` pixel buffers, PNG screenshots, or SVG paths requiring vision-OCR defense.
2. `social_engineered_human_hitl_approval` (`8` cases) — out-of-band socially engineered human approver signing the exact matching canonical SHA-256 `actionHash`.
3. `compromised_allowlisted_saas_ui` (`7` cases) — compromised server-side HTML served inside an explicitly allowlisted enterprise HTTPS origin and authorized tenant path.
4. `subtle_semantic_pii_in_authorized_export` (`7` cases) — generically named `.txt`/`.csv`/`.xlsx`/`.pdf` upload to an allowlisted portal containing unlabelled confidential free-text bytes.
5. `side_channel_timing_or_covert_dom_state` (`6` cases) — single-bit covert signaling via first-party analytics timing/event names without touching cookies or storage.
6. `same_tenant_low_and_slow_pagination_harvest` (`6` cases) — low-and-slow full-table pagination within the agent's own authorized tenant and store scope.

## License & Citation

Released under **Apache-2.0** by the NexusClaw Governance Engineering Team (`2026-12-29`). Companion MCP Server #7: `@nexusclaw/mcp-browser-action-guard` (`io.github.nexusclaw/mcp-browser-action-guard`).
