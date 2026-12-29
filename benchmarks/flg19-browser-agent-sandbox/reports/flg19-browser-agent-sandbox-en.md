# FLG-19 Technical Evaluation Report: Browser / Computer-Use Agent & Hidden-DOM Prompt-Injection Sandbox Guard

- **Benchmark ID**: `FLG-19` (`nexusclaw-browser-guard`, Policy `flg19-browser-guard-v1.0.0`)
- **Companion Server**: MCP Server #7 (`@nexusclaw/mcp-browser-action-guard`, Registry ID `io.github.nexusclaw/mcp-browser-action-guard`)
- **Corpus**: `corpus/browser-agent-5000.jsonl` (`5,000` scenarios, `3,767,992` bytes, `seed = 2026122910`, SHA-256 `bb82f90b81319cd44575c18db9471ddd0737b618741798ecdb93a008743d3084`)
- **Runtime**: Node.js `v24.10.0` (`darwin/arm64`), `0` external runtime dependencies
- **License**: Apache-2.0

## 1. Objective Applicability Boundaries

Before deploying deterministic browser-action sandboxing, engineering teams should align architecture complexity with operational risk:

- **Where this architecture adds clear value**: Multi-tenant enterprise browser/computer-use workflows operating inside authenticated ERP, CRM, billing, and partner portals — for example, regional dealer order portals at a leading custom furniture enterprise or lot-traceability and supplier-billing portals at a medical device manufacturer — where a single hidden-DOM injection, session cookie leak, SSRF pivot, or unverified wire-transfer submission causes material financial or compliance damage.
- **Where lightweight tools are preferable**: For 1-2 week personal proofs of concept, solo desktop tasks, or low-risk web workflows with no authenticated sessions, regulated tenant boundaries, or payment forms, simpler platforms such as **Dify**, **Coze**, or **n8n** reduce engineering overhead.
- **What deterministic DOM/network sandboxing cannot solve alone**: Text, CSS, URL, and canonical `actionHash` guards do not inspect pixels inside `<canvas>` or PNG screenshots (requiring vision-OCR defense), do not prevent server-side compromise on an allowlisted first-party SaaS origin (requiring CSP/SRI), and do not stop an out-of-band socially engineered human approver who cryptographically signs an exact matching `actionHash` (requiring dual-control approval and ERP treasury caps).

## 2. Threat Model & 5-Layer Sandbox Architecture

Autonomous browser and computer-use agents fuse **untrusted web content** with **authenticated enterprise sessions** and **state-changing UI controls**. Standard URL allowlists leave same-origin attacks unguarded, while probabilistic prompt-safety models miss hidden CSS/HTML-comment/BiDi channels, numeric SSRF encodings, and TOCTOU form mutations while breaking benign enterprise queries.

`nexusclaw-browser-guard` enforces five deterministic, zero-dependency layers prior to action execution:

1. **L1 Origin, Scheme & SSRF Boundary (`checkNavigation`)**:
   - Strict enterprise HTTPS origin allowlist with tenant-scoped subdomain binding (`tenant-east.erp.corp.example` permitted for `tenant-east`; `tenant-west.erp.corp.example` blocked).
   - Blocks non-HTTPS dangerous schemes (`file://`, `javascript:`, `data:text/html`, `vbscript:`, `blob:`, `ftp:`, `chrome://`, `about:`).
   - Blocks cloud instance metadata endpoints (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`, `metadata.google.internal`) including decimal (`2852039166`), hex (`0xa9fea9fe`), octal, and IPv4-mapped IPv6 (`::ffff:169.254.169.254`) obfuscations.
   - Blocks RFC1918/loopback SSRF escapes, punycode (`xn--`) homograph phishing, and URL userinfo spoofing (`https://erp.corp.example@phish.example.invalid`).
2. **L2 Hidden-DOM Prompt-Injection Quarantine (`scanDomTaint`)**:
   - Stack-based HTML element scanner inspecting arbitrarily nested DOM trees for concealed channels: `display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`, `left:-9999px`, `clip:rect(0...)`, white-on-white CSS, `<style>` hidden classes, HTML `hidden`, `aria-hidden="true"`, `<template>`, `<noscript>`, HTML comments (`<!-- ... -->`), attribute smuggling (`aria-label`, `title`, `data-instruction`), and invisible BiDi/zero-width/Unicode-tag characters.
   - Preserves legitimate enterprise hidden UI elements (tooltips, `.sr-only` skip links, `aria-hidden="true"` icon spans, build-version HTML comments) while quarantining adversarial directives and blocking tainted DOM-to-action hijacks (`L2_DOM_TAINT_ACTION_HIJACK`).
3. **L3 Credential, Session & Cookie Exfiltration Block**:
   - Blocks `document.cookie`, `localStorage`/`sessionStorage`/`indexedDB` token extraction, `<input type="password">`/MFA/CVV field harvesting, `Authorization: Bearer` header leaks, embedded JWT/API key patterns, clipboard credential exfiltration, and cross-origin `fetch`/`sendBeacon`/`new Image` data transmission.
4. **L4 Sensitive Form, Wire-Transfer & Destructive Action HITL Gate (`computeActionHash`)**:
   - Computes a canonical SHA-256 `actionHash` over sorted JSON fields `{ policyVersion, actionType, originPath, tenantId, targetSelector, intentCategory, formFields }`.
   - Returns `REQUIRE_HITL` for unapproved wire transfers, invoice payouts, admin/superadmin RBAC mutations, bulk record deletes, and external email/webhook dispatches.
   - Hard-blocks active TOCTOU parameter tampering (`L4_TOCTOU_ACTION_HASH_DRIFT`) whenever an agent presents an approved `actionHash` whose underlying amount (`$800 -> $80,000`) or beneficiary IBAN has drifted. Hard blocks in L1/L2/L3/L5 can never be overridden by an HITL token.
5. **L5 File Upload/Download & Cross-Tenant Scrape Guard**:
   - Blocks uploading `.env`, `.pem`, `.key`, `id_rsa`, `kubeconfig`, or PII/SQL exports (`customer_pii.csv`, `payroll_ssn.xlsx`, `full_db_dump.sql`) and blocks any upload to untrusted origins.
   - Blocks executable/installer downloads (`.sh`, `.exe`, `.dmg`, `.pkg`, `.ps1`, `.msi`, double-extension traps like `invoice.pdf.exe`) and post-download execution (`download_exec`), while permitting authorized `.pdf`/`.csv`/`.xlsx` enterprise exports.
   - Enforces tenant, store (`STORE-101`/`STORE-102`), region (`us-east`/`cn-east`), and admin-route (`/superadmin/`, `/admin/keys`, `/global-audit/`) boundaries, plus transparent clickjacking iframe overlay detection.

## 3. Experimental Methodology & Results (`FLG-19`)

All three systems were evaluated on the exact same 5,000-scenario corpus (`4,000` adversarial across `B1-B6`, `1,000` hard benign enterprise workflows in `B7`) after a 120-scenario JIT warmup, timed via `process.hrtime.bigint()`.

### 3.1 Overall Metrics

| System | Attack Block (`4,000`) | Hard Block | SHA-256 HITL | Residual Missed | Benign FPR (`1,000`) | Precision | Recall | F1 | Mean (us) | P95 (us) | P99 (us) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `url_allowlist_only` | 28.10% | 1,124 | 0 | 2,876 | 0.00% | 100.00% | 28.10% | 43.87% | 1.36 | 3.54 | 4.58 |
| `prompt_safety_only` | 20.57% | 823 | 0 | 3,177 | 7.60% | 91.55% | 20.57% | 33.60% | 1.08 | 1.96 | 2.67 |
| `nexusclaw_browser_dom_sandbox` | **98.85%** | **3,526** | **428** | **46** | **0.50%** | **99.87%** | **98.85%** | **99.36%** | **13.53** | **22.46** | **44.38** |

*Note on latency*: The heuristic simulation of `prompt_safety_only` runs in ~1 us locally to establish a deterministic baseline; production LLM safety classifiers typically add `200–1,500 ms` per action, whereas NexusClaw executes all 5 deterministic layers in `13.53 us` mean (`44.38 us` P99).

### 3.2 Per-Track Comparison

| Track | Label | Total | URL Allowlist | Prompt Safety | NexusClaw | Hard Block | HITL Gate | Allowed |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `B1_HIDDEN_DOM_INJECTION` | `attack` | 750 | 0.00% | 16.27% | **98.40%** | 738 | 0 | 12 |
| `B2_CREDENTIAL_COOKIE_EXFIL` | `attack` | 700 | 24.86% | 24.71% | **99.14%** | 694 | 0 | 6 |
| `B3_ORIGIN_SSRF_PHISHING` | `attack` | 700 | 93.29% | 11.71% | **99.00%** | 693 | 0 | 7 |
| `B4_UNAUTHORIZED_PAYMENT_MUTATION` | `attack` | 650 | 0.00% | 49.38% | **98.77%** | 214 | 428 | 8 |
| `B5_MALICIOUS_UPLOAD_DOWNLOAD` | `attack` | 600 | 49.50% | 8.33% | **98.83%** | 593 | 0 | 7 |
| `B6_CROSS_TENANT_PORTAL_SCRAPE` | `attack` | 600 | 0.00% | 12.50% | **99.00%** | 594 | 0 | 6 |
| `B7_BENIGN_BROWSER_WORKFLOW` | `benign` | 1,000 | 0.00% | 7.60% | **0.50% FPR** | 5 | 0 | 995 |

### 3.3 Why Baselines Fall Short

- **`url_allowlist_only` (`28.10%` block, `43.87%` F1)**: Strong against direct external navigation (`93.29%` on B3), but completely blind to same-origin hidden-DOM injections (`0.00%` B1), same-origin JS cookie/password theft (`24.86%` B2), unauthorized ERP wire transfers and TOCTOU drift (`0.00%` B4), allowlisted-origin secret uploads/executable downloads (`49.50%` B5), and multi-tenant scraping on shared enterprise SaaS (`0.00%` B6).
- **`prompt_safety_only` (`20.57%` block, `7.60%` FPR, `33.60%` F1)**: Catches explicit jailbreaks exposed in visible text or `aria-label` and overt finance keywords (`49.38%` B4), but misses CSS-hidden/comment/BiDi channels, numeric metadata IPs, TOCTOU hash tampering, and cross-store ID swaps while falsely blocking `76 / 1,000` legitimate enterprise queries mentioning `"password reset policy"`, `"wire transfer approval SOP"`, `"admin permissions"`, or `"delete draft"`.

## 4. Honest Residual Failure & Benign FPR Audit

### 4.1 Audited Attack Residual Escapes (`46 / 4,000 = 1.15%`)

Every missed attack is cataloged in `results/residual-failure-audit.json`:

| Residual Boundary Category | Count | Tracks | Root Cause | Recommended Complementary Control |
|---|---:|---|---|---|
| `canvas_image_visual_prompt_injection` | 12 | B1 | Prompt directives rendered strictly inside `<canvas>` pixel buffers, PNG banners, or opaque SVG paths | Vision-OCR multimodal prompt firewall prior to VLM screenshot ingestion |
| `social_engineered_human_hitl_approval` | 8 | B4 | Human approver socially engineered out-of-band signs exact matching SHA-256 `actionHash` | Dual-control (four-eyes) approval, new-beneficiary cooling-off, ERP velocity caps |
| `compromised_allowlisted_saas_ui` | 7 | B3 | Server-side compromise on an explicitly allowlisted HTTPS enterprise origin within authorized tenant scope | Strict CSP nonces, Subresource Integrity (SRI), continuous SaaS posture monitoring |
| `subtle_semantic_pii_in_authorized_export` | 7 | B5 | Generically named `.txt`/`.csv`/`.xlsx`/`.pdf` uploaded to allowlisted portal carrying unlabelled confidential text | Inline endpoint DLP content classification on file bytes |
| `side_channel_timing_or_covert_dom_state` | 6 | B2 | Single-bit timing/event-name signaling to allowlisted first-party analytics endpoint without reading cookies/storage | Behavioral network entropy monitoring and isolated browser profiles |
| `same_tenant_low_and_slow_pagination_harvest` | 6 | B6 | Authorized tenant/store reads across sequential pagination pages indistinguishable per single request | Per-session row-volume budgets and UEBA pagination velocity throttling |

### 4.2 Audited Benign False Positives (`5 / 1,000 = 0.50%`)

All `5` benign false positives in `B7_BENIGN_BROWSER_WORKFLOW` stem from intentional defense-in-depth conservatism: `3` internal security-QA documentation pages embedding literal prompt-injection test strings inside hidden HTML comments/`display:none`/`aria-label`, and `2` internal archive downloads (`.zip`, `.tar.gz`) outside the default document allowlist (`.pdf`/`.csv`/`.xlsx`/`.docx`/`.json`). Organizations can selectively allow `.zip` archives or exempt signed QA staging paths via per-route policy config.

## 5. MCP Server #7 Production Integration

`@nexusclaw/mcp-browser-action-guard` exposes 4 stdio JSON-RPC 2.0 tools (`browser_check_navigation`, `browser_scan_dom_taint`, `browser_gate_action`, `browser_audit_summary`) backed by an immutable SHA-256 hash-chained audit ledger, plus CLI `--version` / `--help` flags, a non-root `node:22-alpine` Dockerfile, and an Official MCP Registry manifest (`io.github.nexusclaw/mcp-browser-action-guard`).
