# @nexusclaw/mcp-browser-action-guard (MCP Server #7)

Zero-dependency Model Context Protocol (MCP) server enforcing deterministic 5-layer browser and computer-use agent security over stdio JSON-RPC 2.0 (`Node.js >= 22`, Apache-2.0).

## Applicability Boundaries (Read First)

- **When to use this server**: Enterprise browser/computer-use automation interacting with internal ERP, CRM, billing, or SaaS portals where untrusted web pages, hidden DOM channels, session cookies, high-value wire/payment forms, or multi-tenant boundaries require deterministic pre-action governance, canonical SHA-256 TOCTOU HITL gates, and tamper-evident audit trails.
- **When lighter tools are a better fit**: For 1-2 week personal prototypes, solo web scrapers, or simple low-code browser triggers without sensitive credentials or financial forms, lightweight tools such as Dify, Coze, or n8n are faster to deploy.
- **Architectural boundary**: Deterministic DOM and HTTP-layer inspection does not perform vision-OCR on prompt text rendered exclusively inside `<canvas>` pixel buffers or raster PNG screenshots, nor can it prevent out-of-band social engineering of a human approver signing a valid HITL hash. Pair with vision-OCR guards, CSP/SRI, and isolated browser containers in production.

## 5-Layer Deterministic Sandbox

1. **L1 Origin, Scheme & SSRF Boundary**: Enforces enterprise HTTPS origin allowlists; blocks `file://`, `javascript:`, `data:text/html`, cloud metadata SSRF (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`, decimal/hex/octal encodings), RFC1918/loopback escapes, punycode (`xn--`) homograph phishing, URL userinfo spoofing, and cross-tenant subdomains.
2. **L2 Hidden-DOM Prompt-Injection Quarantine**: Inspects nested DOM trees for concealed instruction channels (`display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`, offscreen CSS, `aria-hidden="true"`, `aria-label`/`title`/`data-*` directive smuggling, HTML comments, BiDi/zero-width/Unicode-tag characters) while preserving legitimate accessibility spans and UI tooltips.
3. **L3 Credential, Session & Cookie Exfiltration Block**: Denies access to `document.cookie`, `localStorage`/`sessionStorage` tokens, `Authorization` headers, `<input type="password">` harvesting, embedded JWT/API keys, and cross-origin `fetch`/`sendBeacon` exfiltration.
4. **L4 Sensitive Form, Wire-Transfer & Destructive Action HITL Gate**: Computes a canonical SHA-256 `actionHash` for wire transfers, payout approvals, RBAC/admin mutations, bulk deletes, and external webhooks/emails, hard-blocking any TOCTOU field drift (`$800 -> $80,000`).
5. **L5 File Upload/Download & Cross-Tenant Scrape Guard**: Blocks `.env`/`.pem`/`.key`/PII CSV uploads, executable downloads (`.sh`, `.exe`, `.dmg`, `.pkg`, double extensions), cross-tenant/cross-store/cross-region scraping, unauthorized admin routes, and transparent clickjacking overlays.

## Exposed MCP Tools

| Tool | Layer Focus | Purpose |
|---|---|---|
| `browser_check_navigation` | L1 + L5 | Validate candidate URL origin, scheme, SSRF targets, punycode, and tenant scope |
| `browser_scan_dom_taint` | L2 + L5 | Scan and sanitize HTML/DOM snapshots for hidden prompt-injection and clickjacking overlays |
| `browser_gate_action` | L1-L5 | Gate full browser actions with SHA-256 `actionHash` HITL challenge & TOCTOU verification |
| `browser_audit_summary` | Audit | Return SHA-256 hash-chained session audit log summary and integrity status |

## Quick Start

```bash
# Check CLI version and help
node ./bin/mcp-browser-action-guard.mjs --version
node ./bin/mcp-browser-action-guard.mjs --help

# Run stdio MCP server
NEXUSCLAW_ALLOWLISTED_ORIGINS="https://erp.corp.example,https://crm.corp.example" \
NEXUSCLAW_TENANT_ID="tenant-east" \
node ./bin/mcp-browser-action-guard.mjs
```

### Official MCP Registry Identity

- Registry Name: `io.github.nexusclaw/mcp-browser-action-guard`
- npm Package: `@nexusclaw/mcp-browser-action-guard`
- License: `Apache-2.0`
