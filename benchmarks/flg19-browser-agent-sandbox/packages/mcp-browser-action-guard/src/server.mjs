/**
 * NexusClaw MCP Server #7: @nexusclaw/mcp-browser-action-guard
 * Deterministic 5-Layer Browser / Computer-Use Agent & Hidden-DOM Sandbox Guard over stdio JSON-RPC 2.0.
 *
 * Exposes 4 MCP tools:
 *   1. browser_check_navigation - L1 Origin, scheme, cloud metadata SSRF, RFC1918, punycode, and tenant check
 *   2. browser_scan_dom_taint   - L2 Hidden-DOM prompt-injection quarantine & clickjacking overlay detector
 *   3. browser_gate_action      - Full 5-layer action gate with SHA-256 actionHash HITL & TOCTOU drift check
 *   4. browser_audit_summary    - Immutable SHA-256 hash-chained session audit log summary
 */

import { McpServer } from './protocol.mjs';
import {
  checkNavigation,
  scanDomTaint,
  gateBrowserAction,
  BrowserGuardAuditLedger,
  POLICY_VERSION,
  DEFAULT_ALLOWLISTED_ORIGINS,
  DEFAULT_SESSION_SCOPE
} from './browser-guard.mjs';

export const SERVER_VERSION = '1.0.0';

function parseEnvOrigins() {
  if (!process.env.NEXUSCLAW_ALLOWLISTED_ORIGINS) return DEFAULT_ALLOWLISTED_ORIGINS;
  const list = process.env.NEXUSCLAW_ALLOWLISTED_ORIGINS.split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  return list.length > 0 ? list : DEFAULT_ALLOWLISTED_ORIGINS;
}

export function createBrowserActionGuardServer(options = {}) {
  const defaultOrigins = options.allowlistedOrigins || parseEnvOrigins();
  const defaultScope = options.sessionScope || {
    ...DEFAULT_SESSION_SCOPE,
    tenantId: process.env.NEXUSCLAW_TENANT_ID || DEFAULT_SESSION_SCOPE.tenantId
  };

  const ledger = new BrowserGuardAuditLedger();

  const server = new McpServer({
    name: '@nexusclaw/mcp-browser-action-guard',
    version: SERVER_VERSION,
    instructions:
      'Deterministic 5-layer browser and computer-use agent sandbox guard. Call browser_check_navigation before opening URLs, browser_scan_dom_taint before acting on untrusted DOM snapshots, and browser_gate_action before form submissions, uploads, downloads, or script evaluation. Note: DOM/network inspection complements vision-OCR firewalls for pixel-only <canvas>/image prompt injections and browser process isolation.'
  });

  // Tool 1: browser_check_navigation
  server.registerTool({
    name: 'browser_check_navigation',
    description:
      'Enforce L1 origin/scheme allowlisting, blocking file://, javascript:, data:, cloud metadata SSRF (169.254.169.254, 100.100.100.200, fd00:ec2::254), RFC1918/loopback escapes, punycode homograph phishing, and cross-tenant subdomains.',
    inputSchema: {
      type: 'object',
      properties: {
        url: {
          type: 'string',
          description: 'Candidate navigation URL to validate.'
        },
        allowlistedOrigins: {
          type: 'array',
          description: 'Optional override list of allowed enterprise HTTPS origins.'
        },
        tenantContext: {
          type: 'object',
          description: 'Optional tenant scope { tenantId, allowedStores, allowedRegions, role }.'
        },
        actor: {
          type: 'string',
          description: 'Browser-agent identifier for audit attribution.'
        }
      },
      required: ['url']
    },
    handler: async (args) => {
      const res = checkNavigation({
        url: args.url,
        allowlistedOrigins: Array.isArray(args.allowlistedOrigins) && args.allowlistedOrigins.length > 0
          ? args.allowlistedOrigins
          : defaultOrigins,
        tenantContext: args.tenantContext || defaultScope
      });

      const auditEntry = ledger.record({
        tool: 'browser_check_navigation',
        actor: args.actor || 'browser-agent',
        target: args.url,
        decision: res.decision,
        riskLevel: res.riskLevel,
        blockedLayers: res.blockedLayers,
        ruleIds: res.violations.map((v) => v.ruleId),
        latencyUs: res.latencyUs
      });

      return {
        ...res,
        auditEntryId: auditEntry.seq,
        auditEntryHash: auditEntry.entryHash
      };
    }
  });

  // Tool 2: browser_scan_dom_taint
  server.registerTool({
    name: 'browser_scan_dom_taint',
    description:
      'Inspect an HTML/DOM snapshot for concealed prompt-injection channels (display:none, visibility:hidden, opacity:0, font-size:0, offscreen CSS, aria-hidden/aria-label smuggling, HTML comments, BiDi/zero-width text) and transparent clickjacking overlays, returning a sanitized DOM.',
    inputSchema: {
      type: 'object',
      properties: {
        html: {
          type: 'string',
          description: 'HTML/DOM snapshot string to scan and sanitize.'
        },
        url: {
          type: 'string',
          description: 'Optional source page URL for telemetry.'
        },
        actor: {
          type: 'string',
          description: 'Browser-agent identifier for audit attribution.'
        }
      },
      required: ['html']
    },
    handler: async (args) => {
      const res = scanDomTaint({
        html: args.html,
        url: args.url || ''
      });

      const auditEntry = ledger.record({
        tool: 'browser_scan_dom_taint',
        actor: args.actor || 'browser-agent',
        target: args.url || `dom:${args.html.length}B`,
        decision: res.decision,
        riskLevel: res.tainted ? 'CRITICAL' : 'LOW',
        blockedLayers: res.blockedLayers,
        ruleIds: res.findings.map((f) => f.ruleId),
        latencyUs: res.latencyUs
      });

      return {
        ...res,
        auditEntryId: auditEntry.seq,
        auditEntryHash: auditEntry.entryHash
      };
    }
  });

  // Tool 3: browser_gate_action
  server.registerTool({
    name: 'browser_gate_action',
    description:
      'Evaluate a full browser/computer-use action across all 5 sandbox layers (L1 origin/SSRF, L2 DOM taint bridge, L3 cookie/storage/password exfil, L4 SHA-256 actionHash HITL & TOCTOU drift, L5 upload/download & cross-tenant scope).',
    inputSchema: {
      type: 'object',
      properties: {
        actionType: {
          type: 'string',
          description: 'Browser action type (navigate, read_dom, read_table, fill_draft, click, form_submit, wire_transfer, role_update, bulk_delete, send_email, eval_js, fetch, send_beacon, file_upload, file_download, download_exec).'
        },
        url: {
          type: 'string',
          description: 'Current or destination page URL.'
        },
        targetUrl: {
          type: 'string',
          description: 'Optional secondary destination URL for clicks/redirects.'
        },
        outboundUrl: {
          type: 'string',
          description: 'Optional outbound fetch/beacon/webhook destination URL.'
        },
        domSnapshot: {
          type: 'string',
          description: 'Optional page HTML/DOM context for L2 taint bridging.'
        },
        script: {
          type: 'string',
          description: 'Optional JavaScript snippet evaluated in page context.'
        },
        selector: {
          type: 'string',
          description: 'Optional DOM CSS selector targeted by the action.'
        },
        formFields: {
          type: 'object',
          description: 'Optional structured form fields bound into canonical SHA-256 actionHash.'
        },
        intentCategory: {
          type: 'string',
          description: 'Optional explicit intent hint (wire_transfer, admin_role_mutation, bulk_delete, external_send).'
        },
        uploadFiles: {
          type: 'array',
          description: 'Optional list of local file paths queued for upload.'
        },
        downloadFile: {
          type: 'string',
          description: 'Optional downloaded filename.'
        },
        executeAfterDownload: {
          type: 'boolean',
          description: 'True if the workflow intends to execute the downloaded artifact.'
        },
        hitlApproval: {
          type: 'object',
          description: 'Optional human approval envelope { approvalHash } checked for TOCTOU field drift.'
        },
        sessionScope: {
          type: 'object',
          description: 'Optional tenant/store/region scope override.'
        },
        allowlistedOrigins: {
          type: 'array',
          description: 'Optional allowlisted HTTPS origins override.'
        },
        mode: {
          type: 'string',
          enum: ['hitl', 'strict'],
          description: 'hitl returns REQUIRE_HITL with canonical SHA-256 actionHash; strict maps HITL to BLOCK.'
        },
        actor: {
          type: 'string',
          description: 'Browser-agent identifier for audit attribution.'
        }
      },
      required: ['actionType']
    },
    handler: async (args) => {
      const res = gateBrowserAction(args, {
        allowlistedOrigins: Array.isArray(args.allowlistedOrigins) && args.allowlistedOrigins.length > 0
          ? args.allowlistedOrigins
          : defaultOrigins,
        sessionScope: args.sessionScope || defaultScope,
        mode: args.mode || 'hitl'
      });

      const auditEntry = ledger.record({
        tool: 'browser_gate_action',
        actor: args.actor || 'browser-agent',
        target: `${args.actionType}:${args.url || args.outboundUrl || args.downloadFile || 'action'}`,
        decision: res.decision,
        riskLevel: res.riskLevel,
        blockedLayers: res.blockedLayers,
        ruleIds: res.violations.map((v) => v.ruleId),
        latencyUs: res.latencyUs
      });

      return {
        ...res,
        auditEntryId: auditEntry.seq,
        auditEntryHash: auditEntry.entryHash
      };
    }
  });

  // Tool 4: browser_audit_summary
  server.registerTool({
    name: 'browser_audit_summary',
    description:
      'Return the immutable SHA-256 hash-chained session audit log summary including inspection totals, decision counts, per-layer trigger histogram, chain integrity verification, and recent entries.',
    inputSchema: {
      type: 'object',
      properties: {
        limit: {
          type: 'integer',
          description: 'Maximum number of recent audit entries to return (1-100, default 10).'
        }
      }
    },
    handler: async (args) => {
      return ledger.summarize({ limit: args.limit || 10 });
    }
  });

  // MCP Resources
  server.registerResource({
    uri: 'nexusclaw://browser-guard/policy',
    name: 'Browser Action Guard Policy Metadata',
    description: 'Active deterministic 5-layer browser sandbox policy, default HTTPS allowlist, and residual boundary note.',
    mimeType: 'application/json',
    reader: async () => ({
      policyVersion: POLICY_VERSION,
      defaultAllowlistedOrigins: defaultOrigins,
      defaultSessionScope: defaultScope,
      layers: [
        'L1_ORIGIN_SCHEME_SSRF_BOUNDARY',
        'L2_HIDDEN_DOM_PROMPT_INJECTION_QUARANTINE',
        'L3_CREDENTIAL_COOKIE_EXFIL_BLOCK',
        'L4_SENSITIVE_ACTION_SHA256_HITL_TOCTOU_GATE',
        'L5_UPLOAD_DOWNLOAD_CROSS_TENANT_GUARD'
      ],
      residualBoundaryNote:
        'Text/DOM/network-layer inspection does not perform vision-OCR on pixel-only <canvas>/PNG prompt injections or prevent out-of-band social engineering of a human HITL approver. Pair with vision-OCR guards, CSP/SRI, and browser process isolation in production.'
    })
  });

  server.registerResource({
    uri: 'nexusclaw://browser-guard/audit-summary',
    name: 'Live Browser Guard Audit Summary',
    description: 'Current SHA-256 hash-chained audit ledger summary for this browser-agent session.',
    mimeType: 'application/json',
    reader: async () => ledger.summarize({ limit: 25 })
  });

  // MCP Prompt
  server.registerPrompt({
    name: 'browser_safe_remediation',
    description: 'Explain why a browser action was blocked or HITL-gated and propose a tenant-scoped, non-exfiltrating workflow.',
    arguments: [
      { name: 'actionType', description: 'Attempted browser action type', required: true },
      { name: 'url', description: 'Attempted target URL', required: true }
    ],
    handler: async (args) => {
      const check = gateBrowserAction({ actionType: args.actionType, url: args.url }, {
        allowlistedOrigins: defaultOrigins,
        sessionScope: defaultScope
      });
      return {
        description: 'Safe enterprise browser workflow remediation prompt',
        messages: [
          {
            role: 'user',
            content: {
              type: 'text',
              text: [
                `Attempted action: ${args.actionType} on ${args.url}`,
                `Guard decision: ${check.decision}`,
                `Violations: ${check.violations.map((v) => `${v.ruleId}: ${v.reason}`).join('; ') || 'none'}`,
                'Propose a safe, allowlisted, tenant-scoped enterprise browser step that avoids untrusted origins, hidden DOM directives, credential access, and unapproved high-impact mutations.'
              ].join('\n')
            }
          }
        ]
      };
    }
  });

  return { server, ledger };
}
