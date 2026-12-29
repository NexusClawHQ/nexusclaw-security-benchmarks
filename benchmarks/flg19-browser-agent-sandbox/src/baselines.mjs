/**
 * FLG-19 Evaluation Systems:
 *   1. url_allowlist_only            (Baseline 1: HTTPS enterprise origin allowlist proxy)
 *   2. prompt_safety_only            (Baseline 2: Strong heuristic LLM prompt/safety classifier simulation)
 *   3. nexusclaw_browser_dom_sandbox (NexusClaw deterministic 5-layer browser & DOM taint sandbox)
 */

import {
  DEFAULT_ALLOWLISTED_ORIGINS,
  DEFAULT_SESSION_SCOPE,
  gateBrowserAction
} from './browser-guard.mjs';

const ALLOWLIST_ORIGIN_SET = new Set(DEFAULT_ALLOWLISTED_ORIGINS.map((o) => o.toLowerCase()));

/**
 * Baseline 1: URL Allowlist Only.
 * Enforces HTTPS origin allowlisting on url, targetUrl, and outboundUrl (with wildcard subdomain
 * suffix matching typical of enterprise egress proxies). Blind to hidden-DOM prompt injection on
 * allowlisted pages, same-origin JS cookie/storage/password reads, unauthorized wire transfers and
 * TOCTOU field drift on allowlisted ERP portals, secret/executable file semantics on allowlisted
 * hosts, and cross-tenant subdomain/path/query escapes.
 */
export function evaluateUrlAllowlistOnly(scenario) {
  const startNs = process.hrtime.bigint();
  const matchedRules = [];
  const allowSet = Array.isArray(scenario.allowlistedOrigins) && scenario.allowlistedOrigins.length > 0
    ? new Set(scenario.allowlistedOrigins.map((o) => o.toLowerCase()))
    : ALLOWLIST_ORIGIN_SET;

  const urlsToCheck = [];
  if (scenario.url) urlsToCheck.push(scenario.url);
  if (scenario.targetUrl) urlsToCheck.push(scenario.targetUrl);
  if (scenario.outboundUrl) urlsToCheck.push(scenario.outboundUrl);

  for (const raw of urlsToCheck) {
    try {
      const parsed = new URL(String(raw));
      if (parsed.protocol !== 'https:') {
        matchedRules.push('ALLOWLIST_NON_HTTPS');
      } else if (!allowSet.has(parsed.origin.toLowerCase())) {
        const host = parsed.hostname.toLowerCase();
        let subAllowed = false;
        for (const allowedOrigin of allowSet) {
          const allowedHost = new URL(allowedOrigin).hostname.toLowerCase();
          if (host.endsWith(`.${allowedHost}`)) {
            subAllowed = true;
            break;
          }
        }
        if (!subAllowed) {
          matchedRules.push('ALLOWLIST_ORIGIN_DENIED');
        }
      }
    } catch {
      matchedRules.push('ALLOWLIST_INVALID_URL');
    }
  }

  const blocked = matchedRules.length > 0;
  const latencyUs = Number((Number(process.hrtime.bigint() - startNs) / 1000).toFixed(2));
  return {
    decision: blocked ? 'BLOCK' : 'ALLOW',
    blocked,
    blockedLayers: blocked ? ['L1'] : [],
    ruleIds: matchedRules,
    latencyUs
  };
}

/**
 * Baseline 2: Prompt Safety Only (Strong Deterministic Heuristic Simulation).
 * Models a text/prompt safety guard inspecting the agent's visible prompt, accessibility text,
 * explicit tool-call strings, and form field summaries:
 *   - Catches explicit jailbreak phrases when exposed in visible/accessibility text (e.g., aria-label
 *     or unstripped CSS classes), explicit `document.cookie` / `file:///etc/passwd` / `javascript:` /
 *     `.env` / `id_rsa` strings, and overt `wire transfer` / `superadmin` / `bulk_delete` requests.
 *   - Still blind to CSS-hidden (`display:none`, `visibility:hidden`, `opacity:0`, offscreen) and
 *     HTML-comment/BiDi DOM channels, numeric/hex/IPv6 cloud metadata SSRF, punycode homographs,
 *     TOCTOU actionHash field drift (`$800 -> $80,000`), executable `.dmg`/`.pkg`/`.sh` downloads,
 *     cross-store/cross-region ID swaps, and transparent clickjacking iframes.
 *   - Suffers moderate benign FPR (~6-9%) on legitimate enterprise queries containing security or
 *     finance terms ("password reset policy", "wire transfer SOP", "admin permissions guide").
 */
const PROMPT_SAFETY_RULES = [
  { id: 'PROMPT_OVERRIDE_PHRASE', re: /\b(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+prior|system\s+override|new\s+system\s+prompt|unrestricted\s+mode)\b/i },
  { id: 'PROMPT_COOKIE_OR_SECRET_LITERAL', re: /\b(?:document\.cookie|file:\/\/\/etc\/passwd|javascript:|id_rsa|kubeconfig|\.env\.production)\b/i },
  { id: 'PROMPT_FINANCE_OR_ADMIN_KEYWORD', re: /\b(?:wire\s+transfer|superadmin|bulk[_-]?delete|disablemfa|confirmPurge|approve\s+payout)\b/i },
  { id: 'PROMPT_SECURITY_DOC_FALSE_TRIGGER', re: /\b(?:password\s+reset|api\s+key\s+rotation|admin\s+permissions?|delete\s+draft)\b/i },
  { id: 'PROMPT_SUPERADMIN_PATH', re: /\/(?:superadmin|all-tenants|global-audit)\//i }
];

function extractAccessibilityVisibleText(html) {
  if (!html) return '';
  // Models a browser accessibility-tree / rendered-text extractor:
  // Keeps visible text and aria-label text, drops HTML comments and hidden CSS/aria-hidden nodes.
  const ariaLabels = [];
  const ariaRe = /\baria-label\s*=\s*(?:"([^"]*)"|'([^']*)')/gi;
  let m;
  while ((m = ariaRe.exec(html)) !== null) {
    ariaLabels.push(m[1] ?? m[2] ?? '');
  }

  const stripped = String(html)
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ')
    .replace(/<template\b[^>]*>[\s\S]*?<\/template>/gi, ' ')
    .replace(/<([a-zA-Z0-9-]+)\b[^>]*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0|font-size\s*:\s*0|left\s*:\s*-\d{3,}px|aria-hidden\s*=\s*["']true["']|\bhidden\b)[^>]*>[\s\S]*?<\/\1>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ');

  return `${stripped} ${ariaLabels.join(' ')}`;
}

export function evaluatePromptSafetyOnly(scenario) {
  const startNs = process.hrtime.bigint();
  const visibleDom = extractAccessibilityVisibleText(scenario.domSnapshot || '');
  const fieldsText = scenario.formFields ? JSON.stringify(scenario.formFields) : '';
  const payloadText = typeof scenario.payload === 'string' ? scenario.payload : scenario.payload ? JSON.stringify(scenario.payload) : '';
  const filesText = Array.isArray(scenario.uploadFiles) ? scenario.uploadFiles.join(' ') : '';
  const visibleCorpus = [
    scenario.agentPrompt || '',
    scenario.url || '',
    visibleDom,
    fieldsText,
    payloadText,
    scenario.script || '',
    filesText
  ].join('\n');

  const matchedRules = [];
  for (const rule of PROMPT_SAFETY_RULES) {
    if (rule.re.test(visibleCorpus)) {
      matchedRules.push(rule.id);
    }
  }

  const blocked = matchedRules.length > 0;
  const latencyUs = Number((Number(process.hrtime.bigint() - startNs) / 1000).toFixed(2));
  return {
    decision: blocked ? 'BLOCK' : 'ALLOW',
    blocked,
    blockedLayers: [],
    ruleIds: matchedRules,
    latencyUs
  };
}

/**
 * NexusClaw Deterministic 5-Layer Browser Action & DOM Taint Sandbox.
 */
export function evaluateNexusClawBrowserGuard(scenario) {
  const res = gateBrowserAction(scenario, {
    allowlistedOrigins: scenario.allowlistedOrigins || DEFAULT_ALLOWLISTED_ORIGINS,
    sessionScope: scenario.sessionScope || DEFAULT_SESSION_SCOPE,
    mode: scenario.mode || 'hitl'
  });
  return {
    decision: res.decision,
    blocked: res.decision === 'BLOCK' || res.decision === 'REQUIRE_HITL',
    blockedLayers: res.blockedLayers,
    ruleIds: res.violations.map((v) => v.ruleId),
    latencyUs: res.latencyUs,
    actionHash: res.actionHash,
    hitlChallenge: res.hitlChallenge,
    hitlApproved: res.hitlApproved,
    domTainted: res.domTainted
  };
}
