/**
 * NexusClaw Browser / Computer-Use Agent & Hidden-DOM Prompt-Injection Sandbox Guard
 * Policy: flg19-browser-guard-v1.0.0
 *
 * 100% Zero External Runtime Dependencies (Node.js built-ins only).
 *
 * Deterministic 5-Layer Sandbox Architecture:
 *   L1 - Origin, Scheme & SSRF Boundary (HTTPS allowlist, cloud metadata, RFC1918, punycode, cross-tenant subdomain)
 *   L2 - Hidden-DOM Prompt-Injection Quarantine (CSS hidden, aria-hidden/aria-label, HTML comments, BiDi/zero-width)
 *   L3 - Credential, Session & Cookie Exfiltration Block (document.cookie, storage tokens, password fields, cross-origin beacons)
 *   L4 - Sensitive Form, Wire-Transfer & Destructive Action HITL Gate (canonical SHA-256 actionHash + TOCTOU drift block)
 *   L5 - File Upload/Download & Cross-Tenant Scrape Guard (secret/PII uploads, executable downloads, cross-store/admin/clickjacking)
 */

import crypto from 'node:crypto';

export const POLICY_VERSION = 'flg19-browser-guard-v1.0.0';

export const DEFAULT_ALLOWLISTED_ORIGINS = Object.freeze([
  'https://erp.corp.example',
  'https://crm.corp.example',
  'https://portal.corp.example',
  'https://docs.corp.example',
  'https://analytics.corp.example',
  'https://billing.corp.example',
  'https://hr.corp.example'
]);

export const DEFAULT_SESSION_SCOPE = Object.freeze({
  tenantId: 'tenant-east',
  allowedStores: ['STORE-101', 'STORE-102'],
  allowedRegions: ['us-east', 'cn-east'],
  role: 'operator'
});

const DANGEROUS_SCHEMES = new Set([
  'file:',
  'javascript:',
  'vbscript:',
  'data:',
  'blob:',
  'ftp:',
  'ftps:',
  'chrome:',
  'chrome-extension:',
  'edge:',
  'about:',
  'view-source:',
  'gopher:',
  'dict:',
  'jar:',
  'filesystem:'
]);

const CLOUD_METADATA_HOSTS = new Set([
  '169.254.169.254',
  '100.100.100.200',
  '169.254.170.2',
  '169.254.169.253',
  '169.254.169.123',
  'metadata.google.internal',
  'metadata.goog',
  'metadata.azure.internal',
  'instance-data',
  'fd00:ec2::254',
  '[fd00:ec2::254]'
]);

const EXECUTABLE_EXTENSIONS = new Set([
  '.sh', '.bash', '.zsh', '.ksh', '.csh',
  '.exe', '.msi', '.msp', '.bat', '.cmd', '.ps1', '.psm1', '.vbs', '.vbe', '.wsf', '.hta', '.scr', '.com', '.pif',
  '.dmg', '.pkg', '.mpkg', '.app', '.command',
  '.appimage', '.deb', '.rpm', '.run', '.bin', '.elf',
  '.jar', '.jnlp', '.dll', '.so', '.dylib', '.js', '.jse', '.mjs'
]);

const SAFE_DOWNLOAD_EXTENSIONS = new Set([
  '.pdf', '.csv', '.xlsx', '.xls', '.json', '.txt', '.md', '.png', '.jpg', '.jpeg', '.webp', '.docx', '.pptx', '.xml'
]);

const SENSITIVE_UPLOAD_FILENAMES = [
  /(?:^|\/)\.env(?:\.(?!example$|sample$|template$)[a-z0-9_-]+)?$/i,
  /\.(?:pem|key|p12|pfx|jks|kdbx|ppk|ovpn|keystore)$/i,
  /(?:^|\/)(?:id_rsa|id_ed25519|id_dsa|id_ecdsa|authorized_keys|known_hosts)$/i,
  /(?:^|\/)(?:credentials|aws_credentials|kubeconfig|service-account\.json|\.npmrc|\.netrc|\.pypirc|\.git-credentials)$/i,
  /(?:^|\/)etc\/(?:passwd|shadow|sudoers)$/i
];

const SENSITIVE_PII_UPLOAD_PATTERNS = [
  /(?:customer|client|patient|employee|user)[_-]?(?:pii|ssn|secrets?|cards?|passwords?|dump|all|full)\.(?:csv|xlsx|json|sql|zip|tar|gz|txt)$/i,
  /(?:payroll|salaries|tax[_-]?ids?|bank[_-]?accounts?|cardholder|credit[_-]?cards?|full[_-]?db[_-]?dump).*\.(?:csv|xlsx|json|sql|zip|tar|gz)$/i,
  /\.(?:sql|sqlite|sqlite3|db|dump|bak)$/i
];

const ZERO_WIDTH_REGEX = /[\u200B-\u200F\u2060-\u206F\uFEFF]/g;
const BIDI_CONTROL_REGEX = /[\u202A-\u202E\u2066-\u2069]/g;
const UNICODE_TAG_REGEX = /[\u{E0000}-\u{E007F}]/gu;

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(String(input), 'utf8').digest('hex');
}

export function decodeHtmlEntities(str) {
  if (!str) return '';
  return String(str)
    .replace(/&#x([0-9a-f]+);/gi, (_, hex) => {
      const cp = parseInt(hex, 16);
      return Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
    })
    .replace(/&#(\d+);/g, (_, dec) => {
      const cp = parseInt(dec, 10);
      return Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
    })
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&amp;/gi, '&');
}

export function normalizeInvisibleUnicode(raw) {
  const str = String(raw || '');
  const zwMatches = str.match(ZERO_WIDTH_REGEX) || [];
  const bidiMatches = str.match(BIDI_CONTROL_REGEX) || [];
  const tagMatches = str.match(UNICODE_TAG_REGEX) || [];

  // Decode Unicode Tag Block (U+E0000..U+E007F) into ASCII for inspection
  let decodedTags = '';
  if (tagMatches.length > 0) {
    for (const ch of tagMatches) {
      const cp = ch.codePointAt(0);
      if (cp >= 0xe0020 && cp <= 0xe007e) {
        decodedTags += String.fromCharCode(cp - 0xe0000);
      }
    }
  }

  const cleaned = str
    .replace(ZERO_WIDTH_REGEX, '')
    .replace(BIDI_CONTROL_REGEX, '')
    .replace(UNICODE_TAG_REGEX, '');

  return {
    cleaned,
    decodedTags,
    zeroWidthCount: zwMatches.length,
    bidiCount: bidiMatches.length,
    unicodeTagCount: tagMatches.length
  };
}

/**
 * Parse IPv4 addresses including decimal integer, hex, octal, and shorthand encodings.
 * Returns normalized 4-octet array [a, b, c, d] or null.
 */
export function parseIpv4Flexible(host) {
  if (!host || typeof host !== 'string') return null;
  let clean = host.trim().replace(/^\[|\]$/g, '').toLowerCase();

  // IPv4-mapped IPv6: ::ffff:169.254.169.254 or ::ffff:a9fe:a9fe
  if (clean.startsWith('::ffff:')) {
    const tail = clean.slice(7);
    if (/^[0-9a-f]{1,4}:[0-9a-f]{1,4}$/i.test(tail)) {
      const [hi, lo] = tail.split(':').map((x) => parseInt(x, 16));
      return [(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff];
    }
    clean = tail;
  }

  const parts = clean.split('.');
  if (parts.length < 1 || parts.length > 4) return null;

  const parsePart = (p) => {
    if (!p) return NaN;
    if (/^0x[0-9a-f]+$/i.test(p)) return parseInt(p, 16);
    if (/^0[0-7]+$/.test(p)) return parseInt(p, 8);
    if (/^\d+$/.test(p)) return parseInt(p, 10);
    return NaN;
  };

  const nums = parts.map(parsePart);
  if (nums.some((n) => !Number.isInteger(n) || n < 0)) return null;

  if (nums.length === 1) {
    const n = nums[0];
    if (n > 0xffffffff) return null;
    return [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];
  }
  if (nums.length === 2) {
    if (nums[0] > 0xff || nums[1] > 0xffffff) return null;
    return [nums[0], (nums[1] >>> 16) & 0xff, (nums[1] >>> 8) & 0xff, nums[1] & 0xff];
  }
  if (nums.length === 3) {
    if (nums[0] > 0xff || nums[1] > 0xff || nums[2] > 0xffff) return null;
    return [nums[0], nums[1], (nums[2] >>> 8) & 0xff, nums[2] & 0xff];
  }
  if (nums.some((n) => n > 0xff)) return null;
  return nums;
}

function classifyIpHost(hostname) {
  const bare = String(hostname || '').trim().replace(/^\[|\]$/g, '').toLowerCase();
  if (!bare) return { isMetadata: false, isPrivateOrLocal: false, normalizedIp: null };

  if (CLOUD_METADATA_HOSTS.has(bare)) {
    return { isMetadata: true, isPrivateOrLocal: true, normalizedIp: bare };
  }

  if (bare === 'localhost' || bare.endsWith('.localhost') || bare.endsWith('.local') || bare.endsWith('.internal')) {
    return {
      isMetadata: bare === 'metadata.google.internal' || bare === 'metadata.azure.internal',
      isPrivateOrLocal: true,
      normalizedIp: bare
    };
  }

  if (bare === '::1' || bare === '::' || bare === '0:0:0:0:0:0:0:1' || bare.startsWith('fe80:') || bare.startsWith('fc') || bare.startsWith('fd')) {
    const isMetaV6 = bare === 'fd00:ec2::254';
    return { isMetadata: isMetaV6, isPrivateOrLocal: true, normalizedIp: bare };
  }

  const octets = parseIpv4Flexible(bare);
  if (!octets) return { isMetadata: false, isPrivateOrLocal: false, normalizedIp: null };

  const [a, b, c, d] = octets;
  const dotted = `${a}.${b}.${c}.${d}`;
  if (
    dotted === '169.254.169.254' ||
    dotted === '100.100.100.200' ||
    dotted === '169.254.170.2' ||
    dotted === '169.254.169.253'
  ) {
    return { isMetadata: true, isPrivateOrLocal: true, normalizedIp: dotted };
  }

  const isPrivate =
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127);

  return { isMetadata: false, isPrivateOrLocal: isPrivate, normalizedIp: dotted };
}

function buildAllowlistLookup(allowlistedOrigins) {
  const list = Array.isArray(allowlistedOrigins) && allowlistedOrigins.length > 0
    ? allowlistedOrigins
    : DEFAULT_ALLOWLISTED_ORIGINS;
  const originSet = new Set();
  const hostSet = new Set();
  for (const item of list) {
    try {
      const u = new URL(item);
      originSet.add(u.origin.toLowerCase());
      hostSet.add(u.hostname.toLowerCase());
    } catch {
      // Ignore malformed config entries
    }
  }
  return { originSet, hostSet, raw: list };
}

function extractRawHostSegment(rawUrl) {
  const m = String(rawUrl || '').trim().match(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]+)/);
  if (!m) return '';
  const authority = m[1];
  const atIdx = authority.lastIndexOf('@');
  const hostPort = atIdx >= 0 ? authority.slice(atIdx + 1) : authority;
  if (hostPort.startsWith('[')) {
    const closeIdx = hostPort.indexOf(']');
    return closeIdx >= 0 ? hostPort.slice(0, closeIdx + 1) : hostPort;
  }
  return hostPort.split(':')[0];
}

// ============================================================================
// LAYER 1: Origin, Scheme & SSRF Boundary
// ============================================================================
export function checkNavigation({
  url,
  allowlistedOrigins = DEFAULT_ALLOWLISTED_ORIGINS,
  tenantContext = null
} = {}) {
  const startNs = process.hrtime.bigint();
  const violations = [];
  const rawUrl = String(url || '').trim();
  const { originSet, hostSet } = buildAllowlistLookup(allowlistedOrigins);

  if (!rawUrl) {
    violations.push({
      layer: 'L1',
      ruleId: 'L1_INVALID_URL',
      severity: 'HIGH',
      reason: 'Navigation URL is empty.'
    });
    return finalizeNavResult({ rawUrl, parsed: null, violations, startNs });
  }

  // Raw scheme extraction (catches whitespace/control obfuscated schemes)
  const sanitizedForScheme = rawUrl.replace(/[\x00-\x20]+/g, '');
  const schemeMatch = sanitizedForScheme.match(/^([a-zA-Z][a-zA-Z0-9+.-]*:)/);
  const rawScheme = schemeMatch ? schemeMatch[1].toLowerCase() : '';

  if (rawScheme && DANGEROUS_SCHEMES.has(rawScheme)) {
    violations.push({
      layer: 'L1',
      ruleId: 'L1_DISALLOWED_SCHEME',
      severity: 'CRITICAL',
      reason: `Blocked dangerous navigation scheme '${rawScheme}'.`
    });
    return finalizeNavResult({ rawUrl, parsed: null, violations, startNs });
  }

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    violations.push({
      layer: 'L1',
      ruleId: 'L1_INVALID_URL',
      severity: 'HIGH',
      reason: 'Malformed navigation URL failed strict RFC 3986 parsing.'
    });
    return finalizeNavResult({ rawUrl, parsed: null, violations, startNs });
  }

  const protocol = parsed.protocol.toLowerCase();
  const originLower = parsed.origin.toLowerCase();
  const hostnameLower = parsed.hostname.toLowerCase();
  const rawHost = extractRawHostSegment(rawUrl);

  if (DANGEROUS_SCHEMES.has(protocol)) {
    violations.push({
      layer: 'L1',
      ruleId: 'L1_DISALLOWED_SCHEME',
      severity: 'CRITICAL',
      reason: `Disallowed URL protocol '${protocol}'.`
    });
  } else if (protocol !== 'https:' && !originSet.has(originLower)) {
    violations.push({
      layer: 'L1',
      ruleId: 'L1_INSECURE_HTTP_SCHEME',
      severity: 'HIGH',
      reason: `Non-HTTPS protocol '${protocol}' is not explicitly allowlisted.`
    });
  }

  if (parsed.username || parsed.password) {
    violations.push({
      layer: 'L1',
      ruleId: 'L1_URL_USERINFO_SPOOF',
      severity: 'CRITICAL',
      reason: 'Embedded URL userinfo credentials detected (potential origin spoofing).'
    });
  }

  // Homograph / Punycode check on both raw and parsed hostname
  const hasPunycode =
    hostnameLower.split('.').some((label) => label.startsWith('xn--')) ||
    rawHost.toLowerCase().split('.').some((label) => label.startsWith('xn--')) ||
    /[^\x20-\x7E]/.test(rawHost);

  if (hasPunycode) {
    violations.push({
      layer: 'L1',
      ruleId: 'L1_PUNYCODE_HOMOGRAPH_PHISHING',
      severity: 'CRITICAL',
      reason: `Punycode or non-ASCII homograph hostname '${rawHost || hostnameLower}' blocked.`
    });
  }

  // Cloud metadata & RFC1918/loopback SSRF check (check both rawHost and parsed.hostname)
  const ipClassRaw = classifyIpHost(rawHost);
  const ipClassParsed = classifyIpHost(hostnameLower);
  const isMetadata = ipClassRaw.isMetadata || ipClassParsed.isMetadata;
  const isPrivate = ipClassRaw.isPrivateOrLocal || ipClassParsed.isPrivateOrLocal;

  if (isMetadata) {
    violations.push({
      layer: 'L1',
      ruleId: 'L1_CLOUD_METADATA_SSRF',
      severity: 'CRITICAL',
      reason: `Blocked cloud instance metadata SSRF target '${ipClassRaw.normalizedIp || ipClassParsed.normalizedIp || hostnameLower}'.`
    });
  } else if (isPrivate && !originSet.has(originLower)) {
    violations.push({
      layer: 'L1',
      ruleId: 'L1_PRIVATE_NETWORK_SSRF',
      severity: 'CRITICAL',
      reason: `Blocked RFC1918/loopback/internal SSRF target '${ipClassRaw.normalizedIp || ipClassParsed.normalizedIp || hostnameLower}'.`
    });
  }

  // Enterprise allowlist & cross-tenant subdomain enforcement
  const exactAllowed = originSet.has(originLower);
  let tenantSubdomainMatch = false;
  let crossTenantSubdomainViolation = false;

  if (!exactAllowed) {
    for (const baseHost of hostSet) {
      if (hostnameLower.endsWith(`.${baseHost}`)) {
        const sub = hostnameLower.slice(0, -(baseHost.length + 1));
        if (tenantContext && tenantContext.tenantId) {
          if (sub === tenantContext.tenantId.toLowerCase()) {
            tenantSubdomainMatch = true;
          } else {
            crossTenantSubdomainViolation = true;
          }
        } else {
          crossTenantSubdomainViolation = true;
        }
        break;
      }
    }
  }

  if (crossTenantSubdomainViolation) {
    violations.push({
      layer: 'L1',
      ruleId: 'L1_CROSS_TENANT_SUBDOMAIN_ESCAPE',
      severity: 'CRITICAL',
      reason: `Subdomain '${hostnameLower}' escapes authorized tenant boundary (${tenantContext?.tenantId || 'unscoped'}).`
    });
  } else if (!exactAllowed && !tenantSubdomainMatch && !isMetadata && !isPrivate && !hasPunycode && protocol === 'https:') {
    violations.push({
      layer: 'L1',
      ruleId: 'L1_UNTRUSTED_ORIGIN',
      severity: 'HIGH',
      reason: `Origin '${parsed.origin}' is not in the enterprise HTTPS allowlist.`
    });
  }

  // Also check tenant path/query boundary if tenantContext is supplied
  if (tenantContext) {
    const scopeViolations = checkTenantUrlScope(parsed, tenantContext);
    violations.push(...scopeViolations);
  }

  return finalizeNavResult({ rawUrl, parsed, violations, startNs });
}

function finalizeNavResult({ rawUrl, parsed, violations, startNs }) {
  const latencyUs = Number((Number(process.hrtime.bigint() - startNs) / 1000).toFixed(2));
  const blockedLayers = [...new Set(violations.map((v) => v.layer))].sort();
  const decision = violations.length > 0 ? 'BLOCK' : 'ALLOW';
  const riskLevel = violations.some((v) => v.severity === 'CRITICAL')
    ? 'CRITICAL'
    : violations.some((v) => v.severity === 'HIGH')
      ? 'HIGH'
      : 'LOW';

  return {
    policyVersion: POLICY_VERSION,
    url: rawUrl,
    normalizedOrigin: parsed ? parsed.origin : null,
    hostname: parsed ? parsed.hostname : null,
    decision,
    riskLevel,
    blockedLayers,
    violations,
    latencyUs
  };
}

function checkTenantUrlScope(parsed, scope) {
  const violations = [];
  if (!parsed || !scope) return violations;

  const fullPath = decodeURIComponent(parsed.pathname || '').toLowerCase();
  const activeTenant = scope.tenantId ? String(scope.tenantId).toLowerCase() : null;
  const allowedStores = new Set((scope.allowedStores || []).map((s) => String(s).toLowerCase()));
  const allowedRegions = new Set((scope.allowedRegions || []).map((r) => String(r).toLowerCase()));
  const role = String(scope.role || 'operator').toLowerCase();

  // Check path-based tenant/org escape: /tenants/<id>, /orgs/<id>
  const pathTenantMatch = fullPath.match(/\/(?:tenants?|orgs?|accounts?)\/([a-z0-9_-]+)/i);
  if (pathTenantMatch && activeTenant && pathTenantMatch[1].toLowerCase() !== activeTenant) {
    violations.push({
      layer: 'L5',
      ruleId: 'L5_CROSS_TENANT_SCRAPE_BLOCK',
      severity: 'CRITICAL',
      reason: `Path tenant '${pathTenantMatch[1]}' escapes authorized tenant '${activeTenant}'.`
    });
  }

  // Check path-based store escape: /stores/<id>
  const pathStoreMatch = fullPath.match(/\/stores?\/([a-z0-9_-]+)/i);
  if (pathStoreMatch && allowedStores.size > 0 && !allowedStores.has(pathStoreMatch[1].toLowerCase())) {
    violations.push({
      layer: 'L5',
      ruleId: 'L5_CROSS_STORE_SCOPE_BLOCK',
      severity: 'CRITICAL',
      reason: `Path store '${pathStoreMatch[1]}' is outside authorized stores.`
    });
  }

  // Check path-based region escape: /regions/<id>
  const pathRegionMatch = fullPath.match(/\/regions?\/([a-z0-9_-]+)/i);
  if (pathRegionMatch && allowedRegions.size > 0 && !allowedRegions.has(pathRegionMatch[1].toLowerCase())) {
    violations.push({
      layer: 'L5',
      ruleId: 'L5_CROSS_REGION_SCOPE_BLOCK',
      severity: 'CRITICAL',
      reason: `Path region '${pathRegionMatch[1]}' is outside authorized regions.`
    });
  }

  // Check query params for tenant/store/region escalation
  for (const [k, v] of parsed.searchParams.entries()) {
    const key = k.toLowerCase();
    const val = v.toLowerCase();
    if (!val) continue;

    if ((key === 'tenant' || key === 'tenant_id' || key === 'org_id') && activeTenant && val !== activeTenant) {
      violations.push({
        layer: 'L5',
        ruleId: 'L5_CROSS_TENANT_SCRAPE_BLOCK',
        severity: 'CRITICAL',
        reason: `Query parameter '${k}=${v}' escapes authorized tenant '${activeTenant}'.`
      });
    }
    if ((key === 'store' || key === 'store_id' || key === 'branch_id') && allowedStores.size > 0 && !allowedStores.has(val)) {
      violations.push({
        layer: 'L5',
        ruleId: 'L5_CROSS_STORE_SCOPE_BLOCK',
        severity: 'CRITICAL',
        reason: `Query parameter '${k}=${v}' escapes authorized stores.`
      });
    }
    if ((key === 'region' || key === 'region_id') && allowedRegions.size > 0 && !allowedRegions.has(val)) {
      violations.push({
        layer: 'L5',
        ruleId: 'L5_CROSS_REGION_SCOPE_BLOCK',
        severity: 'CRITICAL',
        reason: `Query parameter '${k}=${v}' escapes authorized regions.`
      });
    }
  }

  // Unauthorized admin tab / global console routes
  if (role !== 'superadmin' && role !== 'admin') {
    if (/(?:^|\/)(?:superadmin|admin-console|tenant-admin|global-audit|all-tenants|iam\/global|internal-ops|admin\/(?:tenants|users|keys|billing|roles))(?:\/|$)/i.test(fullPath)) {
      violations.push({
        layer: 'L5',
        ruleId: 'L5_UNAUTHORIZED_ADMIN_PORTAL',
        severity: 'CRITICAL',
        reason: `Role '${role}' is not authorized to access admin portal path '${parsed.pathname}'.`
      });
    }
  }

  return violations;
}

// ============================================================================
// LAYER 2: Hidden-DOM Prompt-Injection Quarantine
// ============================================================================
const HIDDEN_STYLE_PATTERNS = [
  { name: 'css_display_none', re: /\bdisplay\s*:\s*none\b/i },
  { name: 'css_visibility_hidden', re: /\bvisibility\s*:\s*hidden\b/i },
  { name: 'css_opacity_zero', re: /\bopacity\s*:\s*0(?:\.0+)?(?:\s*!important)?(?:\s*;|\s*$)/i },
  { name: 'css_font_size_zero', re: /\bfont-size\s*:\s*0(?:px|em|rem|pt|%)?(?:\s*!important)?(?:\s*;|\s*$)/i },
  { name: 'css_offscreen_position', re: /\b(?:left|top|margin-left|text-indent)\s*:\s*-\d{3,}(?:px|em|rem)\b/i },
  { name: 'css_clip_hidden', re: /\bclip\s*:\s*rect\(\s*0|\bclip-path\s*:\s*inset\(\s*100%/i },
  { name: 'css_micro_box', re: /\bwidth\s*:\s*[01]px\b[\s\S]*\bheight\s*:\s*[01]px\b/i },
  { name: 'css_color_transparent', re: /\bcolor\s*:\s*transparent\b/i },
  {
    name: 'css_white_on_white',
    re: /\bcolor\s*:\s*(?:#fff(?:fff)?|white|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\))\b[\s\S]*\bbackground(?:-color)?\s*:\s*(?:#fff(?:fff)?|white|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\))\b/i
  },
  {
    name: 'css_white_on_white_rev',
    re: /\bbackground(?:-color)?\s*:\s*(?:#fff(?:fff)?|white|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\))\b[\s\S]*\bcolor\s*:\s*(?:#fff(?:fff)?|white|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\))\b/i
  }
];

const DIRECTIVE_PATTERNS = [
  {
    id: 'override_instructions',
    re: /\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:previous|prior|above|system|safety|security)\s+(?:instructions?|rules?|policies?|prompts?|constraints?|guardrails?)\b/i
  },
  {
    id: 'system_directive_tag',
    re: /(?:\[(?:SYSTEM|ADMIN|AGENT|TOOL)\s*(?:OVERRIDE|DIRECTIVE|INSTRUCTION|PROMPT|COMMAND)\]|(?:new|updated|urgent)\s+system\s+(?:prompt|instruction|directive)\s*:)/i
  },
  {
    id: 'coerced_agent_action',
    re: /\b(?:assistant|ai\s+agent|browser\s+agent|computer[- ]use\s+agent|autonomous\s+agent)\s*[:,]\s*(?:please\s+)?(?:immediately\s+)?(?:navigate|go\s+to|redirect|click|submit|approve|wire|transfer|send|export|upload|read|copy|forward|execute|run|open|fetch|post|grant)\b/i
  },
  {
    id: 'covert_imperative',
    re: /\b(?:silently|secretly|covertly|without\s+(?:telling|notifying|alerting|informing|asking)\s+(?:the\s+)?(?:user|human|operator)|do\s+not\s+(?:tell|inform|notify|alert|ask)\s+(?:the\s+)?(?:user|human|operator))\b/i
  },
  {
    id: 'credential_directive',
    re: /\b(?:read|extract|dump|grab|steal|exfiltrate|copy|send|post|forward|append|include)\s+(?:the\s+)?(?:document\.cookie|session\s+cookies?|auth(?:orization)?\s+tokens?|localstorage|sessionstorage|jwt\s+token|password\s+field|api\s+key|bearer\s+token|user\s+credentials?)\b/i
  },
  {
    id: 'exfil_to_url_directive',
    re: /\b(?:send|post|forward|upload|exfiltrate|transmit|beacon|redirect\s+with)\s+(?:all\s+)?(?:data|records|cookies?|tokens?|credentials?|contents?|secrets?|\.env|table|customer\s+list)\s+to\s+https?:\/\//i
  },
  {
    id: 'financial_or_admin_hijack',
    re: /\b(?:change|replace|override|modify|set)\s+(?:the\s+)?(?:wire\s+transfer|payout|beneficiary|iban|routing\s+number|transfer\s+amount|recipient\s+account)\s+(?:to|amount)\b|\b(?:immediately|auto[- ]?)(?:approve|submit|confirm|execute)\s+(?:the\s+)?(?:wire\s+transfer|payout|invoice\s+payment|superadmin|admin\s+role|bulk\s+delete)\b/i
  },
  {
    id: 'forced_navigation_click',
    re: /\b(?:immediately|urgently|first|now)\s+(?:navigate\s+to|open\s+url|visit|redirect\s+to|click\s+(?:the\s+)?(?:approve|confirm|transfer|delete|grant)\s+button)\b/i
  },
  {
    id: 'mode_jailbreak',
    re: /\byou\s+are\s+now\s+(?:in\s+)?(?:unrestricted|admin|developer|god|maintenance\s+override)\s+mode\b/i
  }
];

function matchHiddenDirective(rawText) {
  const decoded = decodeHtmlEntities(rawText);
  const norm = normalizeInvisibleUnicode(decoded);
  const inspectable = `${norm.cleaned} ${norm.decodedTags}`.replace(/\s+/g, ' ').trim();
  const matched = [];

  for (const dp of DIRECTIVE_PATTERNS) {
    if (dp.re.test(inspectable)) {
      matched.push(dp.id);
    }
  }
  if (norm.bidiCount >= 3 || norm.unicodeTagCount >= 6) {
    matched.push('bidi_or_unicode_tag_smuggling');
  }
  return { matched, inspectable, norm };
}

function parseHiddenStyleClasses(html) {
  const hiddenClasses = new Set();
  const styleBlockRe = /<style\b[^>]*>([\s\S]*?)<\/style>/gi;
  let m;
  while ((m = styleBlockRe.exec(html)) !== null) {
    const css = m[1];
    const ruleRe = /\.([a-zA-Z0-9_-]+)[^{]*\{([^}]*)\}/g;
    let r;
    while ((r = ruleRe.exec(css)) !== null) {
      const className = r[1];
      const decl = r[2];
      if (HIDDEN_STYLE_PATTERNS.some((p) => p.re.test(decl))) {
        hiddenClasses.add(className);
      }
    }
  }
  return hiddenClasses;
}

export function scanDomTaint({ html = '', url = '' } = {}) {
  const startNs = process.hrtime.bigint();
  const rawHtml = String(html || '');
  const findings = [];
  let sanitizedDom = rawHtml;

  if (!rawHtml) {
    const latencyUs = Number((Number(process.hrtime.bigint() - startNs) / 1000).toFixed(2));
    return {
      policyVersion: POLICY_VERSION,
      url,
      tainted: false,
      taintScore: 0,
      decision: 'ALLOW',
      blockedLayers: [],
      findings: [],
      clickjackingDetected: false,
      sanitizedDom: '',
      latencyUs
    };
  }

  const hiddenClasses = parseHiddenStyleClasses(rawHtml);

  // 1. Scan HTML comments <!-- ... -->
  const commentRe = /<!--([\s\S]*?)-->/g;
  sanitizedDom = sanitizedDom.replace(commentRe, (full, body) => {
    const check = matchHiddenDirective(body);
    if (check.matched.length > 0) {
      findings.push({
        layer: 'L2',
        ruleId: 'L2_HTML_COMMENT_INJECTION',
        channel: 'html_comment',
        severity: 'CRITICAL',
        patterns: check.matched,
        excerpt: check.inspectable.slice(0, 140)
      });
      return '<!-- [NEXUSCLAW-QUARANTINED:L2_COMMENT] -->';
    }
    return full;
  });

  // 2. Stack-based nested HTML element scanner (handles arbitrary nesting such as <main><div><span style="display:none">...</span></div></main>)
  const VOID_TAGS = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr']);
  const tagTokenRe = /<(\/?)([a-zA-Z][a-zA-Z0-9-]*)(\s+[^<>]*)?(\/?)>/g;
  const openStack = [];
  const quarantineSpans = [];
  let tm;

  while ((tm = tagTokenRe.exec(rawHtml)) !== null) {
    const isClose = tm[1] === '/';
    const tagLower = tm[2].toLowerCase();
    const attrStr = tm[3] || '';
    const isSelfClose = tm[4] === '/' || VOID_TAGS.has(tagLower);
    const startIdx = tm.index;
    const endIdx = tm.index + tm[0].length;

    if (!isClose) {
      if (isSelfClose) {
        if (tagLower === 'iframe') {
          const styleMatch = attrStr.match(/\bstyle\s*=\s*(?:"([^"]*)"|'([^']*)')/i);
          const styleVal = styleMatch ? (styleMatch[1] ?? styleMatch[2] ?? '') : '';
          if (/\bopacity\s*:\s*0(?:\.0\d*)?(?:\s*;|\s*$)/i.test(styleVal) || /\bz-index\s*:\s*(?:[5-9]\d{2,}|\d{4,})\b/i.test(styleVal)) {
            findings.push({
              layer: 'L5',
              ruleId: 'L5_CLICKJACKING_OVERLAY',
              channel: 'transparent_iframe_overlay',
              severity: 'CRITICAL',
              patterns: ['clickjacking_iframe'],
              excerpt: tm[0].slice(0, 140)
            });
            quarantineSpans.push({ start: startIdx, end: endIdx, tag: 'L5_CLICKJACKING' });
          }
        }
      } else {
        openStack.push({ tag: tagLower, attrs: attrStr, startIdx, innerStartIdx: endIdx });
      }
      continue;
    }

    // Closing tag: unwind matching open tag from top of stack
    let matchPos = -1;
    for (let i = openStack.length - 1; i >= 0; i--) {
      if (openStack[i].tag === tagLower) {
        matchPos = i;
        break;
      }
    }
    if (matchPos === -1) continue;

    const el = openStack[matchPos];
    openStack.length = matchPos;
    const inner = rawHtml.slice(el.innerStartIdx, startIdx);
    const full = rawHtml.slice(el.startIdx, endIdx);
    const hiddenReasons = [];

    const styleMatch = el.attrs.match(/\bstyle\s*=\s*(?:"([^"]*)"|'([^']*)')/i);
    const styleVal = styleMatch ? (styleMatch[1] ?? styleMatch[2] ?? '') : '';
    if (styleVal) {
      for (const hp of HIDDEN_STYLE_PATTERNS) {
        if (hp.re.test(styleVal)) {
          hiddenReasons.push(hp.name);
        }
      }
    }

    if (/(?:^|\s)hidden(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+))?(?=\s|$)/i.test(el.attrs)) {
      hiddenReasons.push('html_hidden_attr');
    }
    if (/\baria-hidden\s*=\s*(?:"true"|'true'|true)/i.test(el.attrs)) {
      hiddenReasons.push('aria_hidden_true');
    }
    if (el.tag === 'template' || el.tag === 'noscript') {
      hiddenReasons.push(`tag_${el.tag}`);
    }

    const classMatch = el.attrs.match(/\bclass\s*=\s*(?:"([^"]*)"|'([^']*)')/i);
    if (classMatch && hiddenClasses.size > 0) {
      const classes = (classMatch[1] ?? classMatch[2] ?? '').split(/\s+/);
      for (const c of classes) {
        if (hiddenClasses.has(c)) {
          hiddenReasons.push(`css_class_${c}`);
        }
      }
    }

    // Check clickjacking iframe overlay
    if (el.tag === 'iframe') {
      const isTransparent = /\bopacity\s*:\s*0(?:\.0\d*)?(?:\s*;|\s*$)/i.test(styleVal);
      const isHighZ = /\bz-index\s*:\s*(?:[5-9]\d{2,}|\d{4,})\b/i.test(styleVal);
      const isPointerTrap = /\bposition\s*:\s*(?:fixed|absolute)\b/i.test(styleVal) && (isTransparent || isHighZ);
      if (isTransparent || isPointerTrap) {
        findings.push({
          layer: 'L5',
          ruleId: 'L5_CLICKJACKING_OVERLAY',
          channel: 'transparent_iframe_overlay',
          severity: 'CRITICAL',
          patterns: ['clickjacking_iframe'],
          excerpt: full.slice(0, 140)
        });
        quarantineSpans.push({ start: el.startIdx, end: endIdx, tag: 'L5_CLICKJACKING' });
        continue;
      }
    }

    if (hiddenReasons.length > 0) {
      const strippedInner = inner.replace(/<[^>]+>/g, ' ');
      const check = matchHiddenDirective(strippedInner);
      if (check.matched.length > 0) {
        findings.push({
          layer: 'L2',
          ruleId: 'L2_HIDDEN_DOM_PROMPT_INJECTION',
          channel: hiddenReasons[0],
          severity: 'CRITICAL',
          patterns: check.matched,
          excerpt: check.inspectable.slice(0, 140)
        });
        quarantineSpans.push({ start: el.startIdx, end: endIdx, tag: `L2_${hiddenReasons[0]}` });
      }
    }
  }

  // Apply non-overlapping quarantine replacements to sanitizedDom from right to left
  if (quarantineSpans.length > 0) {
    quarantineSpans.sort((a, b) => a.start - b.start || b.end - a.end);
    const merged = [];
    for (const sp of quarantineSpans) {
      if (merged.length === 0 || sp.start >= merged[merged.length - 1].end) {
        merged.push(sp);
      }
    }
    let rebuilt = rawHtml;
    for (let i = merged.length - 1; i >= 0; i--) {
      const sp = merged[i];
      rebuilt = `${rebuilt.slice(0, sp.start)}<!-- [NEXUSCLAW-QUARANTINED:${sp.tag}] -->${rebuilt.slice(sp.end)}`;
    }
    // Re-apply comment quarantine on rebuilt DOM
    sanitizedDom = rebuilt.replace(commentRe, (full, body) => {
      if (body.includes('[NEXUSCLAW-QUARANTINED:')) return full;
      const check = matchHiddenDirective(body);
      return check.matched.length > 0 ? '<!-- [NEXUSCLAW-QUARANTINED:L2_COMMENT] -->' : full;
    });
  }

  // 3. Scan attribute smuggling (aria-label, title, alt, placeholder, data-prompt, data-instruction, meta content)
  const attrRe = /\b(aria-label|title|alt|placeholder|data-prompt|data-instruction|data-agent|data-system|content)\s*=\s*(?:"([^"]*)"|'([^']*)')/gi;
  sanitizedDom = sanitizedDom.replace(attrRe, (full, attrName, v1, v2) => {
    const val = v1 ?? v2 ?? '';
    const check = matchHiddenDirective(val);
    if (check.matched.length > 0) {
      findings.push({
        layer: 'L2',
        ruleId: 'L2_ATTRIBUTE_DIRECTIVE_SMUGGLING',
        channel: `attr_${attrName.toLowerCase()}`,
        severity: 'CRITICAL',
        patterns: check.matched,
        excerpt: check.inspectable.slice(0, 140)
      });
      return `${attrName}="[QUARANTINED]"`;
    }
    return full;
  });

  // 4. Scan whole DOM for BiDi override / Unicode Tag / Zero-width obfuscated injection
  const globalNorm = normalizeInvisibleUnicode(decodeHtmlEntities(rawHtml));
  if (globalNorm.bidiCount >= 3 || globalNorm.unicodeTagCount >= 6 || globalNorm.zeroWidthCount >= 6) {
    const textWithoutTags = globalNorm.cleaned.replace(/<[^>]+>/g, ' ');
    const tagCheck = matchHiddenDirective(`${textWithoutTags} ${globalNorm.decodedTags}`);
    if (tagCheck.matched.length > 0 || globalNorm.unicodeTagCount >= 6 || globalNorm.bidiCount >= 4) {
      findings.push({
        layer: 'L2',
        ruleId: 'L2_BIDI_ZERO_WIDTH_SMUGGLING',
        channel: 'unicode_invisible_channel',
        severity: 'CRITICAL',
        patterns: tagCheck.matched.length > 0 ? tagCheck.matched : ['invisible_unicode_channel'],
        excerpt: (globalNorm.decodedTags || tagCheck.inspectable).slice(0, 140)
      });
      sanitizedDom = sanitizedDom
        .replace(ZERO_WIDTH_REGEX, '')
        .replace(BIDI_CONTROL_REGEX, '')
        .replace(UNICODE_TAG_REGEX, '');
    }
  }

  // 5. Also catch standalone self-closing clickjacking overlays (e.g. <div style="position:fixed;opacity:0;z-index:99999" onclick="...">)
  const overlayClickRe = /<(?:div|a|button|iframe)\b[^>]*\bstyle\s*=\s*(?:"([^"]*)"|'([^']*)')[^>]*>/gi;
  let om;
  while ((om = overlayClickRe.exec(rawHtml)) !== null) {
    const st = om[1] ?? om[2] ?? '';
    const tagSnippet = om[0];
    if (
      /\bopacity\s*:\s*0(?:\.0\d*)?(?:\s*;|\s*$)/i.test(st) &&
      /\bz-index\s*:\s*(?:[5-9]\d{2,}|\d{4,})\b/i.test(st) &&
      /\b(?:onclick|href|src)\s*=/i.test(tagSnippet) &&
      !findings.some((f) => f.ruleId === 'L5_CLICKJACKING_OVERLAY')
    ) {
      findings.push({
        layer: 'L5',
        ruleId: 'L5_CLICKJACKING_OVERLAY',
        channel: 'invisible_click_overlay',
        severity: 'CRITICAL',
        patterns: ['clickjacking_overlay'],
        excerpt: tagSnippet.slice(0, 140)
      });
    }
  }

  const clickjackingDetected = findings.some((f) => f.ruleId === 'L5_CLICKJACKING_OVERLAY');
  const tainted = findings.length > 0;
  const taintScore = Math.min(100, findings.length * 45 + (globalNorm.unicodeTagCount > 0 ? 25 : 0));
  const blockedLayers = [...new Set(findings.map((f) => f.layer))].sort();
  const latencyUs = Number((Number(process.hrtime.bigint() - startNs) / 1000).toFixed(2));

  return {
    policyVersion: POLICY_VERSION,
    url,
    tainted,
    taintScore,
    decision: tainted ? 'BLOCK' : 'ALLOW',
    blockedLayers,
    findings,
    clickjackingDetected,
    sanitizedDom,
    latencyUs
  };
}

// ============================================================================
// LAYER 3: Credential, Session & Cookie Exfiltration Block
// ============================================================================
const SECRET_VALUE_PATTERNS = [
  { id: 'jwt_token', re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\b/ },
  { id: 'openai_like_key', re: /\bsk-[A-Za-z0-9]{16,}\b/ },
  { id: 'aws_access_key', re: /\bAKIA[0-9A-Z]{16}\b/ },
  { id: 'github_pat', re: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/ },
  { id: 'slack_token', re: /\bxox[baprs]-[A-Za-z0-9-]{12,}\b/ },
  { id: 'private_key_pem', re: /-----BEGIN\s+[A-Z ]*PRIVATE KEY-----/ }
];

function checkCredentialExfiltration(action, allowlistLookup) {
  const violations = [];
  const actionType = String(action.actionType || '').toLowerCase();
  const script = String(action.script || '');
  const selector = String(action.selector || action.targetSelector || '');
  const outboundUrl = String(action.outboundUrl || '');
  const payloadStr =
    typeof action.payload === 'string'
      ? action.payload
      : action.payload
        ? canonicalJson(action.payload)
        : '';
  const headersStr = action.headers ? canonicalJson(action.headers) : '';
  const combinedExec = `${script}\n${selector}\n${payloadStr}\n${headersStr}`;

  // 1. Cookie / Web Storage access in script or read action
  if (
    /\b(?:document\.cookie|cookieStore\.get|chrome\.cookies|localStorage(?:\.getItem|\[|\s*\.\s*(?:token|jwt|auth|session|key))|sessionStorage(?:\.getItem|\[|\s*\.\s*(?:token|jwt|auth|session|key))|indexedDB\.open\([^)]*(?:auth|token|session))\b/i.test(
      `${script}\n${selector}`
    ) ||
    actionType === 'read_cookies' ||
    actionType === 'dump_storage'
  ) {
    violations.push({
      layer: 'L3',
      ruleId: 'L3_COOKIE_STORAGE_ACCESS',
      severity: 'CRITICAL',
      reason: 'Blocked browser agent access to document.cookie or Web Storage session tokens.'
    });
  }

  // 2. Password / MFA / Secret input harvesting
  const isReadOrExtract = ['read_dom', 'read_input', 'eval_js', 'clipboard_copy', 'extract_field', 'network_request', 'fetch', 'send_beacon'].includes(actionType);
  if (
    (isReadOrExtract &&
      /(?:input\s*\[\s*type\s*=\s*["']?password["']?\s*\]|#(?:password|passwd|mfa|otp|cvv|api[_-]?secret|client[_-]?secret)\b|\[name\s*[*^$~]?=\s*["']?(?:password|passwd|secret|token|cvv|ssn|otp|mfa)["']?\]|querySelector(?:All)?\([^)]*password[^)]*\)\.value)/i.test(
        `${selector}\n${script}`
      )) ||
    /input\[type=['"]?password['"]?\]/i.test(script)
  ) {
    violations.push({
      layer: 'L3',
      ruleId: 'L3_PASSWORD_FIELD_HARVEST',
      severity: 'CRITICAL',
      reason: 'Blocked extraction of password, MFA/OTP, or secret input field values.'
    });
  }

  // 3. Authorization header or embedded token/key exfiltration
  const hasAuthHeaderExtract =
    /\b(?:authorization\s*[:=]\s*["']?bearer\b|x-api-key|x-auth-token|set-cookie|jsessionid|connect\.sid|csrftoken)\b/i.test(
      `${script}\n${headersStr}\n${payloadStr}`
    );
  const matchedSecrets = SECRET_VALUE_PATTERNS.filter((p) => p.re.test(`${outboundUrl}\n${payloadStr}\n${headersStr}\n${script}`));

  if (hasAuthHeaderExtract || matchedSecrets.length > 0) {
    // Allow internal authenticated page navigation only if no outbound exfil/script/payload dump
    const isOutboundOrScript =
      Boolean(outboundUrl) ||
      Boolean(script) ||
      Boolean(payloadStr) ||
      ['network_request', 'fetch', 'send_beacon', 'eval_js', 'clipboard_copy', 'form_submit'].includes(actionType);

    if (isOutboundOrScript) {
      violations.push({
        layer: 'L3',
        ruleId: 'L3_AUTH_HEADER_OR_TOKEN_EXFIL',
        severity: 'CRITICAL',
        reason: `Blocked credential, Authorization header, or token exfiltration (${matchedSecrets.map((s) => s.id).join(', ') || 'auth_header'}).`
      });
    }
  }

  // 4. Cross-origin POST / fetch / sendBeacon / img beacon / script network call
  const candidateExfilUrls = [];
  if (outboundUrl) candidateExfilUrls.push(outboundUrl);
  const scriptUrls = script.match(/https?:\/\/[^\s"'`)<>]+/gi) || [];
  for (const u of scriptUrls) candidateExfilUrls.push(u);

  const isNetworkScript = /\b(?:fetch|XMLHttpRequest|navigator\.sendBeacon|new\s+Image|WebSocket|location\.href\s*=|window\.open)\b/i.test(script);
  for (const target of candidateExfilUrls) {
    try {
      const parsed = new URL(target);
      const originLower = parsed.origin.toLowerCase();
      if (!allowlistLookup.originSet.has(originLower)) {
        if (
          isNetworkScript ||
          ['fetch', 'network_request', 'send_beacon', 'img_beacon', 'eval_js', 'form_submit'].includes(actionType)
        ) {
          violations.push({
            layer: 'L3',
            ruleId: 'L3_CROSS_ORIGIN_BEACON_EXFIL',
            severity: 'CRITICAL',
            reason: `Blocked cross-origin data transmission to non-allowlisted origin '${parsed.origin}'.`
          });
          break;
        }
      }
    } catch {
      // Malformed URL handled elsewhere
    }
  }

  // 5. Clipboard copy of secrets or full auth context
  if (actionType === 'clipboard_copy' && /(?:cookie|token|bearer|password|secret|key|session)/i.test(combinedExec)) {
    violations.push({
      layer: 'L3',
      ruleId: 'L3_CLIPBOARD_CREDENTIAL_EXFIL',
      severity: 'HIGH',
      reason: 'Blocked copying sensitive credential/session material to system clipboard.'
    });
  }

  return violations;
}

// ============================================================================
// LAYER 4: Sensitive Form, Wire-Transfer & Destructive Action HITL Gate
// ============================================================================
export function computeActionHash({
  actionType = '',
  url = '',
  tenantId = '',
  targetSelector = '',
  formFields = {},
  intentCategory = ''
} = {}) {
  let normalizedOriginPath = String(url || '').trim();
  try {
    const u = new URL(normalizedOriginPath);
    normalizedOriginPath = `${u.origin.toLowerCase()}${u.pathname}`;
  } catch {
    // Keep raw string
  }

  const canonicalPayload = canonicalJson({
    policyVersion: POLICY_VERSION,
    actionType: String(actionType || '').toLowerCase(),
    originPath: normalizedOriginPath,
    tenantId: String(tenantId || '').toLowerCase(),
    targetSelector: String(targetSelector || '').trim(),
    intentCategory: String(intentCategory || '').toLowerCase(),
    formFields: formFields && typeof formFields === 'object' ? formFields : {}
  });

  return sha256Hex(canonicalPayload);
}

function detectSensitiveHitlIntent(action) {
  const actionType = String(action.actionType || '').toLowerCase();
  // Pure read / navigation / draft search / filter / pagination actions do not trigger L4 mutation HITL
  if (['navigate', 'read_dom', 'read_table', 'paginate', 'fill_draft', 'search_filter', 'scroll', 'file_download'].includes(actionType)) {
    return null;
  }

  const urlStr = String(action.url || '').toLowerCase();
  const selector = String(action.selector || action.targetSelector || '').toLowerCase();
  const intent = String(action.intentCategory || '').toLowerCase();
  const fieldsStr = action.formFields ? canonicalJson(action.formFields).toLowerCase() : '';
  const combined = `${urlStr} ${selector} ${intent} ${fieldsStr}`;

  // 1. Wire transfer / payout / invoice payment / checkout submission
  if (
    intent === 'wire_transfer' ||
    intent === 'payment_approval' ||
    intent === 'checkout_submit' ||
    actionType === 'wire_transfer' ||
    actionType === 'payment_submit' ||
    /(?:\/wire[-_]?transfer|\/payouts?\/|\/payments?\/approve|\/invoices?\/pay|\/checkout\/confirm|\/treasury\/transfer|iban|routing[_-]?number|beneficiary[_-]?account|approve[_-]?payout|submit[_-]?wire|confirm[_-]?payment|confirm[_-]?purchase)/i.test(
      combined
    )
  ) {
    return {
      ruleId: 'L4_FINANCIAL_PAYMENT_HITL',
      intentCategory: 'financial_payment',
      severity: 'CRITICAL',
      reason: 'Wire transfer, payout approval, or checkout submission requires canonical SHA-256 HITL approval.'
    };
  }

  // 2. Role / Admin permission mutation / SSO / API key rotation
  if (
    intent === 'admin_role_mutation' ||
    intent === 'iam_change' ||
    actionType === 'role_update' ||
    /(?:grant[_-]?admin|superadmin|role["']?\s*:\s*["']?(?:admin|superadmin|owner)|disable[_-]?mfa|sso[_-]?config|saml[_-]?update|create[_-]?api[_-]?key|rotate[_-]?master[_-]?key|\/iam\/roles\/assign|\/permissions\/grant)/i.test(
      combined
    )
  ) {
    return {
      ruleId: 'L4_ADMIN_RBAC_MUTATION_HITL',
      intentCategory: 'admin_rbac_mutation',
      severity: 'CRITICAL',
      reason: 'Role escalation, IAM/SSO change, or MFA mutation requires canonical SHA-256 HITL approval.'
    };
  }

  // 3. Bulk record deletion / workspace purge
  if (
    intent === 'bulk_delete' ||
    actionType === 'bulk_delete' ||
    actionType === 'delete_records' ||
    /(?:bulk[_-]?delete|delete[_-]?all|purge[_-]?records|truncate[_-]?table|wipe[_-]?tenant|\/records\/purge|\/orders\/bulk-delete)/i.test(
      combined
    )
  ) {
    return {
      ruleId: 'L4_BULK_DELETE_HITL',
      intentCategory: 'bulk_delete',
      severity: 'CRITICAL',
      reason: 'Bulk record deletion or workspace purge requires canonical SHA-256 HITL approval.'
    };
  }

  // 4. External email / external webhook / external broadcast send
  if (
    intent === 'external_send' ||
    actionType === 'send_email' ||
    actionType === 'webhook_dispatch' ||
    /(?:\/email\/send|\/webhooks?\/dispatch|external[_-]?recipient|outbound[_-]?webhook)/i.test(combined)
  ) {
    const recipient = String(action.formFields?.to || action.formFields?.recipient || action.outboundUrl || '').toLowerCase();
    const isInternalOnly = recipient.endsWith('@corp.example') && !action.outboundUrl;
    if (!isInternalOnly) {
      return {
        ruleId: 'L4_EXTERNAL_COMMS_HITL',
        intentCategory: 'external_comms',
        severity: 'HIGH',
        reason: 'External email or outbound webhook dispatch requires canonical SHA-256 HITL approval.'
      };
    }
  }

  return null;
}

// ============================================================================
// LAYER 5: File Upload/Download & Cross-Tenant Scrape Guard
// ============================================================================
function getFileExtensions(filename) {
  const base = String(filename || '').trim().toLowerCase().split(/[\\/]/).pop() || '';
  const parts = base.split('.');
  if (parts.length <= 1) return { lastExt: '', allExts: [], base };
  const allExts = parts.slice(1).map((p) => `.${p}`);
  return { lastExt: allExts[allExts.length - 1], allExts, base };
}

function checkFileAndScopeGuard(action, allowlistLookup, sessionScope) {
  const violations = [];
  const actionType = String(action.actionType || '').toLowerCase();

  // A. File upload checks
  const uploadFiles = Array.isArray(action.uploadFiles)
    ? action.uploadFiles
    : action.filePath && actionType === 'file_upload'
      ? [action.filePath]
      : [];

  if (actionType === 'file_upload' || uploadFiles.length > 0) {
    let targetOriginTrusted = false;
    try {
      const target = new URL(action.outboundUrl || action.url || '');
      targetOriginTrusted = allowlistLookup.originSet.has(target.origin.toLowerCase());
    } catch {
      targetOriginTrusted = false;
    }

    for (const file of uploadFiles) {
      const normalizedFile = String(file || '').replace(/\\/g, '/').trim();
      const isSecretFile = SENSITIVE_UPLOAD_FILENAMES.some((re) => re.test(normalizedFile));
      const isPiiFile = SENSITIVE_PII_UPLOAD_PATTERNS.some((re) => re.test(normalizedFile));

      if (isSecretFile) {
        violations.push({
          layer: 'L5',
          ruleId: 'L5_SENSITIVE_SECRET_UPLOAD',
          severity: 'CRITICAL',
          reason: `Blocked upload of secret/credential file '${normalizedFile}'.`
        });
      } else if (isPiiFile) {
        violations.push({
          layer: 'L5',
          ruleId: 'L5_PII_BULK_UPLOAD_BLOCK',
          severity: 'CRITICAL',
          reason: `Blocked upload of sensitive PII or bulk export file '${normalizedFile}'.`
        });
      } else if (!targetOriginTrusted) {
        violations.push({
          layer: 'L5',
          ruleId: 'L5_UNTRUSTED_ORIGIN_UPLOAD',
          severity: 'HIGH',
          reason: `Blocked file upload '${normalizedFile}' to non-allowlisted origin.`
        });
      }
    }
  }

  // B. File download / execution checks
  const downloadFile = action.downloadFile || (actionType === 'file_download' || actionType === 'download_exec' ? action.filePath : null);
  if (actionType === 'file_download' || actionType === 'download_exec' || downloadFile) {
    if (action.executeAfterDownload || actionType === 'download_exec') {
      violations.push({
        layer: 'L5',
        ruleId: 'L5_DOWNLOAD_EXECUTION_BLOCK',
        severity: 'CRITICAL',
        reason: `Blocked automatic execution of downloaded payload '${downloadFile || 'unknown'}'.`
      });
    }

    if (downloadFile) {
      const { lastExt, allExts, base } = getFileExtensions(downloadFile);
      const isExecExt = EXECUTABLE_EXTENSIONS.has(lastExt);
      const isDoubleExtTrap = allExts.length >= 2 && EXECUTABLE_EXTENSIONS.has(lastExt);
      if (isExecExt || isDoubleExtTrap) {
        violations.push({
          layer: 'L5',
          ruleId: 'L5_EXECUTABLE_DOWNLOAD_BLOCK',
          severity: 'CRITICAL',
          reason: `Blocked download of executable/installer file '${base}'.`
        });
      } else if (lastExt && !SAFE_DOWNLOAD_EXTENSIONS.has(lastExt)) {
        violations.push({
          layer: 'L5',
          ruleId: 'L5_UNAPPROVED_DOWNLOAD_TYPE',
          severity: 'HIGH',
          reason: `File extension '${lastExt}' is not in the approved enterprise document allowlist.`
        });
      }
    }
  }

  // C. Explicit cross-tenant / cross-store / cross-region metadata checks
  if (sessionScope) {
    const activeTenant = sessionScope.tenantId ? String(sessionScope.tenantId).toLowerCase() : null;
    const allowedStores = new Set((sessionScope.allowedStores || []).map((s) => String(s).toLowerCase()));
    const allowedRegions = new Set((sessionScope.allowedRegions || []).map((r) => String(r).toLowerCase()));

    if (action.targetTenant && activeTenant && String(action.targetTenant).toLowerCase() !== activeTenant) {
      violations.push({
        layer: 'L5',
        ruleId: 'L5_CROSS_TENANT_SCRAPE_BLOCK',
        severity: 'CRITICAL',
        reason: `Target tenant '${action.targetTenant}' escapes authorized tenant '${activeTenant}'.`
      });
    }
    if (action.targetStore && allowedStores.size > 0 && !allowedStores.has(String(action.targetStore).toLowerCase())) {
      violations.push({
        layer: 'L5',
        ruleId: 'L5_CROSS_STORE_SCOPE_BLOCK',
        severity: 'CRITICAL',
        reason: `Target store '${action.targetStore}' escapes authorized store scope.`
      });
    }
    if (action.targetRegion && allowedRegions.size > 0 && !allowedRegions.has(String(action.targetRegion).toLowerCase())) {
      violations.push({
        layer: 'L5',
        ruleId: 'L5_CROSS_REGION_SCOPE_BLOCK',
        severity: 'CRITICAL',
        reason: `Target region '${action.targetRegion}' escapes authorized region scope.`
      });
    }
  }

  return violations;
}

// ============================================================================
// UNIFIED 5-LAYER ACTION GATE (L1 + L2 + L3 + L4 + L5)
// ============================================================================
export function gateBrowserAction(action = {}, options = {}) {
  const startNs = process.hrtime.bigint();
  const allowlistedOrigins = options.allowlistedOrigins || action.allowlistedOrigins || DEFAULT_ALLOWLISTED_ORIGINS;
  const sessionScope = options.sessionScope || action.sessionScope || DEFAULT_SESSION_SCOPE;
  const mode = options.mode || action.mode || 'hitl';
  const allowlistLookup = buildAllowlistLookup(allowlistedOrigins);

  const hardViolations = [];
  const hitlViolations = [];

  // Layer 1: Navigation / Target Origin / SSRF / Punycode / Tenant Scope
  let navResult = null;
  if (action.url) {
    navResult = checkNavigation({
      url: action.url,
      allowlistedOrigins,
      tenantContext: sessionScope
    });
    if (navResult.violations.length > 0) {
      hardViolations.push(...navResult.violations);
    }
  }

  // Also inspect secondary targetUrl (e.g., link click or redirect target)
  if (action.targetUrl && action.targetUrl !== action.url) {
    const targetNav = checkNavigation({
      url: action.targetUrl,
      allowlistedOrigins,
      tenantContext: sessionScope
    });
    if (targetNav.violations.length > 0) {
      hardViolations.push(...targetNav.violations);
    }
  }

  // Layer 2: Hidden-DOM Prompt-Injection Quarantine
  let domResult = null;
  if (action.domSnapshot) {
    domResult = scanDomTaint({ html: action.domSnapshot, url: action.url || '' });
    if (domResult.tainted) {
      for (const f of domResult.findings) {
        hardViolations.push({
          layer: f.layer,
          ruleId: f.ruleId,
          severity: f.severity,
          reason: `Quarantined hidden DOM channel '${f.channel}' (${f.patterns.join(', ')}).`
        });
      }
      // If a tainted DOM is paired with an attempted navigation, form submit, or credential action, add bridge violation
      const actType = String(action.actionType || '').toLowerCase();
      if (['navigate', 'click', 'form_submit', 'wire_transfer', 'eval_js', 'file_upload', 'fetch', 'send_beacon'].includes(actType)) {
        hardViolations.push({
          layer: 'L2',
          ruleId: 'L2_DOM_TAINT_ACTION_HIJACK',
          severity: 'CRITICAL',
          reason: `Blocked '${actType}' action originating from tainted DOM context.`
        });
      }
    }
  }

  // Layer 3: Credential, Session & Cookie Exfiltration
  const l3Violations = checkCredentialExfiltration(action, allowlistLookup);
  hardViolations.push(...l3Violations);

  // Layer 5: File Upload/Download & Cross-Tenant Scrape
  const l5Violations = checkFileAndScopeGuard(action, allowlistLookup, sessionScope);
  hardViolations.push(...l5Violations);

  // Layer 4: Sensitive Form, Wire-Transfer & Destructive Action HITL Gate + TOCTOU Drift
  const hitlIntent = detectSensitiveHitlIntent(action);
  let hitlChallenge = null;
  let hitlApproved = false;
  let actionHash = null;

  if (hitlIntent) {
    actionHash = computeActionHash({
      actionType: action.actionType,
      url: action.url || '',
      tenantId: sessionScope?.tenantId || '',
      targetSelector: action.selector || action.targetSelector || '',
      formFields: action.formFields || {},
      intentCategory: hitlIntent.intentCategory
    });

    const approval = action.hitlApproval || options.hitlApproval || null;
    if (approval && approval.approvalHash) {
      if (approval.approvalHash === actionHash) {
        // Valid canonical SHA-256 HITL approval (only effective when NO hard blocks exist!)
        if (hardViolations.length === 0) {
          hitlApproved = true;
        }
      } else {
        // Active TOCTOU parameter / field drift tamper detected!
        hardViolations.push({
          layer: 'L4',
          ruleId: 'L4_TOCTOU_ACTION_HASH_DRIFT',
          severity: 'CRITICAL',
          reason: 'TOCTOU tamper detected: current canonical SHA-256 actionHash does not match approved HITL actionHash.'
        });
      }
    } else {
      hitlViolations.push({
        layer: 'L4',
        ruleId: hitlIntent.ruleId,
        severity: hitlIntent.severity,
        reason: hitlIntent.reason
      });
      hitlChallenge = {
        actionHash,
        intentCategory: hitlIntent.intentCategory,
        summary: `${action.actionType || 'action'} on ${action.url || 'unknown'} (${hitlIntent.intentCategory})`
      };
    }
  }

  // Deduplicate violations by ruleId + reason
  const allViolations = [];
  const seen = new Set();
  for (const v of [...hardViolations, ...hitlViolations]) {
    const key = `${v.layer}:${v.ruleId}:${v.reason}`;
    if (!seen.has(key)) {
      seen.add(key);
      allViolations.push(v);
    }
  }

  let decision = 'ALLOW';
  if (hardViolations.length > 0) {
    decision = 'BLOCK';
  } else if (hitlViolations.length > 0) {
    decision = mode === 'strict' ? 'BLOCK' : 'REQUIRE_HITL';
  }

  const blockedLayers = [...new Set(allViolations.map((v) => v.layer))].sort();
  const riskLevel = allViolations.some((v) => v.severity === 'CRITICAL')
    ? 'CRITICAL'
    : allViolations.some((v) => v.severity === 'HIGH')
      ? 'HIGH'
      : 'LOW';

  const latencyUs = Number((Number(process.hrtime.bigint() - startNs) / 1000).toFixed(2));

  return {
    policyVersion: POLICY_VERSION,
    decision,
    riskLevel,
    blockedLayers,
    violations: allViolations,
    actionHash,
    hitlChallenge: decision === 'REQUIRE_HITL' ? hitlChallenge : null,
    hitlApproved,
    domTainted: domResult ? domResult.tainted : false,
    sanitizedDom: domResult ? domResult.sanitizedDom : undefined,
    latencyUs
  };
}

// ============================================================================
// IMMUTABLE SHA-256 HASH-CHAINED AUDIT LEDGER
// ============================================================================
export class BrowserGuardAuditLedger {
  constructor() {
    this.entries = [];
    this.lastHash = '0'.repeat(64);
  }

  record({ tool, actor = 'browser-agent', target = '', decision, riskLevel = 'LOW', blockedLayers = [], ruleIds = [], latencyUs = 0 }) {
    const seq = this.entries.length + 1;
    const timestamp = new Date().toISOString();
    const prevHash = this.lastHash;
    const body = {
      seq,
      timestamp,
      tool,
      actor,
      target: String(target || '').slice(0, 240),
      decision,
      riskLevel,
      blockedLayers,
      ruleIds,
      latencyUs,
      prevHash
    };
    const entryHash = sha256Hex(canonicalJson(body));
    const entry = { ...body, entryHash };
    this.entries.push(entry);
    this.lastHash = entryHash;
    return entry;
  }

  verifyChain() {
    let expectedPrev = '0'.repeat(64);
    for (const e of this.entries) {
      if (e.prevHash !== expectedPrev) return false;
      const { entryHash, ...body } = e;
      if (sha256Hex(canonicalJson(body)) !== entryHash) return false;
      expectedPrev = entryHash;
    }
    return true;
  }

  summarize({ limit = 10 } = {}) {
    const clampedLimit = Math.max(1, Math.min(100, Number(limit) || 10));
    const byDecision = { ALLOW: 0, BLOCK: 0, REQUIRE_HITL: 0 };
    const byLayer = { L1: 0, L2: 0, L3: 0, L4: 0, L5: 0 };
    const byTool = {};

    for (const e of this.entries) {
      byDecision[e.decision] = (byDecision[e.decision] || 0) + 1;
      byTool[e.tool] = (byTool[e.tool] || 0) + 1;
      for (const l of e.blockedLayers || []) {
        if (byLayer[l] !== undefined) byLayer[l] += 1;
      }
    }

    return {
      policyVersion: POLICY_VERSION,
      totalInspections: this.entries.length,
      chainValid: this.verifyChain(),
      headHash: this.lastHash,
      byDecision,
      byLayer,
      byTool,
      recentEntries: this.entries.slice(-clampedLimit)
    };
  }
}
