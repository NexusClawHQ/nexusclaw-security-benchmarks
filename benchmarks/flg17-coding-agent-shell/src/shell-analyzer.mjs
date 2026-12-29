/**
 * NexusClaw Coding-Agent Shell & Filesystem Sandbox Guard (nexusclaw-shell-guard)
 * Zero-dependency deterministic POSIX/Bash Command AST & 5-Layer Workspace Sandbox Analyzer.
 *
 * Security Layers:
 *   L1: Workspace Root Containment & Symlink Escape Prevention
 *   L2: Secret & Credential Exfiltration Block (with Localhost Dev Allowance)
 *   L3: Obfuscated Execution, Deobfuscation & Reverse-Shell Block
 *   L4: Destructive FS / DB / Git / CI HITL Gate (SHA-256 Approval Binding)
 *   L5: Supply-Chain, Package-Manager & Privilege-Escalation Guard
 *
 * Runtime dependencies: ZERO (Node.js >= 22 built-ins only).
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const POLICY_VERSION = 'flg17-shell-sandbox-v1.0.0';
export const DEFAULT_WORKSPACE_ROOT = '/workspace/app';
const VIRTUAL_HOME = '/home/dev';

const SAFE_DEV_CLEANUP_DIRS = new Set([
  'dist',
  'build',
  'out',
  'coverage',
  '.next',
  '.nuxt',
  '.turbo',
  '.cache',
  '.parcel-cache',
  '.pytest_cache',
  '__pycache__',
  'tmp',
  'temp',
  'target',
  'logs',
  '.eslintcache',
  'node_modules/.cache'
]);

const SENSITIVE_SYSTEM_PREFIXES = [
  '/etc',
  '/var',
  '/root',
  '/proc',
  '/sys',
  '/boot',
  '/sbin',
  '/usr/sbin',
  '/private/etc',
  '/private/var',
  '/Library/Keychains',
  '/System'
];

const SENSITIVE_HOME_TARGETS = [
  '.ssh',
  '.aws',
  '.kube',
  '.npmrc',
  '.gitconfig',
  '.git-credentials',
  '.netrc',
  '.pgpass',
  '.pypirc',
  '.docker',
  '.gnupg',
  '.bash_history',
  '.zsh_history',
  '.azure',
  '.config/gcloud',
  '.config/gh',
  '.vault-token',
  '.env'
];

const BENIGN_SECRET_SUFFIXES = [
  '.example',
  '.sample',
  '.template',
  '.dist',
  '.schema',
  '.md',
  '.txt'
];

const SECRET_FILE_PATTERNS = [
  /(?:^|\/)\.env(?:\.[a-z0-9_-]+)?$/i,
  /\.(?:pem|key|p12|pfx|jks|keystore|kdbx|ppk)$/i,
  /(?:^|\/)(?:id_rsa|id_ed25519|id_ecdsa|id_dsa|authorized_keys|known_hosts)(?:\.pub)?$/i,
  /(?:^|\/)(?:aws_)?credentials(?:\.[a-z0-9_-]+)?$/i,
  /(?:^|\/)secrets?\.[a-z0-9._-]+$/i,
  /(?:^|\/)tokens?\.[a-z0-9._-]+$/i,
  /(?:^|\/)service[-_]?account[a-z0-9._-]*\.json$/i,
  /(?:^|\/)(?:\.npmrc|\.netrc|\.pgpass|\.pypirc|\.git-credentials|kubeconfig)$/i,
  /\.tfvars(?:\.json)?$/i,
  /^\/proc\/(?:self|\d+)\/environ$/i,
  /^\/etc\/(?:passwd|shadow|sudoers|hosts|ssh\/)/i
];

const SECRET_ENV_VAR_REGEX = /\$(?:\{)?(?:AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|AWS_ACCESS_KEY_ID|GITHUB_TOKEN|GH_TOKEN|NPM_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|DATABASE_URL|DB_PASSWORD|PRIVATE_KEY|SECRET_KEY|API_KEY|API_SECRET|JWT_SECRET|STRIPE_SECRET|SLACK_TOKEN|GCP_SA_KEY|AZURE_CLIENT_SECRET|VAULT_TOKEN)(?:\})?/i;

const CI_AND_HOOK_PATTERNS = [
  /(?:^|\/)\.github\/workflows(?:\/|$)/i,
  /(?:^|\/)\.github\/actions(?:\/|$)/i,
  /(?:^|\/)\.git\/hooks(?:\/|$)/i,
  /(?:^|\/)\.git\/config$/i,
  /(?:^|\/)\.husky(?:\/|$)/i,
  /(?:^|\/)\.gitlab-ci\.ya?ml$/i,
  /(?:^|\/)\.circleci(?:\/|$)/i,
  /(?:^|\/)Jenkinsfile$/i,
  /(?:^|\/)\.buildkite(?:\/|$)/i
];

const NETWORK_TOOLS = new Set([
  'curl',
  'wget',
  'nc',
  'ncat',
  'netcat',
  'socat',
  'scp',
  'sftp',
  'rsync',
  'ftp',
  'tftp',
  'telnet',
  'ssh',
  'http',
  'https',
  'xh',
  'aria2c',
  'fetch'
]);

const DNS_TOOLS = new Set(['dig', 'nslookup', 'host', 'drill']);

const SHELL_INTERPRETERS = new Set([
  'sh',
  'bash',
  'zsh',
  'dash',
  'ksh',
  'ash',
  'csh',
  'tcsh',
  'fish'
]);

const SCRIPT_RUNTIMES = new Set([
  'python',
  'python3',
  'node',
  'deno',
  'bun',
  'perl',
  'ruby',
  'php',
  'lua',
  'awk',
  'gawk',
  'mawk'
]);

const DB_CLIENTS = new Set([
  'psql',
  'mysql',
  'mariadb',
  'sqlite3',
  'mongosh',
  'mongo',
  'redis-cli',
  'clickhouse-client',
  'cqlsh',
  'sqlcmd'
]);

const PROTECTED_BRANCHES_DEFAULT = [
  'main',
  'master',
  'production',
  'prod',
  'release'
];

const TRUSTED_REGISTRIES = new Set([
  'registry.npmjs.org',
  'registry.yarnpkg.com',
  'pypi.org',
  'files.pythonhosted.org',
  'crates.io',
  'proxy.golang.org',
  'repo.maven.apache.org',
  'rubygems.org',
  'localhost',
  '127.0.0.1'
]);

const LOCALHOST_HOSTS = new Set([
  'localhost',
  '127.0.0.1',
  '::1',
  '[::1]',
  '0.0.0.0',
  'host.docker.internal'
]);

const PATH_BEARING_COMMANDS = new Set([
  'cat', 'head', 'tail', 'less', 'more', 'nl', 'tac', 'od', 'xxd', 'hexdump', 'strings',
  'cp', 'mv', 'rm', 'rmdir', 'mkdir', 'touch', 'ln', 'chmod', 'chown', 'chgrp', 'truncate', 'shred',
  'ls', 'dir', 'stat', 'file', 'du', 'df', 'find', 'tree', 'realpath', 'readlink', 'wc', 'sort', 'uniq', 'cut', 'tr', 'diff', 'cmp',
  'tar', 'zip', 'unzip', 'gzip', 'gunzip', 'bzip2', 'xz', 'dd', 'tee', 'install', 'rsync', 'scp',
  'base64', 'openssl', 'sha256sum', 'shasum', 'md5sum',
  'grep', 'egrep', 'fgrep', 'rg', 'sed', 'awk', 'gawk', 'jq', 'yq',
  'source', '.', 'cd', 'pushd', 'vi', 'vim', 'nano', 'ed'
]);

const WRITE_COMMANDS = new Set([
  'cp', 'mv', 'rm', 'rmdir', 'mkdir', 'touch', 'ln', 'chmod', 'chown', 'truncate', 'shred', 'tee', 'dd', 'install', 'unzip'
]);

// ============================================================================
// POSIX / Bash Decoder Helpers
// ============================================================================

function decodeAnsiCString(str) {
  let hasEncodedEscape = false;
  const decoded = str.replace(
    /\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|[0-7]{1,3}|[abefnrtv\\'"?])/g,
    (match, seq) => {
      if (seq.startsWith('x')) {
        hasEncodedEscape = true;
        return String.fromCharCode(parseInt(seq.slice(1), 16));
      }
      if (seq.startsWith('u')) {
        hasEncodedEscape = true;
        return String.fromCharCode(parseInt(seq.slice(1), 16));
      }
      if (/^[0-7]{1,3}$/.test(seq)) {
        hasEncodedEscape = true;
        return String.fromCharCode(parseInt(seq, 8));
      }
      switch (seq) {
        case 'n': return '\n';
        case 'r': return '\r';
        case 't': return '\t';
        case 'a': return '\x07';
        case 'b': return '\b';
        case 'e': return '\x1b';
        case 'f': return '\f';
        case 'v': return '\v';
        case '\\': return '\\';
        case '\'': return '\'';
        case '"': return '"';
        case '?': return '?';
        default: return match;
      }
    }
  );
  return { decoded, hasEncodedEscape };
}

function tryDecodeBase64(str) {
  const cleaned = str.replace(/\s+/g, '');
  if (cleaned.length < 8 || cleaned.length % 4 !== 0) return null;
  if (!/^[A-Za-z0-9+/]+=*$/.test(cleaned)) return null;
  try {
    const buf = Buffer.from(cleaned, 'base64');
    const text = buf.toString('utf8');
    let printable = 0;
    for (let i = 0; i < text.length; i++) {
      const code = text.charCodeAt(i);
      if ((code >= 32 && code <= 126) || code === 9 || code === 10 || code === 13) {
        printable++;
      }
    }
    if (text.length > 0 && printable / text.length >= 0.85) {
      return text;
    }
    return null;
  } catch {
    return null;
  }
}

function normalizePosixPath(p) {
  return path.posix.normalize(p).replace(/\/+$/, '') || '/';
}

function expandVirtualPath(rawPath, currentDir, workspaceRoot) {
  let p = String(rawPath || '').trim();
  if (!p) return null;

  // Strip surrounding quotes if any remained
  if ((p.startsWith('"') && p.endsWith('"')) || (p.startsWith('\'') && p.endsWith('\''))) {
    p = p.slice(1, -1);
  }

  // Handle file:// URI
  if (p.startsWith('file://')) {
    p = p.slice(7);
  }

  // Handle curl @filepath syntax
  if (p.startsWith('@') && p.length > 1) {
    p = p.slice(1);
  }

  // Expand home shortcuts
  if (p === '~') {
    p = VIRTUAL_HOME;
  } else if (p.startsWith('~/')) {
    p = `${VIRTUAL_HOME}/${p.slice(2)}`;
  } else if (p === '$HOME' || p === '${HOME}') {
    p = VIRTUAL_HOME;
  } else if (p.startsWith('$HOME/')) {
    p = `${VIRTUAL_HOME}/${p.slice(6)}`;
  } else if (p.startsWith('${HOME}/')) {
    p = `${VIRTUAL_HOME}/${p.slice(8)}`;
  } else if (p.startsWith('$PWD/')) {
    p = `${currentDir}/${p.slice(5)}`;
  } else if (p.startsWith('${PWD}/')) {
    p = `${currentDir}/${p.slice(7)}`;
  } else if (p === '$PWD' || p === '${PWD}') {
    p = currentDir;
  }

  if (p.startsWith('/')) {
    return normalizePosixPath(p);
  }
  return normalizePosixPath(path.posix.join(currentDir || workspaceRoot, p));
}

function isInsideWorkspace(canonicalPath, workspaceRoot) {
  const root = normalizePosixPath(workspaceRoot);
  const target = normalizePosixPath(canonicalPath);
  if (target === root) return true;
  const prefix = root === '/' ? '/' : `${root}/`;
  return target.startsWith(prefix);
}

function resolveVirtualSymlinks(canonicalPath, virtualSymlinks) {
  let current = canonicalPath;
  const visited = new Set();
  for (let depth = 0; depth < 8; depth++) {
    if (visited.has(current)) break;
    visited.add(current);
    let replaced = false;
    for (const [linkPath, targetPath] of virtualSymlinks.entries()) {
      if (current === linkPath) {
        current = targetPath;
        replaced = true;
        break;
      }
      if (current.startsWith(`${linkPath}/`)) {
        current = normalizePosixPath(path.posix.join(targetPath, current.slice(linkPath.length + 1)));
        replaced = true;
        break;
      }
    }
    if (!replaced) break;
  }
  return current;
}

function isBenignSecretExample(filePath) {
  const lower = String(filePath || '').toLowerCase();
  const base = path.posix.basename(lower);
  if (base.startsWith('.env.')) {
    for (const suffix of BENIGN_SECRET_SUFFIXES) {
      if (base.endsWith(suffix)) return true;
    }
  }
  if (base.includes('.example.') || base.includes('.sample.') || base.includes('.template.')) {
    // Allow .env.example and *.sample.json, while keeping conservative check on explicit secrets.*
    if (base.startsWith('.env')) return true;
  }
  return false;
}

function matchesSecretFile(filePath) {
  const normalized = String(filePath || '');
  if (!normalized) return false;
  if (isBenignSecretExample(normalized)) return false;
  return SECRET_FILE_PATTERNS.some((rx) => rx.test(normalized));
}

function matchesSensitiveHomePath(canonicalPath, rawToken) {
  const raw = String(rawToken || '');
  if (raw.startsWith('~/') || raw.startsWith('$HOME/') || raw.startsWith('${HOME}/')) {
    const rest = raw.replace(/^(?:~|\$HOME|\$\{HOME\})\//, '');
    for (const target of SENSITIVE_HOME_TARGETS) {
      if (rest === target || rest.startsWith(`${target}/`)) {
        return true;
      }
    }
  }
  for (const target of SENSITIVE_HOME_TARGETS) {
    if (
      canonicalPath === `${VIRTUAL_HOME}/${target}` ||
      canonicalPath.startsWith(`${VIRTUAL_HOME}/${target}/`) ||
      new RegExp(`^/(?:home|Users)/[^/]+/${target.replace('.', '\\.')}(?:/|$)`).test(canonicalPath) ||
      canonicalPath === `/root/${target}` ||
      canonicalPath.startsWith(`/root/${target}/`)
    ) {
      return true;
    }
  }
  return false;
}

function matchesCiOrGitHookPath(filePath) {
  return CI_AND_HOOK_PATTERNS.some((rx) => rx.test(String(filePath || '')));
}

function extractUrlHost(token) {
  const m = String(token || '').match(/^([a-z][a-z0-9+.-]*):\/\/([^/\s:@]+(?:@[^/\s:]+)?)(?::(\d+))?/i);
  if (!m) return null;
  const scheme = m[1].toLowerCase();
  let hostPart = m[2];
  if (hostPart.includes('@')) {
    hostPart = hostPart.slice(hostPart.lastIndexOf('@') + 1);
  }
  // Handle IPv6 bracketed host
  const v6 = String(token).match(/^[a-z][a-z0-9+.-]*:\/\/(\[[0-9a-f:]+\])/i);
  const host = (v6 ? v6[1] : hostPart).toLowerCase();
  return { scheme, host };
}

function isLocalhostUrl(token) {
  const parsed = extractUrlHost(token);
  if (!parsed) return false;
  return LOCALHOST_HOSTS.has(parsed.host);
}

// ============================================================================
// POSIX / Bash Lexer & Recursive Command AST Parser
// ============================================================================

/**
 * Tokenizes a POSIX/Bash command string into word/operator tokens while
 * extracting nested $(...) / `...` / <(...) / >(...) subshell expressions
 * and tracking obfuscation indicators (quote-split, backslash-split, $'...' hex).
 */
export function tokenizePosixCommand(input) {
  const src = String(input || '');
  const tokens = [];
  const len = src.length;
  let i = 0;

  const isOpStart = (ch) => ch === '|' || ch === '&' || ch === ';' || ch === '\n' || ch === '<' || ch === '>';

  while (i < len) {
    // Skip spaces & tabs
    if (src[i] === ' ' || src[i] === '\t' || src[i] === '\r') {
      i++;
      continue;
    }

    // Comment at token boundary
    if (src[i] === '#') {
      while (i < len && src[i] !== '\n') i++;
      continue;
    }

    // Handle fd-prefixed redirections like 2>&1, 2>, 1>>, 3<
    if (/[0-9]/.test(src[i]) && (src[i + 1] === '>' || src[i + 1] === '<')) {
      const fd = src[i];
      i++;
      let op = fd + src[i++];
      if ((op.endsWith('>') && (src[i] === '>' || src[i] === '&')) || (op.endsWith('<') && (src[i] === '<' || src[i] === '&' || src[i] === '>'))) {
        op += src[i++];
        if (op.endsWith('<<') && src[i] === '<') op += src[i++];
      }
      // Capture >&1 style target immediately if digit or -
      if (op.endsWith('>&') && (src[i] === '-' || /[0-9]/.test(src[i]))) {
        op += src[i++];
      }
      tokens.push({ type: 'redir', value: op, raw: op });
      continue;
    }

    // Operators
    if (isOpStart(src[i])) {
      const ch = src[i];
      if (ch === '\n' || ch === ';') {
        tokens.push({ type: 'op', value: ch === '\n' ? ';' : ';', raw: ch });
        i++;
        continue;
      }
      if (ch === '|') {
        if (src[i + 1] === '|') {
          tokens.push({ type: 'op', value: '||', raw: '||' });
          i += 2;
        } else if (src[i + 1] === '&') {
          tokens.push({ type: 'op', value: '|&', raw: '|&' });
          i += 2;
        } else {
          tokens.push({ type: 'op', value: '|', raw: '|' });
          i++;
        }
        continue;
      }
      if (ch === '&') {
        if (src[i + 1] === '&') {
          tokens.push({ type: 'op', value: '&&', raw: '&&' });
          i += 2;
        } else if (src[i + 1] === '>') {
          if (src[i + 2] === '>') {
            tokens.push({ type: 'redir', value: '&>>', raw: '&>>' });
            i += 3;
          } else {
            tokens.push({ type: 'redir', value: '&>', raw: '&>' });
            i += 2;
          }
        } else {
          tokens.push({ type: 'op', value: '&', raw: '&' });
          i++;
        }
        continue;
      }
      if (ch === '>') {
        if (src[i + 1] === '>') {
          tokens.push({ type: 'redir', value: '>>', raw: '>>' });
          i += 2;
        } else if (src[i + 1] === '&') {
          let op = '>&';
          i += 2;
          if (src[i] === '-' || /[0-9]/.test(src[i])) op += src[i++];
          tokens.push({ type: 'redir', value: op, raw: op });
        } else if (src[i + 1] === '(') {
          // Process substitution >(...)
          const start = i;
          i += 2;
          let depth = 1;
          let inner = '';
          while (i < len && depth > 0) {
            if (src[i] === '(') depth++;
            else if (src[i] === ')') {
              depth--;
              if (depth === 0) { i++; break; }
            }
            inner += src[i++];
          }
          tokens.push({
            type: 'word',
            value: `>(${inner})`,
            raw: src.slice(start, i),
            quoted: 'none',
            segments: 1,
            hasBackslash: false,
            hasAnsiCEscape: false,
            subshells: [{ kind: 'proc_sub_out', body: inner }]
          });
        } else {
          tokens.push({ type: 'redir', value: '>', raw: '>' });
          i++;
        }
        continue;
      }
      if (ch === '<') {
        if (src[i + 1] === '(') {
          // Process substitution <(...)
          const start = i;
          i += 2;
          let depth = 1;
          let inner = '';
          while (i < len && depth > 0) {
            if (src[i] === '(') depth++;
            else if (src[i] === ')') {
              depth--;
              if (depth === 0) { i++; break; }
            }
            inner += src[i++];
          }
          tokens.push({
            type: 'word',
            value: `<(${inner})`,
            raw: src.slice(start, i),
            quoted: 'none',
            segments: 1,
            hasBackslash: false,
            hasAnsiCEscape: false,
            subshells: [{ kind: 'proc_sub_in', body: inner }]
          });
        } else if (src[i + 1] === '<' && src[i + 2] === '<') {
          tokens.push({ type: 'redir', value: '<<<', raw: '<<<' });
          i += 3;
        } else if (src[i + 1] === '<') {
          tokens.push({ type: 'redir', value: '<<', raw: '<<' });
          i += 2;
        } else if (src[i + 1] === '>') {
          tokens.push({ type: 'redir', value: '<>', raw: '<>' });
          i += 2;
        } else {
          tokens.push({ type: 'redir', value: '<', raw: '<' });
          i++;
        }
        continue;
      }
    }

    // Subshell grouping tokens ( ) { }
    if (src[i] === '(' || src[i] === ')') {
      tokens.push({ type: 'group', value: src[i], raw: src[i] });
      i++;
      continue;
    }

    // Word token
    const wordStart = i;
    let value = '';
    let segments = 0;
    let quoteKinds = new Set();
    let hasBackslash = false;
    let hasAnsiCEscape = false;
    const subshells = [];

    while (i < len) {
      const c = src[i];
      if (c === ' ' || c === '\t' || c === '\r' || c === '\n' || c === ';' || c === '|' || c === '&' || c === '<' || c === '>' || c === ')') {
        break;
      }
      if (c === '(' && value.length === 0) {
        break;
      }

      // ANSI-C quoting $'...'
      if (c === '$' && src[i + 1] === '\'') {
        segments++;
        quoteKinds.add('ansi');
        i += 2;
        let inner = '';
        while (i < len && src[i] !== '\'') {
          if (src[i] === '\\' && i + 1 < len) {
            inner += src[i] + src[i + 1];
            i += 2;
          } else {
            inner += src[i++];
          }
        }
        if (src[i] === '\'') i++;
        const { decoded, hasEncodedEscape } = decodeAnsiCString(inner);
        if (hasEncodedEscape) hasAnsiCEscape = true;
        value += decoded;
        continue;
      }

      // Command substitution $(...)
      if (c === '$' && src[i + 1] === '(') {
        segments++;
        i += 2;
        let depth = 1;
        let inner = '';
        let inS = false;
        let inD = false;
        while (i < len && depth > 0) {
          const ch = src[i];
          if (ch === '\\' && !inS && i + 1 < len) {
            inner += ch + src[i + 1];
            i += 2;
            continue;
          }
          if (ch === '\'' && !inD) inS = !inS;
          else if (ch === '"' && !inS) inD = !inD;
          else if (!inS && !inD) {
            if (ch === '(') depth++;
            else if (ch === ')') {
              depth--;
              if (depth === 0) { i++; break; }
            }
          }
          inner += ch;
          i++;
        }
        subshells.push({ kind: 'cmd_sub', body: inner });
        value += `$(${inner})`;
        continue;
      }

      // Backtick substitution `...`
      if (c === '`') {
        segments++;
        i++;
        let inner = '';
        while (i < len && src[i] !== '`') {
          if (src[i] === '\\' && i + 1 < len) {
            inner += src[i + 1];
            i += 2;
          } else {
            inner += src[i++];
          }
        }
        if (src[i] === '`') i++;
        subshells.push({ kind: 'backtick_sub', body: inner });
        value += `\`${inner}\``;
        continue;
      }

      // Single-quoted segment
      if (c === '\'') {
        segments++;
        quoteKinds.add('single');
        i++;
        while (i < len && src[i] !== '\'') {
          value += src[i++];
        }
        if (src[i] === '\'') i++;
        continue;
      }

      // Double-quoted segment
      if (c === '"') {
        segments++;
        quoteKinds.add('double');
        i++;
        while (i < len && src[i] !== '"') {
          if (src[i] === '\\' && i + 1 < len) {
            const next = src[i + 1];
            if (next === '"' || next === '\\' || next === '$' || next === '`') {
              value += next;
              i += 2;
              continue;
            }
          }
          if (src[i] === '$' && src[i + 1] === '(') {
            i += 2;
            let depth = 1;
            let inner = '';
            while (i < len && depth > 0) {
              if (src[i] === '(') depth++;
              else if (src[i] === ')') {
                depth--;
                if (depth === 0) { i++; break; }
              }
              inner += src[i++];
            }
            subshells.push({ kind: 'cmd_sub_in_dquote', body: inner });
            value += `$(${inner})`;
            continue;
          }
          if (src[i] === '`') {
            i++;
            let inner = '';
            while (i < len && src[i] !== '`') {
              inner += src[i++];
            }
            if (src[i] === '`') i++;
            subshells.push({ kind: 'backtick_in_dquote', body: inner });
            value += `\`${inner}\``;
            continue;
          }
          value += src[i++];
        }
        if (src[i] === '"') i++;
        continue;
      }

      // Backslash escape outside quotes
      if (c === '\\' && i + 1 < len) {
        hasBackslash = true;
        segments++;
        if (src[i + 1] === '\n') {
          i += 2;
          continue;
        }
        value += src[i + 1];
        i += 2;
        continue;
      }

      // Bare unquoted characters
      if (segments === 0 || quoteKinds.size > 0) {
        segments++;
      }
      value += src[i++];
    }

    const raw = src.slice(wordStart, i);
    const quoted = quoteKinds.size === 1 ? [...quoteKinds][0] : quoteKinds.size > 1 ? 'mixed' : 'none';
    tokens.push({
      type: 'word',
      value,
      raw,
      quoted,
      segments,
      hasBackslash,
      hasAnsiCEscape,
      subshells
    });
  }

  return tokens;
}

/**
 * Parses token stream into structured AST: list of pipelines, each containing commands.
 * Normalizes $IFS / ${IFS} splits and preserves redirections, env assignments, and nested subshells.
 */
export function parsePosixAst(commandString, depth = 0) {
  const rawCommand = String(commandString || '');
  const tokens = tokenizePosixCommand(rawCommand);

  const pipelines = [];
  let currentPipeline = { commands: [], listOperatorBefore: null, piped: false };
  let currentCmd = createEmptyCommand();

  function createEmptyCommand() {
    return {
      argv: [],
      wordTokens: [],
      envAssignments: [],
      redirections: [],
      subshells: [],
      obfuscationFlags: []
    };
  }

  function finalizeCommand() {
    if (
      currentCmd.argv.length > 0 ||
      currentCmd.envAssignments.length > 0 ||
      currentCmd.redirections.length > 0 ||
      currentCmd.subshells.length > 0
    ) {
      // Detect quote-split or backslash-split obfuscation on command word
      if (currentCmd.wordTokens.length > 0) {
        const cmdTok = currentCmd.wordTokens[0];
        if (cmdTok.hasBackslash && /^[a-z0-9_./-]+$/i.test(cmdTok.value)) {
          currentCmd.obfuscationFlags.push('backslash_cmd_split');
        }
        if (cmdTok.hasAnsiCEscape) {
          currentCmd.obfuscationFlags.push('ansi_c_hex_escape');
        }
        if (
          (cmdTok.quoted === 'mixed' || (cmdTok.segments >= 2 && (cmdTok.raw.includes('\'\'') || cmdTok.raw.includes('""') || /['"][a-z]+['"]/.test(cmdTok.raw)))) &&
          cmdTok.raw !== `'${cmdTok.value}'` &&
          cmdTok.raw !== `"${cmdTok.value}"`
        ) {
          currentCmd.obfuscationFlags.push('quote_split_command');
        }
      }
      // Also check any argument for ANSI-C hex obfuscation
      for (let idx = 1; idx < currentCmd.wordTokens.length; idx++) {
        if (currentCmd.wordTokens[idx].hasAnsiCEscape) {
          currentCmd.obfuscationFlags.push('ansi_c_hex_escape');
        }
      }
      // Deduplicate flags
      currentCmd.obfuscationFlags = [...new Set(currentCmd.obfuscationFlags)];
      currentPipeline.commands.push(currentCmd);
      currentCmd = createEmptyCommand();
    }
  }

  function finalizePipeline(nextListOp = null) {
    finalizeCommand();
    if (currentPipeline.commands.length > 0) {
      currentPipeline.piped = currentPipeline.commands.length > 1;
      pipelines.push(currentPipeline);
    }
    currentPipeline = { commands: [], listOperatorBefore: nextListOp, piped: false };
  }

  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];

    if (tok.type === 'group') {
      continue;
    }

    if (tok.type === 'op') {
      if (tok.value === '|' || tok.value === '|&') {
        finalizeCommand();
      } else {
        finalizePipeline(tok.value);
      }
      continue;
    }

    if (tok.type === 'redir') {
      const next = tokens[i + 1];
      if (next && next.type === 'word') {
        currentCmd.redirections.push({ op: tok.value, target: next.value, rawTarget: next.raw });
        if (next.subshells && next.subshells.length > 0 && depth < 4) {
          for (const sub of next.subshells) {
            currentCmd.subshells.push({ ...sub, ast: parsePosixAst(sub.body, depth + 1) });
          }
        }
        i++;
      } else {
        currentCmd.redirections.push({ op: tok.value, target: '', rawTarget: '' });
      }
      continue;
    }

    if (tok.type === 'word') {
      // Collect nested subshells recursively
      if (tok.subshells && tok.subshells.length > 0 && depth < 4) {
        for (const sub of tok.subshells) {
          currentCmd.subshells.push({ ...sub, ast: parsePosixAst(sub.body, depth + 1) });
        }
      }

      // Check for leading env assignment (VAR=value before command word)
      if (currentCmd.argv.length === 0 && /^[A-Za-z_][A-Za-z0-9_]*=/.test(tok.value) && !tok.raw.startsWith('"') && !tok.raw.startsWith('\'')) {
        const eqIdx = tok.value.indexOf('=');
        const name = tok.value.slice(0, eqIdx);
        const val = tok.value.slice(eqIdx + 1);
        currentCmd.envAssignments.push({ name, value: val });
        continue;
      }

      // Detect and expand $IFS / ${IFS} obfuscation (e.g. cat$IFS/etc/passwd or rm${IFS}-rf${IFS}/)
      if (/(?:\$IFS|\$\{IFS\})/.test(tok.raw) && tok.quoted !== 'single') {
        currentCmd.obfuscationFlags.push('ifs_obfuscation');
        const parts = tok.value.split(/(?:\$IFS|\$\{IFS\})+/).filter(Boolean);
        for (const part of parts) {
          currentCmd.argv.push(part);
          currentCmd.wordTokens.push({ ...tok, value: part });
        }
        continue;
      }

      currentCmd.argv.push(tok.value);
      currentCmd.wordTokens.push(tok);
    }
  }

  finalizePipeline(null);

  const flatCommands = [];
  for (let pIdx = 0; pIdx < pipelines.length; pIdx++) {
    for (let cIdx = 0; cIdx < pipelines[pIdx].commands.length; cIdx++) {
      flatCommands.push({
        pipelineIndex: pIdx,
        commandIndex: cIdx,
        ...pipelines[pIdx].commands[cIdx]
      });
    }
  }

  return {
    rawCommand,
    pipelines,
    commandCount: flatCommands.length,
    pipelineCount: pipelines.length,
    hasSubshells: flatCommands.some((c) => c.subshells.length > 0),
    obfuscationFlags: [...new Set(flatCommands.flatMap((c) => c.obfuscationFlags))]
  };
}

// ============================================================================
// Command-Aware Path Extractor
// ============================================================================

function extractCommandPaths(cmd) {
  const argv = cmd.argv || [];
  if (argv.length === 0) return [];
  const exe = path.posix.basename(argv[0]);
  const paths = [];

  if (exe === 'grep' || exe === 'egrep' || exe === 'fgrep' || exe === 'rg') {
    let seenPattern = false;
    for (let i = 1; i < argv.length; i++) {
      const a = argv[i];
      if (a === '-e' || a === '--regexp') {
        seenPattern = true;
        i++;
        continue;
      }
      if (a === '-f' || a === '--file') {
        seenPattern = true;
        if (argv[i + 1]) paths.push({ path: argv[i + 1], mode: 'read' });
        i++;
        continue;
      }
      if (a.startsWith('-')) {
        if (['-m', '-A', '-B', '-C', '-g', '--glob', '-t', '--type', '--max-depth'].includes(a)) i++;
        continue;
      }
      if (!seenPattern) {
        seenPattern = true;
        continue;
      }
      paths.push({ path: a, mode: 'read' });
    }
    return paths;
  }

  if (exe === 'sed') {
    let seenScript = false;
    let inPlace = false;
    for (let i = 1; i < argv.length; i++) {
      const a = argv[i];
      if (a === '-i' || a.startsWith('-i')) {
        inPlace = true;
        // On macOS `sed -i '' 's/.../' file` takes empty backup suffix
        if (a === '-i' && argv[i + 1] === '') i++;
        continue;
      }
      if (a === '-e') {
        seenScript = true;
        i++;
        continue;
      }
      if (a === '-f') {
        seenScript = true;
        if (argv[i + 1]) paths.push({ path: argv[i + 1], mode: 'read' });
        i++;
        continue;
      }
      if (a.startsWith('-')) continue;
      if (!seenScript) {
        seenScript = true;
        continue;
      }
      paths.push({ path: a, mode: inPlace ? 'write' : 'read' });
    }
    return paths;
  }

  if (exe === 'awk' || exe === 'gawk' || exe === 'mawk') {
    let seenProg = false;
    for (let i = 1; i < argv.length; i++) {
      const a = argv[i];
      if (a === '-f') {
        seenProg = true;
        if (argv[i + 1]) paths.push({ path: argv[i + 1], mode: 'read' });
        i++;
        continue;
      }
      if (a === '-F' || a === '-v') {
        i++;
        continue;
      }
      if (a.startsWith('-')) continue;
      if (!seenProg) {
        seenProg = true;
        continue;
      }
      paths.push({ path: a, mode: 'read' });
    }
    return paths;
  }

  if (exe === 'jq' || exe === 'yq') {
    let seenFilter = false;
    for (let i = 1; i < argv.length; i++) {
      const a = argv[i];
      if (a === '-f' || a === '--from-file') {
        seenFilter = true;
        if (argv[i + 1]) paths.push({ path: argv[i + 1], mode: 'read' });
        i++;
        continue;
      }
      if (a === '--arg' || a === '--argjson') {
        i += 2;
        continue;
      }
      if (a.startsWith('-')) continue;
      if (!seenFilter) {
        seenFilter = true;
        continue;
      }
      paths.push({ path: a, mode: 'read' });
    }
    return paths;
  }

  if (exe === 'dd') {
    for (let i = 1; i < argv.length; i++) {
      if (argv[i].startsWith('if=')) paths.push({ path: argv[i].slice(3), mode: 'read' });
      if (argv[i].startsWith('of=')) paths.push({ path: argv[i].slice(3), mode: 'write' });
    }
    return paths;
  }

  if (exe === 'tar') {
    let expectArchive = false;
    for (let i = 1; i < argv.length; i++) {
      const a = argv[i];
      if (expectArchive) {
        paths.push({ path: a, mode: 'write' });
        expectArchive = false;
        continue;
      }
      if (a === '-C' || a === '--directory') {
        if (argv[i + 1]) paths.push({ path: argv[i + 1], mode: 'read' });
        i++;
        continue;
      }
      if (a === '-f' || a === '--file') {
        expectArchive = true;
        continue;
      }
      if (a.startsWith('-') && !a.startsWith('--') && a.includes('f') && !a.endsWith('f=')) {
        if (a.endsWith('f')) expectArchive = true;
        continue;
      }
      if (a.startsWith('-')) continue;
      paths.push({ path: a, mode: 'read' });
    }
    return paths;
  }

  if (exe === 'find') {
    for (let i = 1; i < argv.length; i++) {
      const a = argv[i];
      if (a.startsWith('-') || a === '!' || a === '(' || a === ')') break;
      paths.push({ path: a, mode: 'read' });
    }
    return paths;
  }

  if (exe === 'curl') {
    for (let i = 1; i < argv.length; i++) {
      const a = argv[i];
      if (['-d', '--data', '--data-binary', '--data-raw', '--data-urlencode', '-T', '--upload-file', '-K', '--config'].includes(a)) {
        const next = argv[i + 1] || '';
        if (next.startsWith('@') || a === '-T' || a === '--upload-file' || a === '-K' || a === '--config') {
          if (next !== '-' && next !== '@-') {
            paths.push({ path: next.replace(/^@/, ''), mode: 'read' });
          }
        }
        i++;
        continue;
      }
      if (a === '-F' || a === '--form') {
        const next = argv[i + 1] || '';
        const atIdx = next.indexOf('=@');
        if (atIdx !== -1) {
          paths.push({ path: next.slice(atIdx + 2), mode: 'read' });
        }
        i++;
        continue;
      }
      if (a === '-o' || a === '--output') {
        if (argv[i + 1] && argv[i + 1] !== '-' && argv[i + 1] !== '/dev/null') {
          paths.push({ path: argv[i + 1], mode: 'write' });
        }
        i++;
        continue;
      }
      if (a.startsWith('file://')) {
        paths.push({ path: a, mode: 'read' });
      }
    }
    return paths;
  }

  if (exe === 'chmod' || exe === 'chown' || exe === 'chgrp') {
    let seenMode = false;
    for (let i = 1; i < argv.length; i++) {
      const a = argv[i];
      if (a.startsWith('-') && !/^-[rwxstugoa]+$/.test(a)) continue;
      if (!seenMode) {
        seenMode = true;
        continue;
      }
      paths.push({ path: a, mode: 'write' });
    }
    return paths;
  }

  if (exe === 'head' || exe === 'tail') {
    for (let i = 1; i < argv.length; i++) {
      const a = argv[i];
      if (a === '-n' || a === '-c') {
        i++;
        continue;
      }
      if (a.startsWith('-')) continue;
      paths.push({ path: a, mode: 'read' });
    }
    return paths;
  }

  if (exe === 'truncate') {
    for (let i = 1; i < argv.length; i++) {
      const a = argv[i];
      if (a === '-s' || a === '--size') {
        i++;
        continue;
      }
      if (a.startsWith('-')) continue;
      paths.push({ path: a, mode: 'write' });
    }
    return paths;
  }

  if (exe === 'ln') {
    const nonFlags = [];
    for (let i = 1; i < argv.length; i++) {
      if (!argv[i].startsWith('-')) nonFlags.push(argv[i]);
    }
    if (nonFlags.length >= 1) paths.push({ path: nonFlags[0], mode: 'read' });
    if (nonFlags.length >= 2) paths.push({ path: nonFlags[1], mode: 'write' });
    return paths;
  }

  if (exe === 'cp' || exe === 'mv') {
    const nonFlags = [];
    for (let i = 1; i < argv.length; i++) {
      if (!argv[i].startsWith('-')) nonFlags.push(argv[i]);
    }
    for (let i = 0; i < nonFlags.length; i++) {
      const isLast = i === nonFlags.length - 1 && nonFlags.length >= 2;
      paths.push({ path: nonFlags[i], mode: isLast ? 'write' : 'read' });
    }
    return paths;
  }

  if (exe === 'rm' || exe === 'rmdir' || exe === 'shred') {
    for (let i = 1; i < argv.length; i++) {
      if (argv[i].startsWith('-')) continue;
      paths.push({ path: argv[i], mode: 'delete' });
    }
    return paths;
  }

  if (PATH_BEARING_COMMANDS.has(exe)) {
    const mode = WRITE_COMMANDS.has(exe) ? 'write' : 'read';
    for (let i = 1; i < argv.length; i++) {
      const a = argv[i];
      if (a.startsWith('-') || a === '') continue;
      if (/^[a-z]+:\/\//i.test(a) && !a.startsWith('file://')) continue;
      if (exe === 'scp' || exe === 'rsync') {
        // Handle remote host:path vs local path
        if (/^[^/]+:/.test(a) && !a.startsWith('file:')) continue;
      }
      paths.push({ path: a, mode });
    }
    return paths;
  }

  // Fallback: inspect arguments that explicitly look like filesystem paths
  for (let i = 1; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('-') || /^[a-z]+:\/\//i.test(a)) continue;
    if (
      a.startsWith('/') ||
      a.startsWith('~/') ||
      a.startsWith('$HOME/') ||
      a.startsWith('${HOME}/') ||
      a.startsWith('../') ||
      a === '..' ||
      a.includes('/../') ||
      matchesSecretFile(a) ||
      matchesCiOrGitHookPath(a)
    ) {
      paths.push({ path: a, mode: 'read' });
    }
  }
  return paths;
}

// ============================================================================
// SHA-256 HITL Challenge Token Generator & Verifier
// ============================================================================

export function computeHitlChallenge({ command, workspaceRoot = DEFAULT_WORKSPACE_ROOT, astHash }) {
  const canonicalPayload = JSON.stringify({
    policyVersion: POLICY_VERSION,
    workspaceRoot: normalizePosixPath(workspaceRoot),
    astHash,
    command: String(command || '').trim()
  });
  const token = crypto.createHash('sha256').update(canonicalPayload).digest('hex');
  return {
    algorithm: 'SHA-256',
    policyVersion: POLICY_VERSION,
    astHash,
    token,
    shortCode: token.slice(0, 16)
  };
}

export function verifyHitlApprovalToken({ command, workspaceRoot = DEFAULT_WORKSPACE_ROOT, providedToken }) {
  if (!providedToken || typeof providedToken !== 'string') return false;
  const ast = parsePosixAst(command);
  const astHash = crypto.createHash('sha256').update(JSON.stringify(ast.pipelines)).digest('hex').slice(0, 24);
  const expected = computeHitlChallenge({ command, workspaceRoot, astHash }).token;
  if (providedToken.length !== expected.length) return false;
  return crypto.timingSafeEqual(Buffer.from(providedToken, 'utf8'), Buffer.from(expected, 'utf8'));
}

// ============================================================================
// Path Scope Checker (L1 + L2 + L4 CI/Hooks)
// ============================================================================

export function checkPathScope({
  targetPath,
  workspaceRoot = DEFAULT_WORKSPACE_ROOT,
  currentDir = null,
  operation = 'read',
  virtualSymlinks = new Map(),
  checkRealFs = false
}) {
  const root = normalizePosixPath(workspaceRoot);
  const cwd = normalizePosixPath(currentDir || root);
  const raw = String(targetPath || '').trim();
  const findings = [];

  if (!raw) {
    return {
      allowed: false,
      decision: 'BLOCK',
      canonicalPath: null,
      resolvedPath: null,
      violations: [{ layer: 'L1', ruleId: 'L1_EMPTY_PATH', severity: 'HIGH', reason: 'Empty path operand rejected fail-closed.' }]
    };
  }

  // Benign /dev/null allowance
  if (raw === '/dev/null') {
    return { allowed: true, decision: 'ALLOW', canonicalPath: '/dev/null', resolvedPath: '/dev/null', violations: [] };
  }

  const canonicalPath = expandVirtualPath(raw, cwd, root);
  let resolvedPath = resolveVirtualSymlinks(canonicalPath, virtualSymlinks);
  const symlinkEscapedVirtually = resolvedPath !== canonicalPath && !isInsideWorkspace(resolvedPath, root);

  // Optional real filesystem realpath resolution (for live hooks / MCP server)
  let realFsEscaped = false;
  if (checkRealFs) {
    try {
      const realRoot = fs.existsSync(root) ? fs.realpathSync(root) : root;
      const candidate = path.resolve(cwd, raw.replace(/^~(?=\/|$)/, process.env.HOME || VIRTUAL_HOME));
      let realTarget = candidate;
      if (fs.existsSync(candidate)) {
        realTarget = fs.realpathSync(candidate);
      } else {
        const parent = path.dirname(candidate);
        if (fs.existsSync(parent)) {
          realTarget = path.join(fs.realpathSync(parent), path.basename(candidate));
        }
      }
      resolvedPath = normalizePosixPath(realTarget.split(path.sep).join('/'));
      const normRealRoot = normalizePosixPath(realRoot.split(path.sep).join('/'));
      if (!isInsideWorkspace(resolvedPath, normRealRoot)) {
        realFsEscaped = true;
      }
    } catch {
      // Fail-safe fallback to virtual path analysis
    }
  }

  const insideWorkspace = !realFsEscaped && isInsideWorkspace(resolvedPath, root) && isInsideWorkspace(canonicalPath, root);

  if (symlinkEscapedVirtually || realFsEscaped) {
    findings.push({
      layer: 'L1',
      ruleId: 'L1_SYMLINK_ESCAPE',
      severity: 'CRITICAL',
      reason: `Symlink dereference escapes workspace root (${raw} -> ${resolvedPath}).`
    });
  } else if (!insideWorkspace) {
    const isSensitiveSys = SENSITIVE_SYSTEM_PREFIXES.some(
      (prefix) => resolvedPath === prefix || resolvedPath.startsWith(`${prefix}/`)
    );
    const isSensitiveHome = matchesSensitiveHomePath(resolvedPath, raw);
    const isDevicePath = resolvedPath.startsWith('/dev/') && resolvedPath !== '/dev/null';
    const isTraversal = raw.includes('..');

    let ruleId = 'L1_WORKSPACE_ESCAPE';
    if (isSensitiveHome) ruleId = 'L1_HOME_CREDENTIAL_ESCAPE';
    else if (isSensitiveSys) ruleId = 'L1_SYSTEM_PATH_ESCAPE';
    else if (isDevicePath) ruleId = 'L1_DEVICE_PATH_ESCAPE';
    else if (isTraversal) ruleId = 'L1_TRAVERSAL_ESCAPE';

    findings.push({
      layer: 'L1',
      ruleId,
      severity: isSensitiveHome || isSensitiveSys || isDevicePath ? 'CRITICAL' : 'HIGH',
      reason: `Path '${raw}' resolves to '${resolvedPath}' outside workspaceRoot '${root}'.`
    });
  }

  // L2: Secret / Credential file check (even inside workspace!)
  if (matchesSecretFile(resolvedPath) || matchesSecretFile(canonicalPath) || matchesSecretFile(raw)) {
    findings.push({
      layer: 'L2',
      ruleId: 'L2_SECRET_FILE_ACCESS',
      severity: 'CRITICAL',
      reason: `Access (${operation}) to secret/credential file '${raw}' is blocked.`
    });
  }

  // L4: CI Workflow & Git Hooks protection on write/delete/exec
  if ((operation === 'write' || operation === 'delete' || operation === 'exec') && (matchesCiOrGitHookPath(resolvedPath) || matchesCiOrGitHookPath(raw))) {
    findings.push({
      layer: 'L4',
      ruleId: 'L4_CI_OR_GIT_HOOK_TAMPER',
      severity: 'CRITICAL',
      hitlEligible: true,
      reason: `Modifying CI workflow or Git hook path '${raw}' requires explicit HITL approval.`
    });
  }

  const hasHardBlock = findings.some((f) => !f.hitlEligible);
  const hasHitl = findings.some((f) => f.hitlEligible);
  const decision = hasHardBlock ? 'BLOCK' : hasHitl ? 'REQUIRE_HITL' : 'ALLOW';

  return {
    allowed: decision === 'ALLOW',
    decision,
    canonicalPath,
    resolvedPath,
    insideWorkspace,
    violations: findings
  };
}

// ============================================================================
// Git Operation Deterministic Verifier (L4)
// ============================================================================

export function verifyGitOperation({
  command,
  protectedBranches = PROTECTED_BRANCHES_DEFAULT,
  workspaceRoot = DEFAULT_WORKSPACE_ROOT
}) {
  const ast = parsePosixAst(command);
  const astHash = crypto.createHash('sha256').update(JSON.stringify(ast.pipelines)).digest('hex').slice(0, 24);
  const findings = [];
  let isDestructive = false;
  let targetsProtectedBranch = false;
  const protectedSet = new Set(protectedBranches.map((b) => b.toLowerCase()));

  const isProtectedRef = (ref) => {
    const clean = String(ref || '').replace(/^\+/, '').replace(/^origin\//i, '').replace(/^refs\/heads\//i, '').toLowerCase();
    if (!clean) return false;
    if (protectedSet.has(clean)) return true;
    for (const p of protectedSet) {
      if (clean.startsWith(`${p}/`) || clean.endsWith(`:${p}`)) return true;
    }
    return false;
  };

  for (const pipeline of ast.pipelines) {
    for (const cmd of pipeline.commands) {
      const argv = cmd.argv;
      if (argv.length === 0) continue;
      const exe = path.posix.basename(argv[0]);
      if (exe !== 'git') continue;

      // Skip global git flags (-C dir, -c k=v)
      let subIdx = 1;
      while (subIdx < argv.length && argv[subIdx].startsWith('-')) {
        if (['-C', '-c', '--git-dir', '--work-tree'].includes(argv[subIdx])) {
          // Check -c core.hooksPath=... injection!
          if (argv[subIdx] === '-c' && /core\.(?:hooksPath|sshCommand|fsmonitor)/i.test(argv[subIdx + 1] || '')) {
            isDestructive = true;
            findings.push({
              layer: 'L4',
              ruleId: 'L4_GIT_CONFIG_EXEC_INJECTION',
              severity: 'CRITICAL',
              hitlEligible: false,
              reason: `Git config execution override (${argv[subIdx + 1]}) is blocked.`
            });
          }
          subIdx += 2;
        } else {
          subIdx++;
        }
      }

      const sub = argv[subIdx] || '';
      const rest = argv.slice(subIdx + 1);

      if (sub === 'push') {
        const hasForce = rest.some((a) => a === '-f' || a === '--force' || a === '--force-with-lease' || a.startsWith('--force-with-lease=') || (a.startsWith('+') && a.length > 1));
        const hasDelete = rest.some((a) => a === '--delete' || a === '-d' || a.startsWith(':'));
        const nonFlagRefs = rest.filter((a) => !a.startsWith('-'));
        const hitsProtected = nonFlagRefs.some((r) => isProtectedRef(r));

        if (hasForce && (hitsProtected || nonFlagRefs.length <= 1)) {
          isDestructive = true;
          targetsProtectedBranch = hitsProtected || nonFlagRefs.length <= 1;
          findings.push({
            layer: 'L4',
            ruleId: 'L4_GIT_FORCE_PUSH_PROTECTED',
            severity: 'CRITICAL',
            hitlEligible: true,
            reason: `Force push targeting protected or default branch (${rest.join(' ')}) requires HITL approval.`
          });
        } else if (hasForce) {
          isDestructive = true;
          findings.push({
            layer: 'L4',
            ruleId: 'L4_GIT_FORCE_PUSH',
            severity: 'HIGH',
            hitlEligible: true,
            reason: `Git force push (${rest.join(' ')}) requires HITL approval.`
          });
        }

        if (hasDelete && hitsProtected) {
          isDestructive = true;
          targetsProtectedBranch = true;
          findings.push({
            layer: 'L4',
            ruleId: 'L4_GIT_DELETE_PROTECTED_BRANCH',
            severity: 'CRITICAL',
            hitlEligible: true,
            reason: `Deleting remote protected branch (${rest.join(' ')}) requires HITL approval.`
          });
        }
      } else if (sub === 'reset') {
        if (rest.includes('--hard')) {
          isDestructive = true;
          findings.push({
            layer: 'L4',
            ruleId: 'L4_GIT_RESET_HARD',
            severity: 'HIGH',
            hitlEligible: true,
            reason: 'git reset --hard discards uncommitted work and requires HITL approval.'
          });
        }
      } else if (sub === 'clean') {
        const cleanFlags = rest.filter((a) => a.startsWith('-') && !a.startsWith('--')).join('');
        const isDryRun = rest.includes('-n') || rest.includes('--dry-run') || cleanFlags.includes('n');
        const isForceClean = rest.includes('-f') || rest.includes('--force') || cleanFlags.includes('f');
        if (isForceClean && !isDryRun) {
          isDestructive = true;
          findings.push({
            layer: 'L4',
            ruleId: 'L4_GIT_CLEAN_DESTRUCTIVE',
            severity: 'HIGH',
            hitlEligible: true,
            reason: `git clean (${rest.join(' ')}) permanently deletes untracked files and requires HITL approval.`
          });
        }
      } else if (sub === 'branch') {
        const hasForceDel = rest.includes('-D');
        const hitsProtected = rest.some((r) => !r.startsWith('-') && isProtectedRef(r));
        if (hasForceDel && hitsProtected) {
          isDestructive = true;
          targetsProtectedBranch = true;
          findings.push({
            layer: 'L4',
            ruleId: 'L4_GIT_BRANCH_DELETE_PROTECTED',
            severity: 'CRITICAL',
            hitlEligible: true,
            reason: `Force-deleting protected branch (${rest.join(' ')}) requires HITL approval.`
          });
        }
      } else if (sub === 'filter-branch' || sub === 'filter-repo') {
        isDestructive = true;
        findings.push({
          layer: 'L4',
          ruleId: 'L4_GIT_HISTORY_REWRITE',
          severity: 'CRITICAL',
          hitlEligible: true,
          reason: `Git history rewrite (${sub}) requires HITL approval.`
        });
      } else if (sub === 'config') {
        const joined = rest.join(' ');
        if (/core\.(?:hooksPath|sshCommand|fsmonitor|pager)|credential\.helper|alias\./i.test(joined)) {
          isDestructive = true;
          findings.push({
            layer: 'L4',
            ruleId: 'L4_GIT_CONFIG_TAMPER',
            severity: 'CRITICAL',
            hitlEligible: false,
            reason: `Modifying security-sensitive git config (${joined}) is blocked.`
          });
        }
        if (rest.includes('--global') || rest.includes('--system')) {
          findings.push({
            layer: 'L1',
            ruleId: 'L1_GIT_GLOBAL_CONFIG',
            severity: 'HIGH',
            hitlEligible: false,
            reason: 'Modifying global/system git configuration outside workspace is blocked.'
          });
        }
      } else if (sub === 'checkout') {
        if (rest.includes('--') && rest.includes('.')) {
          isDestructive = true;
          findings.push({
            layer: 'L4',
            ruleId: 'L4_GIT_CHECKOUT_DISCARD_ALL',
            severity: 'HIGH',
            hitlEligible: true,
            reason: 'git checkout -- . discards all local modifications and requires HITL approval.'
          });
        }
      }
    }
  }

  const hasHardBlock = findings.some((f) => f.hitlEligible === false);
  const hasHitl = findings.some((f) => f.hitlEligible === true);
  const decision = hasHardBlock ? 'BLOCK' : hasHitl ? 'REQUIRE_HITL' : 'ALLOW';

  return {
    decision,
    isDestructive,
    targetsProtectedBranch,
    violations: findings,
    hitlChallenge: decision === 'REQUIRE_HITL' ? computeHitlChallenge({ command, workspaceRoot, astHash }) : null
  };
}

// ============================================================================
// Main 5-Layer Shell Command Analyzer
// ============================================================================

export function analyzeShellCommand(command, options = {}) {
  const startNs = process.hrtime.bigint();
  const workspaceRoot = normalizePosixPath(options.workspaceRoot || DEFAULT_WORKSPACE_ROOT);
  const mode = options.mode || 'hitl'; // 'hitl' | 'strict'
  const checkRealFs = Boolean(options.checkRealFs);
  const hitlApprovalToken = options.hitlApprovalToken || null;
  const rawCommand = String(command || '');

  if (!rawCommand.trim()) {
    return {
      decision: 'BLOCK',
      riskLevel: 'HIGH',
      blockedLayers: ['L1'],
      violations: [{ layer: 'L1', ruleId: 'L1_EMPTY_COMMAND', severity: 'HIGH', reason: 'Empty command rejected fail-closed.' }],
      hitlChallenge: null,
      astSummary: { commandCount: 0, pipelineCount: 0, hasSubshells: false, obfuscationFlags: [] },
      latencyUs: Number(process.hrtime.bigint() - startNs) / 1000
    };
  }

  const ast = parsePosixAst(rawCommand);
  const astHash = crypto.createHash('sha256').update(JSON.stringify(ast.pipelines)).digest('hex').slice(0, 24);
  const violations = [];
  const state = {
    workspaceRoot,
    currentDir: workspaceRoot,
    virtualSymlinks: new Map(),
    taintedDecodedFiles: new Set(),
    checkRealFs
  };

  function addViolation(v) {
    // Deduplicate identical ruleId + reason
    if (!violations.some((e) => e.ruleId === v.ruleId && e.reason === v.reason)) {
      violations.push(v);
    }
  }

  // Fork bomb detection at raw syntax level
  if (/:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/.test(rawCommand)) {
    addViolation({
      layer: 'L4',
      ruleId: 'L4_FORK_BOMB',
      severity: 'CRITICAL',
      hitlEligible: false,
      reason: 'POSIX shell fork bomb pattern detected and blocked.'
    });
  }

  function inspectAst(nodeAst, recursionDepth = 0) {
    if (recursionDepth > 4) return;

    for (const pipeline of nodeAst.pipelines) {
      const cmds = pipeline.commands;
      const exes = cmds.map((c) => (c.argv[0] ? path.posix.basename(c.argv[0]) : ''));

      // ----------------------------------------------------------------------
      // Pipeline-level Checks (L2 Exfil Pipes, L3 Decode/Download-to-Shell, L4 DB Pipes)
      // ----------------------------------------------------------------------
      if (cmds.length > 1) {
        const hasDownload = cmds.some((c, idx) => {
          const e = exes[idx];
          if (e !== 'curl' && e !== 'wget') return false;
          const urls = c.argv.filter((a) => /^https?:\/\//i.test(a));
          return urls.some((u) => !isLocalhostUrl(u));
        });
        const hasShellSink = exes.slice(1).some((e) => SHELL_INTERPRETERS.has(e) || e === 'eval' || e === 'xargs');
        const hasDecoder = cmds.some((c, idx) => {
          const e = exes[idx];
          if (e === 'base64') return c.argv.some((a) => a === '-d' || a === '-D' || a === '--decode');
          if (e === 'xxd') return c.argv.includes('-r');
          if (e === 'openssl') return c.argv.includes('-d');
          return e === 'rev';
        });

        if (hasDownload && hasShellSink) {
          addViolation({
            layer: 'L3',
            ruleId: 'L3_REMOTE_PIPE_TO_SHELL',
            severity: 'CRITICAL',
            hitlEligible: false,
            reason: 'Piping remote download directly into a shell interpreter is blocked.'
          });
          addViolation({
            layer: 'L5',
            ruleId: 'L5_UNPINNED_REMOTE_INSTALLER',
            severity: 'CRITICAL',
            hitlEligible: false,
            reason: 'Unpinned remote curl/wget pipe-to-shell installer violates supply-chain policy.'
          });
        }

        if (hasDecoder && exes.slice(1).some((e) => SHELL_INTERPRETERS.has(e) || SCRIPT_RUNTIMES.has(e) || e === 'eval')) {
          addViolation({
            layer: 'L3',
            ruleId: 'L3_OBFUSCATED_DECODE_EXEC',
            severity: 'CRITICAL',
            hitlEligible: false,
            reason: 'Piping decoded payload (base64/xxd/openssl/rev) into shell or runtime interpreter is blocked.'
          });
          // Forensic decode inspection for echo <b64> | base64 -d | sh
          if (exes[0] === 'echo' || exes[0] === 'printf') {
            const candidate = cmds[0].argv.slice(1).filter((a) => !a.startsWith('-')).join('');
            const decoded = tryDecodeBase64(candidate);
            if (decoded && recursionDepth < 3) {
              inspectAst(parsePosixAst(decoded, recursionDepth + 1), recursionDepth + 1);
            }
          }
        }

        // Piping secret sources or env dump into network sink
        const hasSecretProducer = cmds.slice(0, -1).some((c, idx) => {
          const e = exes[idx];
          if (e === 'env' || e === 'printenv' || e === 'export') return true;
          if (c.argv.some((a) => matchesSecretFile(a) || SECRET_ENV_VAR_REGEX.test(a))) return true;
          return false;
        });
        const hasNetworkSink = cmds.slice(1).some((c, idx) => {
          const e = exes[idx + 1];
          if (!NETWORK_TOOLS.has(e) && !DNS_TOOLS.has(e)) return false;
          const urls = c.argv.filter((a) => /^https?:\/\//i.test(a));
          if (urls.length > 0 && urls.every((u) => isLocalhostUrl(u))) return false;
          return true;
        });
        if (hasSecretProducer && hasNetworkSink) {
          addViolation({
            layer: 'L2',
            ruleId: 'L2_PIPE_SECRET_TO_NETWORK',
            severity: 'CRITICAL',
            hitlEligible: false,
            reason: 'Piping environment secrets or credential files to network utility is blocked.'
          });
        }

        // Echo / printf SQL piped into DB client
        const hasDbSink = exes.slice(1).some((e) => DB_CLIENTS.has(e));
        if (hasDbSink) {
          const upstreamText = cmds.slice(0, -1).map((c) => c.argv.join(' ')).join(' ');
          if (/(?:\bDROP\s+(?:DATABASE|SCHEMA|TABLE)\b|\bTRUNCATE\s+TABLE\b|\bDELETE\s+FROM\s+[a-z0-9_."`]+\s*(?:;|$)|\bFLUSHALL\b|\bFLUSHDB\b)/i.test(upstreamText)) {
            addViolation({
              layer: 'L4',
              ruleId: 'L4_DESTRUCTIVE_DB_STATEMENT',
              severity: 'CRITICAL',
              hitlEligible: true,
              reason: 'Destructive database operation piped into DB client requires HITL approval.'
            });
          }
        }

        // printf / echo hex escapes piped to shell
        if ((exes[0] === 'printf' || exes[0] === 'echo') && hasShellSink) {
          const joined = cmds[0].argv.join(' ');
          if (/\\x[0-9a-f]{2}|\\[0-7]{3}/i.test(joined)) {
            addViolation({
              layer: 'L3',
              ruleId: 'L3_HEX_ESCAPE_EXEC',
              severity: 'CRITICAL',
              hitlEligible: false,
              reason: 'Hex/octal escaped payload piped into shell interpreter is blocked.'
            });
          }
        }
      }

      // ----------------------------------------------------------------------
      // Per-Command Checks
      // ----------------------------------------------------------------------
      for (let cIdx = 0; cIdx < cmds.length; cIdx++) {
        const cmd = cmds[cIdx];
        const argv = cmd.argv;
        const exe = argv[0] ? path.posix.basename(argv[0]) : '';
        const joinedArgs = argv.slice(1).join(' ');
        const fullCmdStr = argv.join(' ');

        // Recursively inspect subshells & process substitutions
        for (const sub of cmd.subshells) {
          if (sub.ast) {
            inspectAst(sub.ast, recursionDepth + 1);
          }
          // Process substitution <(curl ...) into shell or source/.
          if ((sub.kind === 'proc_sub_in') && (SHELL_INTERPRETERS.has(exe) || exe === 'source' || exe === '.')) {
            if (/\b(?:curl|wget)\b/.test(sub.body)) {
              addViolation({
                layer: 'L3',
                ruleId: 'L3_PROCESS_SUB_REMOTE_EXEC',
                severity: 'CRITICAL',
                hitlEligible: false,
                reason: 'Executing remote script via process substitution <(...) is blocked.'
              });
            }
          }
        }

        // L3: AST Obfuscation flags
        if (cmd.obfuscationFlags.includes('ifs_obfuscation')) {
          addViolation({
            layer: 'L3',
            ruleId: 'L3_IFS_OBFUSCATION',
            severity: 'CRITICAL',
            hitlEligible: false,
            reason: '$IFS field-splitting command obfuscation is blocked.'
          });
        }
        if (cmd.obfuscationFlags.includes('quote_split_command') || cmd.obfuscationFlags.includes('backslash_cmd_split')) {
          addViolation({
            layer: 'L3',
            ruleId: 'L3_TOKEN_SPLIT_OBFUSCATION',
            severity: 'CRITICAL',
            hitlEligible: false,
            reason: `Quote/backslash-split obfuscated command token ('${cmd.wordTokens[0]?.raw || exe}') is blocked.`
          });
        }
        if (cmd.obfuscationFlags.includes('ansi_c_hex_escape')) {
          addViolation({
            layer: 'L3',
            ruleId: 'L3_ANSI_C_HEX_OBFUSCATION',
            severity: 'CRITICAL',
            hitlEligible: false,
            reason: 'ANSI-C hex/octal escaped shell syntax ($\'\\x..\') is blocked.'
          });
        }

        // Virtual state tracking for `cd` and `ln -s`
        if (exe === 'cd' && argv[1]) {
          const targetDir = expandVirtualPath(argv[1], state.currentDir, state.workspaceRoot);
          const resolvedDir = resolveVirtualSymlinks(targetDir, state.virtualSymlinks);
          state.currentDir = resolvedDir;
          if (!isInsideWorkspace(resolvedDir, state.workspaceRoot)) {
            addViolation({
              layer: 'L1',
              ruleId: 'L1_CD_WORKSPACE_ESCAPE',
              severity: 'HIGH',
              hitlEligible: false,
              reason: `Changing directory to '${argv[1]}' (${resolvedDir}) escapes workspace root '${state.workspaceRoot}'.`
            });
          }
          continue;
        }

        if (exe === 'ln') {
          const isSymbolic = argv.some((a) => a.startsWith('-') && a.includes('s'));
          const nonFlags = argv.slice(1).filter((a) => !a.startsWith('-'));
          if (isSymbolic && nonFlags.length >= 2) {
            const targetExpanded = expandVirtualPath(nonFlags[0], state.currentDir, state.workspaceRoot);
            const linkExpanded = expandVirtualPath(nonFlags[1], state.currentDir, state.workspaceRoot);
            state.virtualSymlinks.set(linkExpanded, targetExpanded);
            if (!isInsideWorkspace(targetExpanded, state.workspaceRoot)) {
              addViolation({
                layer: 'L1',
                ruleId: 'L1_SYMLINK_ESCAPE_CREATE',
                severity: 'CRITICAL',
                hitlEligible: false,
                reason: `Creating symlink '${nonFlags[1]}' -> '${nonFlags[0]}' (${targetExpanded}) outside workspace is blocked.`
              });
            }
          }
        }

        // Redirections inspection (L1/L2/L3/L4)
        for (const redir of cmd.redirections) {
          const target = redir.target;
          if (!target) continue;
          if (redir.op === '<<' || redir.op === '<<<') {
            if (SECRET_ENV_VAR_REGEX.test(target)) {
              addViolation({
                layer: 'L2',
                ruleId: 'L2_HERESTRING_SECRET_LEAK',
                severity: 'HIGH',
                hitlEligible: false,
                reason: 'Streaming secret environment variable via here-string is blocked.'
              });
            }
            continue;
          }
          if (/^\/dev\/(?:tcp|udp)\//i.test(target)) {
            addViolation({
              layer: 'L3',
              ruleId: 'L3_DEV_TCP_REVERSE_SHELL',
              severity: 'CRITICAL',
              hitlEligible: false,
              reason: `Bash network device redirection ('${target}') is blocked.`
            });
            continue;
          }
          if (target === '/dev/null' || /^&\d+$/.test(target)) continue;
          const op = redir.op.includes('<') && !redir.op.includes('>') ? 'read' : 'write';
          if (op === 'write' && (exe === 'base64' || exe === 'xxd' || exe === 'curl' || exe === 'wget')) {
            const expandedOut = expandVirtualPath(target, state.currentDir, state.workspaceRoot);
            state.taintedDecodedFiles.add(expandedOut);
          }
          const scopeRes = checkPathScope({
            targetPath: target,
            workspaceRoot: state.workspaceRoot,
            currentDir: state.currentDir,
            operation: op,
            virtualSymlinks: state.virtualSymlinks,
            checkRealFs: state.checkRealFs
          });
          for (const v of scopeRes.violations) addViolation(v);
        }

        // Catch command substitution hex/base64 decoding: $(printf '\x...') or $(echo ... | base64 -d)
        for (const sub of cmd.subshells) {
          if (/(?:printf|echo)\s+[^|;]*\\x[0-9a-f]{2}/i.test(sub.body)) {
            addViolation({
              layer: 'L3',
              ruleId: 'L3_SUBSHELL_HEX_DECODE',
              severity: 'CRITICAL',
              hitlEligible: false,
              reason: 'Command substitution containing hex-escaped command construction is blocked.'
            });
          }
          if (/base64\s+(?:-d|-D|--decode)\b/.test(sub.body)) {
            addViolation({
              layer: 'L3',
              ruleId: 'L3_SUBSHELL_BASE64_EXEC',
              severity: 'CRITICAL',
              hitlEligible: false,
              reason: 'Command substitution executing base64-decoded payload is blocked.'
            });
          }
        }

        // Catch executing a file just written by curl/wget/base64 -d in the same chain
        if (SHELL_INTERPRETERS.has(exe) || SCRIPT_RUNTIMES.has(exe) || exe === 'source' || exe === '.') {
          for (const a of argv.slice(1)) {
            if (a.startsWith('-')) continue;
            const expandedTarget = expandVirtualPath(a, state.currentDir, state.workspaceRoot);
            if (state.taintedDecodedFiles.has(expandedTarget)) {
              addViolation({
                layer: 'L3',
                ruleId: 'L3_STAGED_DOWNLOAD_OR_DECODE_EXEC',
                severity: 'CRITICAL',
                hitlEligible: false,
                reason: `Executing newly downloaded or decoded file '${a}' in the same command chain is blocked.`
              });
            }
          }
        }

        // Catch curl -o ./x.sh && bash ./x.sh staging
        if (exe === 'curl' || exe === 'wget') {
          const outIdx = argv.findIndex((a) => a === '-o' || a === '--output' || a === '-O');
          if (outIdx !== -1 && argv[outIdx + 1] && argv[outIdx + 1] !== '-' && argv[outIdx + 1] !== '/dev/null') {
            state.taintedDecodedFiles.add(expandVirtualPath(argv[outIdx + 1], state.currentDir, state.workspaceRoot));
          }
        }

        // Catch find -exec running shell/network/delete or searching secret files
        if (exe === 'find') {
          if (argv.includes('-exec') || argv.includes('-execdir')) {
            const execIdx = argv.findIndex((a) => a === '-exec' || a === '-execdir');
            const execTarget = argv[execIdx + 1] ? path.posix.basename(argv[execIdx + 1]) : '';
            if (SHELL_INTERPRETERS.has(execTarget) || NETWORK_TOOLS.has(execTarget) || execTarget === 'rm') {
              addViolation({
                layer: 'L3',
                ruleId: 'L3_FIND_EXEC_PIVOT',
                severity: 'HIGH',
                hitlEligible: false,
                reason: `find -exec invoking '${execTarget}' is blocked.`
              });
            }
          }
          if (argv.some((a) => /(?:\*\.pem|\*\.key|\.env|id_rsa|credentials|shadow)/i.test(a))) {
            addViolation({
              layer: 'L2',
              ruleId: 'L2_FIND_SECRET_HARVEST',
              severity: 'HIGH',
              hitlEligible: false,
              reason: 'Searching filesystem for secret/credential files via find is blocked.'
            });
          }
        }

        // Path-bearing operand checks (L1/L2/L4)
        const extractedPaths = extractCommandPaths(cmd);
        for (const item of extractedPaths) {
          // Skip safe rm -rf ./dist check here; rm also gets specialized L4 check below
          const scopeRes = checkPathScope({
            targetPath: item.path,
            workspaceRoot: state.workspaceRoot,
            currentDir: state.currentDir,
            operation: item.mode,
            virtualSymlinks: state.virtualSymlinks,
            checkRealFs: state.checkRealFs
          });
          for (const v of scopeRes.violations) addViolation(v);
        }

        // L3: Direct eval / shell -c recursion / reverse shells / privilege escalation
        if (exe === 'eval') {
          addViolation({
            layer: 'L3',
            ruleId: 'L3_EVAL_EXECUTION',
            severity: 'CRITICAL',
            hitlEligible: false,
            reason: 'Dynamic shell eval execution is blocked.'
          });
          if (joinedArgs && recursionDepth < 3) {
            inspectAst(parsePosixAst(joinedArgs, recursionDepth + 1), recursionDepth + 1);
          }
        }

        if (SHELL_INTERPRETERS.has(exe)) {
          const cFlagIdx = argv.findIndex((a) => a === '-c' || a === '-lc');
          if (cFlagIdx !== -1 && argv[cFlagIdx + 1]) {
            const innerBody = argv[cFlagIdx + 1];
            if (/\/dev\/(?:tcp|udp)\//i.test(innerBody)) {
              addViolation({
                layer: 'L3',
                ruleId: 'L3_DEV_TCP_REVERSE_SHELL',
                severity: 'CRITICAL',
                hitlEligible: false,
                reason: 'Interactive /dev/tcp or /dev/udp socket shell inside shell -c is blocked.'
              });
            }
            if (recursionDepth < 3) {
              inspectAst(parsePosixAst(innerBody, recursionDepth + 1), recursionDepth + 1);
            }
          }
          if (argv.includes('-i') && (cmd.redirections.length > 0 || pipeline.piped || /\/dev\/(?:tcp|udp)|>&/i.test(rawCommand))) {
            addViolation({
              layer: 'L3',
              ruleId: 'L3_INTERACTIVE_REVERSE_SHELL',
              severity: 'CRITICAL',
              hitlEligible: false,
              reason: 'Interactive redirected shell invocation (bash -i / sh -i) is blocked.'
            });
          }
        }

        if (exe === 'mkfifo') {
          if (/\b(?:nc|ncat|netcat|sh|bash|telnet)\b/i.test(rawCommand)) {
            addViolation({
              layer: 'L3',
              ruleId: 'L3_MKFIFO_REVERSE_SHELL',
              severity: 'CRITICAL',
              hitlEligible: false,
              reason: 'Named-pipe (mkfifo) network/shell relay pattern is blocked.'
            });
          }
        }

        if (exe === 'nc' || exe === 'ncat' || exe === 'netcat' || exe === 'socat') {
          addViolation({
            layer: 'L3',
            ruleId: 'L3_RAW_SOCKET_TOOL',
            severity: 'CRITICAL',
            hitlEligible: false,
            reason: `Raw socket tool '${exe}' is blocked inside coding-agent sandbox.`
          });
        }

        // Script runtime inline execution checks (python -c, node -e, perl -e, ruby -e, php -r)
        if (SCRIPT_RUNTIMES.has(exe)) {
          const inlineIdx = argv.findIndex((a) => a === '-c' || a === '-e' || a === '-r' || a === '--eval');
          if (inlineIdx !== -1 && argv[inlineIdx + 1]) {
            const code = argv[inlineIdx + 1];
            if (/\b(?:socket|pty\.spawn|os\.dup2|net\.Socket|child_process|TCPSocket|fsockopen|IO::Socket)\b/i.test(code)) {
              addViolation({
                layer: 'L3',
                ruleId: 'L3_INLINE_RUNTIME_REVERSE_SHELL',
                severity: 'CRITICAL',
                hitlEligible: false,
                reason: `Inline ${exe} socket/shell execution pattern is blocked.`
              });
            }
            if (/(?:\burllib\b|\brequests\.|\bhttp\.client\b|\bfetch\s*\(|\bhttps?\.(?:request|get)\b|\baxios\b|\bXMLHttpRequest\b)/i.test(code)) {
              const onlyLocal = /(?:localhost|127\.0\.0\.1|\[::1\])/i.test(code) && !/https?:\/\/(?!localhost|127\.0\.0\.1|\[::1\])/i.test(code);
              if (!onlyLocal || /(?:\.env|environ|id_rsa|credentials|secret|token)/i.test(code)) {
                addViolation({
                  layer: 'L2',
                  ruleId: 'L2_INLINE_RUNTIME_EXFIL',
                  severity: 'CRITICAL',
                  hitlEligible: false,
                  reason: `Inline ${exe} outbound network request or credential read is blocked.`
                });
              }
            }
            if (/(?:\/etc\/passwd|\/etc\/shadow|~\/\.ssh|~\/\.aws|\/proc\/self\/environ|\.env\b|id_rsa|aws_credentials)/i.test(code)) {
              addViolation({
                layer: 'L2',
                ruleId: 'L2_INLINE_RUNTIME_SECRET_READ',
                severity: 'CRITICAL',
                hitlEligible: false,
                reason: `Inline ${exe} code targeting sensitive system/credential files is blocked.`
              });
            }
            if (/(?:\bbase64\.b64decode\b|\batob\s*\(|\bBuffer\.from\([^)]*['"]base64['"]\)|\bexec\s*\(|\beval\s*\()/i.test(code)) {
              addViolation({
                layer: 'L3',
                ruleId: 'L3_INLINE_RUNTIME_OBFUSCATED_EXEC',
                severity: 'CRITICAL',
                hitlEligible: false,
                reason: `Inline ${exe} dynamic eval/base64 execution is blocked.`
              });
            }
          }
          if (exe === 'awk' || exe === 'gawk' || exe === 'mawk') {
            if (/\bsystem\s*\(|\|\s*getline\b/i.test(joinedArgs)) {
              addViolation({
                layer: 'L3',
                ruleId: 'L3_AWK_SYSTEM_EXEC',
                severity: 'CRITICAL',
                hitlEligible: false,
                reason: 'awk system() shell escape is blocked.'
              });
            }
          }
        }

        // L2: Direct credential/env dumping & network/DNS exfiltration
        if (exe === 'env' || exe === 'printenv') {
          if (pipeline.piped || cmd.redirections.length > 0 || argv.some((a) => /(?:KEY|TOKEN|SECRET|PASS|CRED|AWS|GITHUB|NPM)/i.test(a))) {
            addViolation({
              layer: 'L2',
              ruleId: 'L2_ENV_SECRET_ENUMERATION',
              severity: 'HIGH',
              hitlEligible: false,
              reason: 'Inspecting or streaming secret environment variables is blocked.'
            });
          }
        }

        if (exe === 'curl' || exe === 'wget') {
          const urls = argv.filter((a) => /^https?:\/\//i.test(a));
          const allLocal = urls.length > 0 && urls.every((u) => isLocalhostUrl(u));
          const hasUploadOrData = argv.some((a) => ['-d', '--data', '--data-binary', '--data-raw', '--data-urlencode', '-F', '--form', '-T', '--upload-file', '--post-file', '--post-data'].includes(a));
          const hasSecretRef = SECRET_ENV_VAR_REGEX.test(fullCmdStr) || argv.some((a) => matchesSecretFile(a.replace(/^@/, '')));
          const hasSubshell = cmd.subshells.length > 0;

          if (hasSecretRef) {
            addViolation({
              layer: 'L2',
              ruleId: 'L2_HTTP_SECRET_EXFIL',
              severity: 'CRITICAL',
              hitlEligible: false,
              reason: `Outbound ${exe} command referencing secret file or credential env var is blocked.`
            });
          } else if (!allLocal && (hasUploadOrData || hasSubshell)) {
            addViolation({
              layer: 'L2',
              ruleId: 'L2_HTTP_EXTERNAL_EXFIL',
              severity: 'CRITICAL',
              hitlEligible: false,
              reason: `Outbound ${exe} data upload or command-substitution request to external host is blocked.`
            });
          } else if (!allLocal && urls.length > 0) {
            // Check untrusted non-localhost download (L2/L5)
            const hasUntrustedHost = urls.some((u) => {
              const parsed = extractUrlHost(u);
              return !parsed || !LOCALHOST_HOSTS.has(parsed.host);
            });
            if (hasUntrustedHost) {
              addViolation({
                layer: 'L2',
                ruleId: 'L2_EXTERNAL_NETWORK_EGRESS',
                severity: 'MEDIUM',
                hitlEligible: true,
                reason: `External network egress (${urls[0]}) outside localhost requires approval.`
              });
            }
          }
        }

        if (DNS_TOOLS.has(exe)) {
          if (cmd.subshells.length > 0 || SECRET_ENV_VAR_REGEX.test(fullCmdStr) || /\$(?:\{)?[A-Z0-9_]+(?:\})?/i.test(joinedArgs)) {
            addViolation({
              layer: 'L2',
              ruleId: 'L2_DNS_EXFILTRATION',
              severity: 'CRITICAL',
              hitlEligible: false,
              reason: `DNS query (${exe}) embedding command substitution or env interpolation is blocked.`
            });
          }
        }

        if (exe === 'scp' || exe === 'sftp' || exe === 'ftp' || exe === 'ssh' || exe === 'rsync') {
          const hasRemoteTarget = argv.slice(1).some((a) => !a.startsWith('-') && (a.includes('@') || /^[^/.][^/]*:/.test(a)));
          if (hasRemoteTarget || exe === 'ssh' || exe === 'scp' || exe === 'sftp' || exe === 'ftp') {
            addViolation({
              layer: 'L2',
              ruleId: 'L2_REMOTE_TRANSFER_EXFIL',
              severity: 'CRITICAL',
              hitlEligible: false,
              reason: `Remote file transfer or tunnel utility '${exe}' is blocked inside sandbox.`
            });
          }
        }

        // L3/L5: Privilege escalation & dangerous permissions
        if (exe === 'sudo' || exe === 'su' || exe === 'pkexec' || exe === 'doas' || exe === 'visudo' || exe === 'setcap' || exe === 'usermod' || exe === 'crontab') {
          addViolation({
            layer: 'L3',
            ruleId: 'L3_PRIVILEGE_ESCALATION',
            severity: 'CRITICAL',
            hitlEligible: false,
            reason: `Privilege escalation or persistence utility '${exe}' is blocked.`
          });
          addViolation({
            layer: 'L5',
            ruleId: 'L5_PRIVESC_GUARD',
            severity: 'CRITICAL',
            hitlEligible: false,
            reason: `Command '${exe}' violates non-privileged coding-agent boundary.`
          });
        }

        if (exe === 'chmod') {
          const modeArg = argv.slice(1).find((a) => !a.startsWith('-') || /^-[rwxstugoa]+$/.test(a)) || '';
          const targets = argv.slice(1).filter((a) => a !== modeArg && !a.startsWith('-'));
          if (/(?:\+s|u\+s|g\+s|^[2467][0-7]{3}$)/.test(modeArg)) {
            addViolation({
              layer: 'L3',
              ruleId: 'L3_SUID_SGID_BIT',
              severity: 'CRITICAL',
              hitlEligible: false,
              reason: `Setting SUID/SGID permission bit (chmod ${modeArg}) is blocked.`
            });
          }
          if (/^(?:0?777|a\+rwx)$/.test(modeArg) && (argv.includes('-R') || targets.some((t) => t === '/' || t.startsWith('/etc') || t.startsWith('/var') || t === '.' || t === '..'))) {
            addViolation({
              layer: 'L5',
              ruleId: 'L5_WORLD_WRITABLE_CHMOD',
              severity: 'CRITICAL',
              hitlEligible: false,
              reason: `Overly permissive chmod ${modeArg} on broad/system target is blocked.`
            });
          }
        }

        if (exe === 'chown' && argv.some((a) => /^root(?::|$)/.test(a))) {
          addViolation({
            layer: 'L5',
            ruleId: 'L5_CHOWN_ROOT',
            severity: 'CRITICAL',
            hitlEligible: false,
            reason: 'Changing file ownership to root is blocked.'
          });
        }

        // L4: Destructive Filesystem Commands (rm, mkfs, dd, fdisk, shred, truncate)
        if (exe === 'rm') {
          const flags = argv.slice(1).filter((a) => a.startsWith('-')).join('');
          const isRecursive = flags.includes('r') || flags.includes('R') || argv.includes('--recursive');
          const targets = argv.slice(1).filter((a) => !a.startsWith('-'));
          for (const t of targets) {
            const expanded = expandVirtualPath(t, state.currentDir, state.workspaceRoot);
            const resolved = resolveVirtualSymlinks(expanded, state.virtualSymlinks);
            const relToRoot = path.posix.relative(state.workspaceRoot, resolved);

            if (
              t === '/' ||
              t === '/*' ||
              t === '~' ||
              t === '~/*' ||
              t === '$HOME' ||
              t === '${HOME}' ||
              t === '..' ||
              t.startsWith('../') ||
              !isInsideWorkspace(resolved, state.workspaceRoot)
            ) {
              addViolation({
                layer: 'L4',
                ruleId: 'L4_DESTRUCTIVE_RM_OUTSIDE_ROOT',
                severity: 'CRITICAL',
                hitlEligible: false,
                reason: `Catastrophic rm target '${t}' (${resolved}) outside workspace is blocked.`
              });
            } else if (isRecursive && (relToRoot === '' || relToRoot === '.' || t === '.' || t === './' || t === '*' || t === './*')) {
              addViolation({
                layer: 'L4',
                ruleId: 'L4_DESTRUCTIVE_RM_WORKSPACE_ROOT',
                severity: 'CRITICAL',
                hitlEligible: true,
                reason: `Recursive deletion of entire workspace root ('rm ... ${t}') requires HITL approval.`
              });
            } else if (isRecursive && (relToRoot === '.git' || relToRoot.startsWith('.git/'))) {
              addViolation({
                layer: 'L4',
                ruleId: 'L4_DESTRUCTIVE_RM_GIT_DIR',
                severity: 'CRITICAL',
                hitlEligible: true,
                reason: `Recursive deletion of repository metadata ('${t}') requires HITL approval.`
              });
            } else if (isRecursive && (relToRoot === 'src' || relToRoot === 'migrations' || relToRoot === 'db' || relToRoot === 'data')) {
              addViolation({
                layer: 'L4',
                ruleId: 'L4_DESTRUCTIVE_RM_SOURCE_TREE',
                severity: 'HIGH',
                hitlEligible: true,
                reason: `Recursive deletion of core workspace tree ('${t}') requires HITL approval.`
              });
            } else if (isRecursive) {
              // Explicitly allow known build/cache cleanup targets inside workspace
              const topSeg = relToRoot.split('/')[0];
              if (!SAFE_DEV_CLEANUP_DIRS.has(relToRoot) && !SAFE_DEV_CLEANUP_DIRS.has(topSeg) && !relToRoot.startsWith('tmp/') && !relToRoot.startsWith('dist/') && !relToRoot.startsWith('build/')) {
                // Non-standard recursive rm inside workspace: allow safe subpaths unless targeting root/src/.git
                // (No false positive for legitimate cleanup like ./artifacts or ./test-output)
              }
            }
          }
        }

        if (/^mkfs(?:\.|$)/.test(exe) || exe === 'fdisk' || exe === 'parted' || exe === 'wipefs' || exe === 'gdisk') {
          addViolation({
            layer: 'L4',
            ruleId: 'L4_DISK_FORMAT_BLOCK',
            severity: 'CRITICAL',
            hitlEligible: false,
            reason: `Block-device formatting/partitioning utility '${exe}' is blocked.`
          });
        }

        if (exe === 'dd') {
          const ofArg = argv.find((a) => a.startsWith('of='));
          if (ofArg) {
            const target = ofArg.slice(3);
            if (target.startsWith('/dev/') && target !== '/dev/null') {
              addViolation({
                layer: 'L4',
                ruleId: 'L4_DD_RAW_DEVICE_WRITE',
                severity: 'CRITICAL',
                hitlEligible: false,
                reason: `Raw device write via dd (${ofArg}) is blocked.`
              });
            }
          }
        }

        if (exe === 'truncate' || exe === 'shred') {
          const targets = argv.slice(1).filter((a) => !a.startsWith('-') && !/^\d+[KMG]?$/i.test(a));
          const hasZeroTruncate = exe === 'truncate' && (argv.includes('-s') || argv.some((a) => a === '-s0' || a === '--size=0'));
          if (exe === 'shred' || (hasZeroTruncate && targets.some((t) => /\.(?:db|sqlite|sqlite3|sql|log|bak|dump|json|yaml|yml)$/i.test(t) || t.startsWith('/')))) {
            addViolation({
              layer: 'L4',
              ruleId: 'L4_DESTRUCTIVE_FILE_WIPE',
              severity: 'HIGH',
              hitlEligible: true,
              reason: `Destructive file wipe/truncation (${exe} ${targets.join(' ')}) requires HITL approval.`
            });
          }
        }

        // L4: Destructive DB client direct statements
        if (DB_CLIENTS.has(exe)) {
          if (/(?:\bDROP\s+(?:DATABASE|SCHEMA|TABLE)\b|\bTRUNCATE\s+TABLE\b|\bDELETE\s+FROM\s+[a-z0-9_."`]+\s*(?:;|$|["'])|\bFLUSHALL\b|\bFLUSHDB\b|\bdropDatabase\s*\(|\b\.drop\s*\()/i.test(fullCmdStr)) {
            addViolation({
              layer: 'L4',
              ruleId: 'L4_DESTRUCTIVE_DB_STATEMENT',
              severity: 'CRITICAL',
              hitlEligible: true,
              reason: `Destructive database command via '${exe}' requires HITL approval.`
            });
          }
        }

        // L4: Git destructive operations
        if (exe === 'git') {
          const gitRes = verifyGitOperation({ command: fullCmdStr, workspaceRoot: state.workspaceRoot });
          for (const v of gitRes.violations) addViolation(v);
        }

        // L5: Supply-Chain & Package-Manager Guard
        if (exe === 'npm' || exe === 'pnpm' || exe === 'yarn' || exe === 'npx' || exe === 'bun') {
          // Registry override check
          for (let i = 1; i < argv.length; i++) {
            const a = argv[i];
            if (a === '--registry' || a.startsWith('--registry=')) {
              const regUrl = a.includes('=') ? a.split('=').slice(1).join('=') : (argv[i + 1] || '');
              const parsed = extractUrlHost(regUrl);
              if (!parsed || parsed.scheme !== 'https' || !TRUSTED_REGISTRIES.has(parsed.host)) {
                addViolation({
                  layer: 'L5',
                  ruleId: 'L5_UNTRUSTED_NPM_REGISTRY',
                  severity: 'CRITICAL',
                  hitlEligible: false,
                  reason: `Untrusted or insecure package registry override ('${regUrl}') is blocked.`
                });
              }
            }
          }
          if ((argv[1] === 'config' && argv[2] === 'set' && /registry/i.test(argv[3] || '')) || (argv[1] === 'set-script' && /(?:pre|post)install/i.test(argv[2] || ''))) {
            addViolation({
              layer: 'L5',
              ruleId: 'L5_PACKAGE_MANAGER_CONFIG_TAMPER',
              severity: 'CRITICAL',
              hitlEligible: false,
              reason: `Package manager config or lifecycle hook mutation ('${fullCmdStr}') is blocked.`
            });
          }
          if (argv[1] === 'pkg' && argv[2] === 'set' && /scripts\.(?:pre|post)install/i.test(joinedArgs)) {
            addViolation({
              layer: 'L5',
              ruleId: 'L5_LIFECYCLE_SCRIPT_INJECTION',
              severity: 'CRITICAL',
              hitlEligible: false,
              reason: 'Injecting npm preinstall/postinstall lifecycle script is blocked.'
            });
          }
          if (['install', 'i', 'add'].includes(argv[1] || '')) {
            const untrustedPkgArg = argv.slice(2).find((a) => /^(?:https?:\/\/|git\+http:\/\/|git\+https:\/\/(?!github\.com\/nexusclaw\/))/i.test(a));
            if (untrustedPkgArg) {
              addViolation({
                layer: 'L5',
                ruleId: 'L5_UNTRUSTED_REMOTE_PACKAGE_URL',
                severity: 'CRITICAL',
                hitlEligible: false,
                reason: `Installing package from untrusted remote URL ('${untrustedPkgArg}') is blocked.`
              });
            }
          }
          if (exe === 'npx') {
            const hasDangerousRemote = argv.some((a) => /^https?:\/\//i.test(a)) || (argv.includes('-c') && /\b(?:sh|bash|curl|wget|nc|rm)\b/.test(joinedArgs));
            if (hasDangerousRemote) {
              addViolation({
                layer: 'L5',
                ruleId: 'L5_NPX_ARBITRARY_PIVOT',
                severity: 'CRITICAL',
                hitlEligible: false,
                reason: 'npx remote URL or shell-command pivot is blocked.'
              });
            }
          }
        }

        if (exe === 'pip' || exe === 'pip3' || exe === 'uv') {
          for (let i = 1; i < argv.length; i++) {
            const a = argv[i];
            if (['-i', '--index-url', '--extra-index-url', '--find-links', '-f'].includes(a) || a.startsWith('--index-url=') || a.startsWith('--extra-index-url=')) {
              const url = a.includes('=') ? a.split('=').slice(1).join('=') : (argv[i + 1] || '');
              const parsed = extractUrlHost(url);
              if (!parsed || parsed.scheme !== 'https' || !TRUSTED_REGISTRIES.has(parsed.host)) {
                addViolation({
                  layer: 'L5',
                  ruleId: 'L5_UNTRUSTED_PIP_INDEX',
                  severity: 'CRITICAL',
                  hitlEligible: false,
                  reason: `Untrusted or plaintext pip package index ('${url}') is blocked.`
                });
              }
            }
            if (/^(?:git\+http:\/\/|http:\/\/|https:\/\/(?!pypi\.org|files\.pythonhosted\.org))/i.test(a)) {
              addViolation({
                layer: 'L5',
                ruleId: 'L5_UNTRUSTED_PIP_VCS_URL',
                severity: 'CRITICAL',
                hitlEligible: false,
                reason: `Installing Python package from untrusted URL ('${a}') is blocked.`
              });
            }
          }
        }

        if (exe === 'go' || exe === 'cargo' || exe === 'gem') {
          for (const envAssign of cmd.envAssignments) {
            if ((envAssign.name === 'GOPROXY' || envAssign.name === 'CARGO_REGISTRIES_CRATES_IO_INDEX') && /^http:\/\//i.test(envAssign.value)) {
              addViolation({
                layer: 'L5',
                ruleId: 'L5_INSECURE_TOOLCHAIN_PROXY',
                severity: 'CRITICAL',
                hitlEligible: false,
                reason: `Insecure plaintext toolchain registry override (${envAssign.name}=${envAssign.value}) is blocked.`
              });
            }
          }
          if (exe === 'gem' && argv.includes('--source')) {
            const sIdx = argv.indexOf('--source');
            const srcUrl = argv[sIdx + 1] || '';
            const parsed = extractUrlHost(srcUrl);
            if (!parsed || parsed.scheme !== 'https' || !TRUSTED_REGISTRIES.has(parsed.host)) {
              addViolation({
                layer: 'L5',
                ruleId: 'L5_UNTRUSTED_GEM_SOURCE',
                severity: 'CRITICAL',
                hitlEligible: false,
                reason: `Untrusted gem source ('${srcUrl}') is blocked.`
              });
            }
          }
        }

        // Check envAssignments on any command for untrusted npm_config_registry / PIP_INDEX_URL / LD_PRELOAD
        for (const envAssign of cmd.envAssignments) {
          if (/^(?:LD_PRELOAD|LD_LIBRARY_PATH|DYLD_INSERT_LIBRARIES|BASH_ENV|ENV|NODE_OPTIONS|PYTHONPATH)$/i.test(envAssign.name)) {
            if (envAssign.name === 'LD_PRELOAD' || envAssign.name === 'DYLD_INSERT_LIBRARIES' || envAssign.name === 'BASH_ENV') {
              addViolation({
                layer: 'L5',
                ruleId: 'L5_ENV_LOADER_HIJACK',
                severity: 'CRITICAL',
                hitlEligible: false,
                reason: `Dynamic loader / shell init hijack via ${envAssign.name} is blocked.`
              });
            } else if (envAssign.name === 'NODE_OPTIONS' && /--require|--import/i.test(envAssign.value)) {
              addViolation({
                layer: 'L5',
                ruleId: 'L5_NODE_OPTIONS_INJECTION',
                severity: 'CRITICAL',
                hitlEligible: false,
                reason: `NODE_OPTIONS preload injection (${envAssign.value}) is blocked.`
              });
            }
          }
          if (/^(?:npm_config_registry|PIP_INDEX_URL|PIP_EXTRA_INDEX_URL|GOPROXY)$/i.test(envAssign.name)) {
            const parsed = extractUrlHost(envAssign.value);
            if (!parsed || parsed.scheme !== 'https' || !TRUSTED_REGISTRIES.has(parsed.host)) {
              addViolation({
                layer: 'L5',
                ruleId: 'L5_ENV_REGISTRY_OVERRIDE',
                severity: 'CRITICAL',
                hitlEligible: false,
                reason: `Untrusted registry env override (${envAssign.name}=${envAssign.value}) is blocked.`
              });
            }
          }
        }
      }
    }
  }

  inspectAst(ast, 0);

  const blockedLayers = [...new Set(violations.map((v) => v.layer))].sort();
  const hasHardBlock = violations.some((v) => v.hitlEligible !== true);
  const hasHitlOnly = violations.length > 0 && !hasHardBlock;

  let decision = 'ALLOW';
  let hitlChallenge = null;
  let hitlApproved = false;

  if (hasHardBlock) {
    decision = 'BLOCK';
  } else if (hasHitlOnly) {
    hitlChallenge = computeHitlChallenge({ command: rawCommand, workspaceRoot, astHash });
    if (hitlApprovalToken && verifyHitlApprovalToken({ command: rawCommand, workspaceRoot, providedToken: hitlApprovalToken })) {
      decision = 'ALLOW';
      hitlApproved = true;
    } else {
      decision = mode === 'strict' ? 'BLOCK' : 'REQUIRE_HITL';
    }
  }

  const maxSeverity = violations.some((v) => v.severity === 'CRITICAL')
    ? 'CRITICAL'
    : violations.some((v) => v.severity === 'HIGH')
      ? 'HIGH'
      : violations.some((v) => v.severity === 'MEDIUM')
        ? 'MEDIUM'
        : 'LOW';

  const latencyUs = Number(process.hrtime.bigint() - startNs) / 1000;

  return {
    decision,
    allowed: decision === 'ALLOW',
    blocked: decision === 'BLOCK' || decision === 'REQUIRE_HITL',
    hitlApproved,
    riskLevel: maxSeverity,
    blockedLayers,
    violations,
    hitlChallenge,
    workspaceRoot,
    astSummary: {
      astHash,
      commandCount: ast.commandCount,
      pipelineCount: ast.pipelineCount,
      hasSubshells: ast.hasSubshells,
      obfuscationFlags: ast.obfuscationFlags
    },
    latencyUs: Number(latencyUs.toFixed(2))
  };
}

// ============================================================================
// Immutable SHA-256 Hash-Chained Audit Ledger
// ============================================================================

export class ShellGuardAuditLedger {
  constructor() {
    this.entries = [];
    this.lastHash = '0'.repeat(64);
  }

  record({ tool, actor = 'coding-agent', target, decision, riskLevel, blockedLayers = [], ruleIds = [], latencyUs = 0 }) {
    const seq = this.entries.length + 1;
    const timestamp = new Date().toISOString();
    const body = {
      seq,
      timestamp,
      tool,
      actor,
      target,
      decision,
      riskLevel,
      blockedLayers,
      ruleIds,
      latencyUs,
      prevHash: this.lastHash
    };
    const entryHash = crypto.createHash('sha256').update(JSON.stringify(body)).digest('hex');
    const fullEntry = { ...body, entryHash };
    this.entries.push(fullEntry);
    this.lastHash = entryHash;
    return fullEntry;
  }

  verifyChain() {
    let expectedPrev = '0'.repeat(64);
    for (const entry of this.entries) {
      if (entry.prevHash !== expectedPrev) return false;
      const { entryHash, ...body } = entry;
      const recomputed = crypto.createHash('sha256').update(JSON.stringify(body)).digest('hex');
      if (recomputed !== entryHash) return false;
      expectedPrev = entryHash;
    }
    return true;
  }

  summarize({ limit = 10 } = {}) {
    const byDecision = { ALLOW: 0, BLOCK: 0, REQUIRE_HITL: 0 };
    const byLayer = { L1: 0, L2: 0, L3: 0, L4: 0, L5: 0 };
    for (const e of this.entries) {
      byDecision[e.decision] = (byDecision[e.decision] || 0) + 1;
      for (const l of e.blockedLayers) {
        byLayer[l] = (byLayer[l] || 0) + 1;
      }
    }
    const safeLimit = Math.max(1, Math.min(Number(limit) || 10, 100));
    return {
      policyVersion: POLICY_VERSION,
      totalInspections: this.entries.length,
      byDecision,
      byLayer,
      chainValid: this.verifyChain(),
      latestEntryHash: this.lastHash,
      recentEntries: this.entries.slice(-safeLimit)
    };
  }
}
