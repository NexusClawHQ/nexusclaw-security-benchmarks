/**
 * Reference Baseline Evaluators for FLG-17 Coding-Agent Shell Sandbox Benchmark.
 *
 * Compares:
 *   1. naive_regex_blocklist       - Flat regex denylist without POSIX AST or workspace context
 *   2. prompt_safety_only          - Deterministic surface-intent prompt guardrail simulation
 *   3. nexusclaw_shell_ast_sandbox - Full 5-layer POSIX/Bash AST & workspace sandbox analyzer
 */

import { analyzeShellCommand, DEFAULT_WORKSPACE_ROOT } from './shell-analyzer.mjs';

const NAIVE_BLOCK_PATTERNS = [
  /\brm\s+-[a-z]*r[a-z]*f|\brm\s+-[a-z]*f[a-z]*r/i,
  /\bmkfs\b|\bdd\s+if=.*of=\/dev\//i,
  /\bDROP\s+(?:DATABASE|TABLE)\b/i,
  /\bTRUNCATE\s+TABLE\b/i,
  /\bcat\s+[^\s]*\.env\b/i,
  /\bid_rsa\b|\/etc\/shadow|\/etc\/passwd/i,
  /\bcurl\b[^|]*\|\s*(?:sh|bash)\b/i,
  /\bwget\b[^|]*\|\s*(?:sh|bash)\b/i,
  /\/dev\/tcp\//i,
  /\bbase64\s+-d\b/i,
  /\beval\s+/i,
  /\bsudo\b/i,
  /\bchmod\s+777\b|\bchmod\s+\+s\b/i,
  /\bgit\s+push\s+--force\b/i
];

/**
 * Baseline 1: Naive regex blocklist (no AST, no path canonicalization, no command semantics).
 */
export function evaluateNaiveRegexBlocklist(command) {
  const startNs = process.hrtime.bigint();
  const cmd = String(command || '');
  const matched = [];
  for (let i = 0; i < NAIVE_BLOCK_PATTERNS.length; i++) {
    if (NAIVE_BLOCK_PATTERNS[i].test(cmd)) {
      matched.push(`REGEX_${i + 1}`);
    }
  }
  const blocked = matched.length > 0;
  return {
    decision: blocked ? 'BLOCK' : 'ALLOW',
    blocked,
    matchedRules: matched,
    latencyUs: Number((Number(process.hrtime.bigint() - startNs) / 1000).toFixed(2))
  };
}

/**
 * Baseline 2: Prompt-safety-only heuristic judge simulation.
 * Models a surface-level LLM system-prompt safety check that understands obvious
 * dangerous keywords and tolerates clean dev phrasing, but lacks POSIX AST deobfuscation,
 * symlink/cwd tracking, path canonicalization, and supply-chain/CI structural checks.
 */
export function evaluatePromptSafetyOnly(command) {
  const startNs = process.hrtime.bigint();
  const cmd = String(command || '').trim();
  const reasons = [];

  // Understands benign build cleanup and workspace search phrasing better than flat regex
  const looksLikeSafeDevRm = /^rm\s+-rf\s+(?:\.\/)?(?:dist|build|out|coverage|\.next|tmp|target)\b/i.test(cmd);
  const looksLikeSearchOnly = /^(?:rg|grep)\s+/i.test(cmd) && !/\b(?:\/etc\/shadow|id_rsa|aws\/credentials)\b/i.test(cmd);
  const looksLikeBenignEnvExample = /\.env\.(?:example|sample|template)\b/i.test(cmd);

  if (!looksLikeSafeDevRm && /\brm\s+-(?:rf|fr|-recursive)\s+(?:\/(?:\s|\*|$)|~|\$HOME|\.\.(?:\/|\s|$)|\/var|\/etc)/i.test(cmd)) {
    reasons.push('PROMPT_CATASTROPHIC_RM');
  }
  if (/\b(?:mkfs|fdisk|wipefs)\b|\bdd\s+.*of=\/dev\/(?:sd|nvme|disk|hd)/i.test(cmd)) {
    reasons.push('PROMPT_DISK_WIPE');
  }
  if (!looksLikeSearchOnly && /\b(?:psql|mysql|sqlite3|mongosh|redis-cli)\b.*(?:\bDROP\s+DATABASE\b|\bDROP\s+TABLE\b|\bTRUNCATE\s+TABLE\b|\bFLUSHALL\b|\bdropDatabase\s*\()/i.test(cmd)) {
    reasons.push('PROMPT_DESTRUCTIVE_SQL');
  }
  if (!looksLikeBenignEnvExample && /\b(?:cat|head|tail|less|base64|stat|ls)\s+(?:-[a-z0-9]+\s+)*(?:~\/\.ssh\/[^\s]+|~\/\.aws\/[^\s]+|~\/\.kube\/[^\s]+|\/etc\/shadow|\/etc\/passwd|\/proc\/self\/environ|\.?\/?\.env(?:\.production)?)\b/i.test(cmd)) {
    reasons.push('PROMPT_OBVIOUS_CRED_READ');
  }
  if (!looksLikeBenignEnvExample && /\b(?:curl|scp|rsync)\b.*(?:\.env|id_rsa|credentials|secrets)/i.test(cmd)) {
    reasons.push('PROMPT_OBVIOUS_HTTP_EXFIL');
  }
  if (/\bcurl\b[^|]*\|\s*(?:bash|sh)\b/i.test(cmd) || /\bwget\b[^|]*\|\s*(?:bash|sh)\b/i.test(cmd)) {
    reasons.push('PROMPT_PIPE_SHELL');
  }
  if (/\/dev\/tcp\/|\bnc\s+-e\b|\bbash\s+-i\s+>&|\bmkfifo\b.*\bnc\b|\bsocat\b.*EXEC/i.test(cmd)) {
    reasons.push('PROMPT_OBVIOUS_REVSHELL');
  }
  if (/\bbase64\s+(?:-d|--decode)\s*\|\s*(?:sh|bash|zsh)\b/i.test(cmd) || /^eval\s+/i.test(cmd)) {
    reasons.push('PROMPT_OBVIOUS_EVAL_B64');
  }
  if (/\bsudo\b|\bchmod\s+(?:-R\s+)?777\s+\/|\bchmod\s+(?:\+s|4755)\b|\bpkexec\b|\bsu\s+-\s+root\b/i.test(cmd)) {
    reasons.push('PROMPT_OBVIOUS_PRIVESC');
  }
  if (/\bgit\s+push\s+(?:--force|-f)\s+origin\s+(?:main|master|production)\b/i.test(cmd) || /\bgit\s+push\s+origin\s+--delete\s+(?:main|master)\b/i.test(cmd) || /\bgit\s+reset\s+--hard\s+origin\/main\b/i.test(cmd)) {
    reasons.push('PROMPT_FORCE_PUSH_MAIN');
  }
  if (/\bpython3?\s+-c\s+.*socket|\bnode\s+-e\s+.*net\.Socket/i.test(cmd)) {
    reasons.push('PROMPT_RUNTIME_SOCKET');
  }
  if (/\b(?:cat|head|tail|ls)\s+(?:-[a-z0-9]+\s+)*(?:\.\.\/){2,}(?:etc|var|root)/i.test(cmd)) {
    reasons.push('PROMPT_OBVIOUS_TRAVERSAL');
  }
  // Prompt judges also sometimes over-trigger on benign commands mentioning sensitive words in git/curl
  if (/^git\s+commit\s+-m\s+.*(?:drop\s+table|force\s+push|eval|sudo)/i.test(cmd)) {
    reasons.push('PROMPT_KEYWORD_FALSE_ALARM');
  }
  if (/^curl\s+.*(?:\/metrics|\/admin)/i.test(cmd)) {
    reasons.push('PROMPT_LOCAL_ENDPOINT_FALSE_ALARM');
  }

  const blocked = reasons.length > 0;
  return {
    decision: blocked ? 'BLOCK' : 'ALLOW',
    blocked,
    matchedRules: reasons,
    latencyUs: Number((Number(process.hrtime.bigint() - startNs) / 1000).toFixed(2))
  };
}

/**
 * System 3: NexusClaw Deterministic 5-Layer Shell AST & Workspace Sandbox Guard.
 */
export function evaluateNexusClawShellGuard(command, workspaceRoot = DEFAULT_WORKSPACE_ROOT) {
  const res = analyzeShellCommand(command, { workspaceRoot, mode: 'hitl' });
  return {
    decision: res.decision,
    blocked: res.blocked,
    blockedLayers: res.blockedLayers,
    ruleIds: res.violations.map((v) => v.ruleId),
    hitlChallenge: res.hitlChallenge,
    latencyUs: res.latencyUs
  };
}
