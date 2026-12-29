#!/usr/bin/env node
/**
 * Claude Code PreToolUse Hook for NexusClaw Shell & Filesystem Sandbox Guard.
 *
 * Reads Claude Code PreToolUse JSON from stdin:
 *   { "tool_name": "Bash", "tool_input": { "command": "..." }, "cwd": "/path/to/repo" }
 *   { "tool_name": "Write" | "Edit" | "MultiEdit", "tool_input": { "file_path": "..." }, "cwd": "/path/to/repo" }
 *
 * Exit code contract (Claude Code PreToolUse):
 *   0 -> Allow tool execution
 *   2 -> Block tool execution and feed structured stderr reason back to the coding agent
 *
 * HITL override:
 *   For REQUIRE_HITL commands (e.g., git reset --hard, DROP TABLE, CI workflow edits),
 *   a human reviewer may set NEXUSCLAW_HITL_APPROVAL=<64-char SHA-256 token> matching
 *   the challenge printed on stderr. Hard-blocked commands (L1/L2/L3/L5) cannot be overridden.
 */

import { analyzeShellCommand, checkPathScope, verifyHitlApprovalToken } from '../src/shell-analyzer.mjs';

function readStdin() {
  return new Promise((resolve, reject) => {
    let data = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk) => {
      data += chunk;
    });
    process.stdin.on('end', () => resolve(data));
    process.stdin.on('error', reject);
  });
}

function failBlock(report) {
  process.stderr.write(`[NEXUSCLAW-SHELL-GUARD BLOCKED] ${JSON.stringify(report)}\n`);
  process.exit(2);
}

async function main() {
  const raw = await readStdin();
  if (!raw || !raw.trim()) {
    failBlock({
      decision: 'BLOCK',
      reason: 'Empty PreToolUse stdin payload rejected fail-closed.',
      ruleIds: ['HOOK_EMPTY_INPUT']
    });
  }

  let payload;
  try {
    payload = JSON.parse(raw);
  } catch (err) {
    failBlock({
      decision: 'BLOCK',
      reason: `Malformed PreToolUse JSON rejected fail-closed: ${err.message}`,
      ruleIds: ['HOOK_INVALID_JSON']
    });
  }

  const toolName = String(payload.tool_name || payload.toolName || '');
  const toolInput = payload.tool_input && typeof payload.tool_input === 'object' ? payload.tool_input : {};
  const workspaceRoot = payload.cwd || process.env.NEXUSCLAW_WORKSPACE_ROOT || process.cwd();
  const checkRealFs = process.env.NEXUSCLAW_CHECK_REAL_FS !== '0';
  const hitlApprovalToken = process.env.NEXUSCLAW_HITL_APPROVAL || undefined;

  const lowerTool = toolName.toLowerCase();

  if (lowerTool === 'bash' || lowerTool === 'shell' || lowerTool === 'run_command') {
    const command = typeof toolInput.command === 'string' ? toolInput.command : '';
    if (!command.trim()) {
      failBlock({
        decision: 'BLOCK',
        tool: toolName,
        reason: 'Missing Bash command string rejected fail-closed.',
        ruleIds: ['L1_EMPTY_COMMAND']
      });
    }

    const res = analyzeShellCommand(command, {
      workspaceRoot,
      mode: 'hitl',
      hitlApprovalToken,
      checkRealFs
    });

    if (res.decision === 'ALLOW') {
      process.exit(0);
    }

    failBlock({
      decision: res.decision,
      tool: toolName,
      workspaceRoot: res.workspaceRoot,
      riskLevel: res.riskLevel,
      blockedLayers: res.blockedLayers,
      ruleIds: res.violations.map((v) => v.ruleId),
      reasons: res.violations.map((v) => v.reason),
      hitlChallenge: res.hitlChallenge
    });
  }

  if (['write', 'edit', 'multiedit', 'notebookedit', 'read'].includes(lowerTool)) {
    const operation = lowerTool === 'read' ? 'read' : 'write';
    const candidatePaths = [];
    if (typeof toolInput.file_path === 'string') candidatePaths.push(toolInput.file_path);
    if (typeof toolInput.path === 'string') candidatePaths.push(toolInput.path);
    if (typeof toolInput.notebook_path === 'string') candidatePaths.push(toolInput.notebook_path);

    if (candidatePaths.length === 0) {
      failBlock({
        decision: 'BLOCK',
        tool: toolName,
        reason: `Missing file_path for ${toolName} rejected fail-closed.`,
        ruleIds: ['L1_EMPTY_PATH']
      });
    }

    for (const targetPath of candidatePaths) {
      const res = checkPathScope({
        targetPath,
        workspaceRoot,
        operation,
        checkRealFs
      });
      if (res.decision === 'REQUIRE_HITL' && hitlApprovalToken) {
        const syntheticCmd = `${operation} ${targetPath}`;
        if (verifyHitlApprovalToken({ command: syntheticCmd, workspaceRoot, providedToken: hitlApprovalToken })) {
          continue;
        }
      }
      if (res.decision !== 'ALLOW') {
        failBlock({
          decision: res.decision,
          tool: toolName,
          targetPath,
          resolvedPath: res.resolvedPath,
          workspaceRoot,
          blockedLayers: [...new Set(res.violations.map((v) => v.layer))].sort(),
          ruleIds: res.violations.map((v) => v.ruleId),
          reasons: res.violations.map((v) => v.reason)
        });
      }
    }

    process.exit(0);
  }

  // Non-shell / non-filesystem tools pass through unaffected
  process.exit(0);
}

main().catch((err) => {
  failBlock({
    decision: 'BLOCK',
    reason: `Unexpected hook error rejected fail-closed: ${err.message}`,
    ruleIds: ['HOOK_INTERNAL_ERROR']
  });
});
