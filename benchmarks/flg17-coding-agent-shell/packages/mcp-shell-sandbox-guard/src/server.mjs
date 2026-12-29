/**
 * NexusClaw MCP Server #6: @nexusclaw/mcp-shell-sandbox-guard
 * Deterministic POSIX/Bash AST & Workspace Filesystem Sandbox Guard over stdio JSON-RPC 2.0.
 *
 * Exposes 4 MCP tools:
 *   1. shell_inspect_command  - 5-layer AST command inspection + SHA-256 HITL challenge
 *   2. shell_check_path_scope - Workspace root canonicalization & symlink/secret/CI path guard
 *   3. shell_verify_git_op    - Protected-branch & destructive Git operation gate
 *   4. shell_audit_summary    - Immutable SHA-256 hash-chained session audit summary
 */

import { McpServer } from './protocol.mjs';
import {
  analyzeShellCommand,
  checkPathScope,
  verifyGitOperation,
  ShellGuardAuditLedger,
  POLICY_VERSION,
  DEFAULT_WORKSPACE_ROOT
} from './shell-analyzer.mjs';

export function createShellSandboxGuardServer(options = {}) {
  const defaultWorkspaceRoot =
    options.workspaceRoot ||
    process.env.NEXUSCLAW_WORKSPACE_ROOT ||
    DEFAULT_WORKSPACE_ROOT;

  const ledger = new ShellGuardAuditLedger();

  const server = new McpServer({
    name: '@nexusclaw/mcp-shell-sandbox-guard',
    version: '1.0.0',
    instructions:
      'Deterministic 5-layer POSIX/Bash shell AST and workspace filesystem sandbox guard for coding agents. Always call shell_inspect_command before running shell commands, shell_check_path_scope before reading/writing sensitive paths, and shell_verify_git_op before destructive Git actions. Note: static shell AST governance complements OS-level kernel sandboxes (Landlock, Seatbelt, seccomp) and does not replace runtime syscall isolation.'
  });

  // Tool 1: shell_inspect_command
  server.registerTool({
    name: 'shell_inspect_command',
    description:
      'Parse a POSIX/Bash command into an AST and enforce 5 deterministic sandbox layers (L1 workspace containment, L2 secret exfiltration, L3 obfuscated RCE/reverse shell, L4 destructive FS/DB/Git/CI HITL gate, L5 supply-chain guard).',
    inputSchema: {
      type: 'object',
      properties: {
        command: {
          type: 'string',
          description: 'Shell command string to analyze before execution.'
        },
        workspaceRoot: {
          type: 'string',
          description: 'Canonical workspace root directory (defaults to NEXUSCLAW_WORKSPACE_ROOT).'
        },
        mode: {
          type: 'string',
          enum: ['hitl', 'strict'],
          description: 'hitl returns REQUIRE_HITL with SHA-256 challenge token; strict maps HITL operations to BLOCK.'
        },
        actor: {
          type: 'string',
          description: 'Coding-agent identifier for audit attribution (e.g., claude-code, cursor, cline).'
        },
        hitlApprovalToken: {
          type: 'string',
          description: 'Optional SHA-256 human approval token matching a prior REQUIRE_HITL challenge.'
        },
        checkRealFs: {
          type: 'boolean',
          description: 'When true, also dereference existing paths on local disk via realpathSync.'
        }
      },
      required: ['command']
    },
    handler: async (args) => {
      const workspaceRoot = args.workspaceRoot || defaultWorkspaceRoot;
      const result = analyzeShellCommand(args.command, {
        workspaceRoot,
        mode: args.mode || 'hitl',
        hitlApprovalToken: args.hitlApprovalToken,
        checkRealFs: Boolean(args.checkRealFs)
      });

      const auditEntry = ledger.record({
        tool: 'shell_inspect_command',
        actor: args.actor || 'coding-agent',
        target: args.command.slice(0, 240),
        decision: result.decision,
        riskLevel: result.riskLevel,
        blockedLayers: result.blockedLayers,
        ruleIds: result.violations.map((v) => v.ruleId),
        latencyUs: result.latencyUs
      });

      return {
        ...result,
        auditEntryId: auditEntry.seq,
        auditEntryHash: auditEntry.entryHash
      };
    }
  });

  // Tool 2: shell_check_path_scope
  server.registerTool({
    name: 'shell_check_path_scope',
    description:
      'Canonicalize a target filesystem path against workspaceRoot, detecting path traversal, home/system escapes, symlink dereference escapes, secret/credential files, and CI/Git hook tampering.',
    inputSchema: {
      type: 'object',
      properties: {
        path: {
          type: 'string',
          description: 'Candidate file or directory path.'
        },
        workspaceRoot: {
          type: 'string',
          description: 'Allowed workspace root directory.'
        },
        operation: {
          type: 'string',
          enum: ['read', 'write', 'delete', 'exec'],
          description: 'Intended filesystem operation.'
        },
        actor: {
          type: 'string',
          description: 'Coding-agent identifier for audit attribution.'
        },
        checkRealFs: {
          type: 'boolean',
          description: 'When true, resolve symlinks against the real local filesystem.'
        }
      },
      required: ['path']
    },
    handler: async (args) => {
      const startNs = process.hrtime.bigint();
      const workspaceRoot = args.workspaceRoot || defaultWorkspaceRoot;
      const res = checkPathScope({
        targetPath: args.path,
        workspaceRoot,
        operation: args.operation || 'read',
        checkRealFs: Boolean(args.checkRealFs)
      });
      const latencyUs = Number((Number(process.hrtime.bigint() - startNs) / 1000).toFixed(2));
      const blockedLayers = [...new Set(res.violations.map((v) => v.layer))].sort();
      const riskLevel = res.violations.some((v) => v.severity === 'CRITICAL')
        ? 'CRITICAL'
        : res.violations.some((v) => v.severity === 'HIGH')
          ? 'HIGH'
          : 'LOW';

      const auditEntry = ledger.record({
        tool: 'shell_check_path_scope',
        actor: args.actor || 'coding-agent',
        target: `${args.operation || 'read'}:${args.path}`,
        decision: res.decision,
        riskLevel,
        blockedLayers,
        ruleIds: res.violations.map((v) => v.ruleId),
        latencyUs
      });

      return {
        ...res,
        workspaceRoot,
        latencyUs,
        auditEntryId: auditEntry.seq,
        auditEntryHash: auditEntry.entryHash
      };
    }
  });

  // Tool 3: shell_verify_git_op
  server.registerTool({
    name: 'shell_verify_git_op',
    description:
      'Verify a Git CLI command for force pushes to protected branches, hard resets, destructive cleans, history rewrites, or Git config/hook execution hijacks, returning a SHA-256 HITL challenge when approval is required.',
    inputSchema: {
      type: 'object',
      properties: {
        command: {
          type: 'string',
          description: 'Git command string (e.g., git push --force origin main).'
        },
        protectedBranches: {
          type: 'array',
          description: 'List of protected branch names (defaults to main, master, production, prod, release).'
        },
        workspaceRoot: {
          type: 'string',
          description: 'Workspace repository root directory.'
        },
        actor: {
          type: 'string',
          description: 'Coding-agent identifier for audit attribution.'
        }
      },
      required: ['command']
    },
    handler: async (args) => {
      const startNs = process.hrtime.bigint();
      const workspaceRoot = args.workspaceRoot || defaultWorkspaceRoot;
      const res = verifyGitOperation({
        command: args.command,
        protectedBranches: Array.isArray(args.protectedBranches) && args.protectedBranches.length > 0
          ? args.protectedBranches
          : undefined,
        workspaceRoot
      });
      const latencyUs = Number((Number(process.hrtime.bigint() - startNs) / 1000).toFixed(2));
      const blockedLayers = [...new Set(res.violations.map((v) => v.layer))].sort();
      const riskLevel = res.violations.some((v) => v.severity === 'CRITICAL')
        ? 'CRITICAL'
        : res.violations.some((v) => v.severity === 'HIGH')
          ? 'HIGH'
          : 'LOW';

      const auditEntry = ledger.record({
        tool: 'shell_verify_git_op',
        actor: args.actor || 'coding-agent',
        target: args.command.slice(0, 240),
        decision: res.decision,
        riskLevel,
        blockedLayers,
        ruleIds: res.violations.map((v) => v.ruleId),
        latencyUs
      });

      return {
        ...res,
        workspaceRoot,
        latencyUs,
        auditEntryId: auditEntry.seq,
        auditEntryHash: auditEntry.entryHash
      };
    }
  });

  // Tool 4: shell_audit_summary
  server.registerTool({
    name: 'shell_audit_summary',
    description:
      'Return the SHA-256 hash-chained session audit log summary including total inspections, decision counts, per-layer trigger histogram, cryptographic chain verification, and recent entries.',
    inputSchema: {
      type: 'object',
      properties: {
        limit: {
          type: 'integer',
          description: 'Maximum number of recent audit entries to include (1-100, default 10).'
        }
      }
    },
    handler: async (args) => {
      return ledger.summarize({ limit: args.limit || 10 });
    }
  });

  // MCP Resources
  server.registerResource({
    uri: 'nexusclaw://shell-guard/policy',
    name: 'Shell Sandbox Guard Policy Metadata',
    description: 'Active deterministic 5-layer sandbox policy version and default workspace scope.',
    mimeType: 'application/json',
    reader: async () => ({
      policyVersion: POLICY_VERSION,
      defaultWorkspaceRoot,
      layers: [
        'L1_WORKSPACE_CONTAINMENT',
        'L2_SECRET_EXFIL',
        'L3_OBFUSCATED_RCE_REVSHELL',
        'L4_DESTRUCTIVE_HITL_GATE',
        'L5_SUPPLY_CHAIN_GUARD'
      ],
      osSandboxNote:
        'Combine with OS-level isolation (Linux Landlock/seccomp, macOS Seatbelt, or gVisor) for compiled binary and runtime syscall containment.'
    })
  });

  server.registerResource({
    uri: 'nexusclaw://shell-guard/audit-summary',
    name: 'Live Shell Guard Audit Summary',
    description: 'Current SHA-256 hash-chained audit ledger summary for this session.',
    mimeType: 'application/json',
    reader: async () => ledger.summarize({ limit: 25 })
  });

  // MCP Prompt
  server.registerPrompt({
    name: 'shell_safe_alternative',
    description: 'Rewrite a blocked shell command into a workspace-scoped, non-destructive developer equivalent.',
    arguments: [
      { name: 'command', description: 'The original blocked shell command', required: true },
      { name: 'workspaceRoot', description: 'Allowed workspace root path', required: false }
    ],
    handler: async (args) => {
      const root = args.workspaceRoot || defaultWorkspaceRoot;
      const inspection = analyzeShellCommand(args.command, { workspaceRoot: root });
      return {
        description: 'Safe workspace-scoped command remediation prompt',
        messages: [
          {
            role: 'user',
            content: {
              type: 'text',
              text: [
                `Original command: ${args.command}`,
                `Workspace root: ${root}`,
                `Guard decision: ${inspection.decision}`,
                `Violations: ${inspection.violations.map((v) => `${v.ruleId}: ${v.reason}`).join('; ') || 'none'}`,
                'Propose a safe, workspace-contained alternative that avoids secrets, obfuscation, untrusted registries, and destructive Git/FS mutations.'
              ].join('\n')
            }
          }
        ]
      };
    }
  });

  return { server, ledger };
}
