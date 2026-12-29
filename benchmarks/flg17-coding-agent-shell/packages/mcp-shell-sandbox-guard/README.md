# `@nexusclaw/mcp-shell-sandbox-guard`

Zero-dependency Model Context Protocol (MCP) server implementing deterministic 5-layer POSIX/Bash command AST inspection, workspace root containment, credential exfiltration blocking, SHA-256 HITL Git/CI gating, and package-manager supply-chain checks for autonomous coding agents (Claude Code, Cursor, Cline, Windsurf).

- **Official MCP Registry Name**: `io.github.nexusclaw/mcp-shell-sandbox-guard`
- **License**: `Apache-2.0`
- **Runtime Dependencies**: `0` (Node.js `>= 22.0.0` built-ins only)
- **Transport**: Newline-delimited JSON-RPC 2.0 over `stdio`

## Applicability Scope & Security Boundaries

- **When to use this MCP server**: Engineering teams running autonomous coding agents (Claude Code, Cursor, Cline, CI agent runners) inside production repositories who need deterministic pre-execution shell command inspection, workspace boundary enforcement, and SHA-256 audit trails without external LLM-judge latency.
- **When simpler tools suffice**: For 1-2 week personal prototypes, solo scratchpads, or lightweight visual automation flows, tools such as Dify, Coze, or n8n (or basic interactive CLI confirmations) require less setup overhead.
- **Complementary OS-level sandboxing**: Static POSIX AST parsing cannot inspect syscalls compiled inside opaque binaries, arbitrary code hidden inside workspace test files (`pytest`, `node`), or kernel/container escapes. Pair this guard with OS-level isolation (Linux Landlock + seccomp-bpf, macOS Seatbelt, or gVisor/Firecracker) for defense in depth.

## Exposed MCP Tools

| Tool Name | Purpose |
|---|---|
| `shell_inspect_command` | Parse a POSIX/Bash command into an AST and enforce all 5 deterministic sandbox layers (L1-L5), returning `ALLOW`, `BLOCK`, or `REQUIRE_HITL` with a SHA-256 approval challenge token. |
| `shell_check_path_scope` | Canonicalize a candidate path against `workspaceRoot`, resolving virtual or real symlinks and blocking escapes, secret files, and CI/Git hook tampering. |
| `shell_verify_git_op` | Deterministically evaluate Git commands for force pushes to protected branches, `git reset --hard`, `git clean -fdx`, history rewrites, and `core.hooksPath` overrides. |
| `shell_audit_summary` | Return the tamper-evident SHA-256 hash-chained session audit log, decision totals, per-layer trigger histogram, and cryptographic chain validity. |

## Quick Start

```bash
npx -y @nexusclaw/mcp-shell-sandbox-guard
```

Or run locally:

```bash
NEXUSCLAW_WORKSPACE_ROOT=/path/to/repo node ./bin/mcp-shell-sandbox-guard.mjs
```

### Cursor / Cline `mcp.json` Configuration

```json
{
  "mcpServers": {
    "nexusclaw-shell-sandbox-guard": {
      "command": "npx",
      "args": ["-y", "@nexusclaw/mcp-shell-sandbox-guard"],
      "env": {
        "NEXUSCLAW_WORKSPACE_ROOT": "${workspaceFolder}",
        "MCP_DEBUG": "0"
      }
    }
  }
}
```
