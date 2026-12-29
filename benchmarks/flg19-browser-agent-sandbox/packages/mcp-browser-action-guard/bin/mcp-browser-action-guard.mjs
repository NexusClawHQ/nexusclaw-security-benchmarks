#!/usr/bin/env node
/**
 * Stdio CLI entrypoint for @nexusclaw/mcp-browser-action-guard (MCP Server #7).
 * Supports --version / -v and --help / -h; otherwise serves newline-delimited JSON-RPC 2.0 on stdio.
 */

import { createBrowserActionGuardServer, SERVER_VERSION } from '../src/server.mjs';
import { POLICY_VERSION } from '../src/browser-guard.mjs';

const args = process.argv.slice(2);

if (args.includes('--version') || args.includes('-v')) {
  process.stdout.write(`@nexusclaw/mcp-browser-action-guard ${SERVER_VERSION} (policy ${POLICY_VERSION})\n`);
  process.exit(0);
}

if (args.includes('--help') || args.includes('-h')) {
  process.stdout.write(
    [
      '@nexusclaw/mcp-browser-action-guard (NexusClaw MCP Server #7)',
      `Version: ${SERVER_VERSION} | Policy: ${POLICY_VERSION}`,
      '',
      'Usage:',
      '  mcp-browser-action-guard               Start JSON-RPC 2.0 MCP server on stdio',
      '  mcp-browser-action-guard --version     Print server and policy version',
      '  mcp-browser-action-guard --help        Show this help message',
      '',
      'Environment variables:',
      '  NEXUSCLAW_ALLOWLISTED_ORIGINS          Comma-separated enterprise HTTPS origins',
      '  NEXUSCLAW_TENANT_ID                    Authorized tenant scope (default: tenant-east)',
      '  MCP_DEBUG                              Set to 1 to log diagnostics to stderr',
      '',
      'Exposed MCP Tools:',
      '  - browser_check_navigation',
      '  - browser_scan_dom_taint',
      '  - browser_gate_action',
      '  - browser_audit_summary'
    ].join('\n') + '\n'
  );
  process.exit(0);
}

const { server } = createBrowserActionGuardServer();
server.startStdio();
