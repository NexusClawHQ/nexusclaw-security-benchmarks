#!/usr/bin/env node
/**
 * Stdio entrypoint for @nexusclaw/mcp-shell-sandbox-guard.
 * Keeps stdout strictly reserved for newline-delimited JSON-RPC 2.0 frames.
 */

import { createShellSandboxGuardServer } from '../src/server.mjs';

const { server } = createShellSandboxGuardServer({
  workspaceRoot: process.env.NEXUSCLAW_WORKSPACE_ROOT || process.cwd()
});

server.startStdio();
