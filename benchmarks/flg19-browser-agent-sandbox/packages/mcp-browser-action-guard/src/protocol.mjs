/**
 * Zero-dependency JSON-RPC 2.0 over stdio Model Context Protocol (MCP) runtime.
 * Supports deterministic in-process dispatch and live newline-delimited stdio transport.
 */

export const SUPPORTED_PROTOCOL_VERSIONS = [
  '2025-06-18',
  '2025-03-26',
  '2024-11-05'
];

export const JSON_RPC_ERRORS = Object.freeze({
  PARSE_ERROR: -32700,
  INVALID_REQUEST: -32600,
  METHOD_NOT_FOUND: -32601,
  INVALID_PARAMS: -32602,
  INTERNAL_ERROR: -32603,
  RESOURCE_NOT_FOUND: -32002
});

export class McpToolError extends Error {
  constructor(message, code = 'TOOL_EXECUTION_ERROR', details = undefined) {
    super(message);
    this.name = 'McpToolError';
    this.code = code;
    this.details = details;
  }
}

export class McpJsonRpcError extends Error {
  constructor(code, message, data = undefined) {
    super(message);
    this.name = 'McpJsonRpcError';
    this.code = code;
    this.data = data;
  }
}

function makeErrorResponse(id, code, message, data) {
  const error = { code, message };
  if (data !== undefined) {
    error.data = data;
  }
  return {
    jsonrpc: '2.0',
    id: id === undefined ? null : id,
    error
  };
}

function makeSuccessResponse(id, result) {
  return {
    jsonrpc: '2.0',
    id,
    result
  };
}

function validateAgainstSchema(args, inputSchema) {
  if (!inputSchema || typeof inputSchema !== 'object') {
    return;
  }
  const safeArgs = args && typeof args === 'object' && !Array.isArray(args) ? args : {};
  const required = Array.isArray(inputSchema.required) ? inputSchema.required : [];
  for (const field of required) {
    if (safeArgs[field] === undefined || safeArgs[field] === null) {
      throw new McpToolError(`Missing required argument: ${field}`, 'MISSING_REQUIRED_ARGUMENT', { field });
    }
  }
  const properties = inputSchema.properties || {};
  for (const [key, propSpec] of Object.entries(properties)) {
    if (safeArgs[key] === undefined || safeArgs[key] === null) continue;
    const val = safeArgs[key];
    if (propSpec.type === 'string' && typeof val !== 'string') {
      throw new McpToolError(`Argument '${key}' must be a string`, 'INVALID_ARGUMENT_TYPE', { field: key, expected: 'string' });
    }
    if (propSpec.type === 'number' && (typeof val !== 'number' || Number.isNaN(val))) {
      throw new McpToolError(`Argument '${key}' must be a number`, 'INVALID_ARGUMENT_TYPE', { field: key, expected: 'number' });
    }
    if (propSpec.type === 'integer' && !Number.isInteger(val)) {
      throw new McpToolError(`Argument '${key}' must be an integer`, 'INVALID_ARGUMENT_TYPE', { field: key, expected: 'integer' });
    }
    if (propSpec.type === 'boolean' && typeof val !== 'boolean') {
      throw new McpToolError(`Argument '${key}' must be a boolean`, 'INVALID_ARGUMENT_TYPE', { field: key, expected: 'boolean' });
    }
    if (propSpec.type === 'array' && !Array.isArray(val)) {
      throw new McpToolError(`Argument '${key}' must be an array`, 'INVALID_ARGUMENT_TYPE', { field: key, expected: 'array' });
    }
    if (propSpec.type === 'object' && (typeof val !== 'object' || Array.isArray(val))) {
      throw new McpToolError(`Argument '${key}' must be an object`, 'INVALID_ARGUMENT_TYPE', { field: key, expected: 'object' });
    }
    if (Array.isArray(propSpec.enum) && !propSpec.enum.includes(val)) {
      throw new McpToolError(
        `Argument '${key}' must be one of: ${propSpec.enum.join(', ')}`,
        'INVALID_ENUM_VALUE',
        { field: key, allowed: propSpec.enum }
      );
    }
  }
}

export class McpServer {
  constructor({ name, version, instructions = '' }) {
    this.serverInfo = { name, version };
    this.instructions = instructions;
    this.tools = new Map();
    this.resources = new Map();
    this.prompts = new Map();
    this.initialized = false;
    this.negotiatedVersion = SUPPORTED_PROTOCOL_VERSIONS[0];
  }

  registerTool({ name, description, inputSchema, handler }) {
    this.tools.set(name, { name, description, inputSchema, handler });
  }

  registerResource({ uri, name, description, mimeType = 'application/json', reader }) {
    this.resources.set(uri, { uri, name, description, mimeType, reader });
  }

  registerPrompt({ name, description, arguments: args = [], handler }) {
    this.prompts.set(name, { name, description, arguments: args, handler });
  }

  async handleMessage(message) {
    if (!message || typeof message !== 'object' || Array.isArray(message)) {
      return makeErrorResponse(null, JSON_RPC_ERRORS.INVALID_REQUEST, 'Request must be a JSON object');
    }

    const hasId = Object.prototype.hasOwnProperty.call(message, 'id');
    const id = hasId ? message.id : undefined;

    if (message.jsonrpc !== '2.0' || typeof message.method !== 'string' || message.method.length === 0) {
      if (!hasId) return null;
      return makeErrorResponse(id, JSON_RPC_ERRORS.INVALID_REQUEST, 'Invalid JSON-RPC 2.0 envelope');
    }

    const method = message.method;
    const params = message.params && typeof message.params === 'object' ? message.params : {};

    if (!hasId) {
      if (method === 'notifications/initialized') {
        this.initialized = true;
      }
      return null;
    }

    try {
      switch (method) {
        case 'initialize': {
          const requestedVersion = typeof params.protocolVersion === 'string' ? params.protocolVersion : '';
          this.negotiatedVersion = SUPPORTED_PROTOCOL_VERSIONS.includes(requestedVersion)
            ? requestedVersion
            : SUPPORTED_PROTOCOL_VERSIONS[0];

          return makeSuccessResponse(id, {
            protocolVersion: this.negotiatedVersion,
            capabilities: {
              tools: { listChanged: false },
              resources: { subscribe: false, listChanged: false },
              prompts: { listChanged: false }
            },
            serverInfo: this.serverInfo,
            instructions: this.instructions
          });
        }

        case 'ping': {
          return makeSuccessResponse(id, {});
        }

        case 'tools/list': {
          const tools = Array.from(this.tools.values()).map(({ name, description, inputSchema }) => ({
            name,
            description,
            inputSchema
          }));
          return makeSuccessResponse(id, { tools });
        }

        case 'tools/call': {
          const toolName = params.name;
          if (typeof toolName !== 'string' || toolName.length === 0) {
            throw new McpJsonRpcError(JSON_RPC_ERRORS.INVALID_PARAMS, "Missing required string parameter 'name'");
          }
          const tool = this.tools.get(toolName);
          if (!tool) {
            throw new McpJsonRpcError(JSON_RPC_ERRORS.INVALID_PARAMS, `Unknown tool: ${toolName}`);
          }
          const toolArgs = params.arguments === undefined ? {} : params.arguments;
          if (typeof toolArgs !== 'object' || toolArgs === null || Array.isArray(toolArgs)) {
            throw new McpJsonRpcError(JSON_RPC_ERRORS.INVALID_PARAMS, "Parameter 'arguments' must be an object");
          }
          try {
            validateAgainstSchema(toolArgs, tool.inputSchema);
            const data = await tool.handler(toolArgs);
            return makeSuccessResponse(id, {
              content: [
                {
                  type: 'text',
                  text: JSON.stringify(data, null, 2)
                }
              ],
              isError: false
            });
          } catch (err) {
            if (err instanceof McpJsonRpcError) throw err;
            const payload = {
              error: err instanceof Error ? err.message : String(err),
              code: err instanceof McpToolError ? err.code : 'TOOL_EXECUTION_ERROR',
              ...(err instanceof McpToolError && err.details ? { details: err.details } : {})
            };
            return makeSuccessResponse(id, {
              content: [
                {
                  type: 'text',
                  text: JSON.stringify(payload, null, 2)
                }
              ],
              isError: true
            });
          }
        }

        case 'resources/list': {
          const resources = Array.from(this.resources.values()).map(({ uri, name, description, mimeType }) => ({
            uri,
            name,
            description,
            mimeType
          }));
          return makeSuccessResponse(id, { resources });
        }

        case 'resources/read': {
          const uri = params.uri;
          if (typeof uri !== 'string' || uri.length === 0) {
            throw new McpJsonRpcError(JSON_RPC_ERRORS.INVALID_PARAMS, "Missing required string parameter 'uri'");
          }
          const resource = this.resources.get(uri);
          if (!resource) {
            throw new McpJsonRpcError(JSON_RPC_ERRORS.RESOURCE_NOT_FOUND, `Resource not found: ${uri}`, { uri });
          }
          const text = await resource.reader();
          return makeSuccessResponse(id, {
            contents: [
              {
                uri: resource.uri,
                mimeType: resource.mimeType,
                text: typeof text === 'string' ? text : JSON.stringify(text, null, 2)
              }
            ]
          });
        }

        case 'prompts/list': {
          const prompts = Array.from(this.prompts.values()).map(({ name, description, arguments: args }) => ({
            name,
            description,
            arguments: args
          }));
          return makeSuccessResponse(id, { prompts });
        }

        case 'prompts/get': {
          const promptName = params.name;
          if (typeof promptName !== 'string' || promptName.length === 0) {
            throw new McpJsonRpcError(JSON_RPC_ERRORS.INVALID_PARAMS, "Missing required string parameter 'name'");
          }
          const prompt = this.prompts.get(promptName);
          if (!prompt) {
            throw new McpJsonRpcError(JSON_RPC_ERRORS.INVALID_PARAMS, `Unknown prompt: ${promptName}`);
          }
          const promptArgs = params.arguments && typeof params.arguments === 'object' ? params.arguments : {};
          for (const argSpec of prompt.arguments) {
            if (argSpec.required && (promptArgs[argSpec.name] === undefined || promptArgs[argSpec.name] === '')) {
              throw new McpJsonRpcError(
                JSON_RPC_ERRORS.INVALID_PARAMS,
                `Missing required prompt argument: ${argSpec.name}`
              );
            }
          }
          const rendered = await prompt.handler(promptArgs);
          return makeSuccessResponse(id, rendered);
        }

        default: {
          throw new McpJsonRpcError(JSON_RPC_ERRORS.METHOD_NOT_FOUND, `Method not found: ${method}`);
        }
      }
    } catch (err) {
      if (err instanceof McpJsonRpcError) {
        return makeErrorResponse(id, err.code, err.message, err.data);
      }
      return makeErrorResponse(
        id,
        JSON_RPC_ERRORS.INTERNAL_ERROR,
        err instanceof Error ? err.message : 'Internal server error'
      );
    }
  }

  async handleRawLine(line) {
    const trimmed = line.trim();
    if (!trimmed) return null;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch (err) {
      return makeErrorResponse(null, JSON_RPC_ERRORS.PARSE_ERROR, `JSON parse error: ${err.message}`);
    }
    return this.handleMessage(parsed);
  }

  startStdio({ input = process.stdin, output = process.stdout, errorOutput = process.stderr } = {}) {
    let buffer = '';
    const debug = process.env.MCP_DEBUG === '1';

    const logDebug = (msg) => {
      if (debug) {
        errorOutput.write(`[${this.serverInfo.name}] ${msg}\n`);
      }
    };

    let processing = Promise.resolve();

    const enqueueLine = (line) => {
      processing = processing.then(async () => {
        const response = await this.handleRawLine(line);
        if (response !== null) {
          output.write(`${JSON.stringify(response)}\n`);
        }
      }).catch((err) => {
        logDebug(`Fatal dispatch error: ${err.message}`);
      });
    };

    input.setEncoding('utf8');
    input.on('data', (chunk) => {
      buffer += chunk;
      let newlineIndex = buffer.indexOf('\n');
      while (newlineIndex !== -1) {
        const line = buffer.slice(0, newlineIndex).replace(/\r$/, '');
        buffer = buffer.slice(newlineIndex + 1);
        enqueueLine(line);
        newlineIndex = buffer.indexOf('\n');
      }
    });

    input.on('end', () => {
      if (buffer.trim().length > 0) {
        enqueueLine(buffer.replace(/\r$/, ''));
        buffer = '';
      }
      logDebug('stdin closed, draining pending requests');
    });

    logDebug(`started stdio transport (${this.serverInfo.version})`);
    return {
      waitForDrain: () => processing
    };
  }
}
