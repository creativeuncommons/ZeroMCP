#!/usr/bin/env node
/**
 * ZeroMCP (TypeScript Reference Implementation)
 * ==============================================
 * Ultra-lean, zero-dependency, production-grade Model Context Protocol (MCP) server
 * implementing raw JSON-RPC 2.0 over standard I/O (stdio).
 * Runnable directly with Node (v22.7+ / v24+) via `--experimental-strip-types`,
 * or with Bun (`bun run zeromcp.ts`), or tsx (`npx tsx zeromcp.ts`).
 */

import * as os from "node:os";
import process from "node:process";
import * as crypto from "node:crypto";

const PARSE_ERR = -32700;
const INVALID_REQ = -32600;
const METHOD_NOT_FOUND = -32601;
const INVALID_PARAMS = -32602;
const INTERNAL_ERR = -32603;

const MAX_FRAME_SIZE = 10 * 1024 * 1024; // 10 MiB frame limit
const MAX_BATCH = 100;
const MAX_SAFE_INT_BIG = 9007199254740991n;

interface ServerState {
  phase: string;
  clientScopes?: string[];
  tokenClaims?: Record<string, any>;
  tokenVerified?: boolean;
}
const STATE: ServerState = { phase: "UNINITIALIZED" }; // UNINITIALIZED -> NEGOTIATED -> INITIALIZED

interface ToolDefinition {
  description: string;
  inputSchema: Record<string, any>;
  handler: (args: Record<string, any>) => string;
  requiredScopes?: string[];
  builtin?: boolean;
}

function truncateStr(s: any, maxChars: number): string {
  return Array.from(String(s)).slice(0, maxChars).join("");
}

// Safe math tokenizer and recursive-descent parser (zero eval, exponent binds tighter than unary)
function safeEvalMath(expr: string): string {
  if (typeof expr !== "string" || Array.from(expr).length > 1024) throw new Error("Invalid expression");
  const tokens = expr.match(/\d+(\.\d+)?|\*\*|[+\-*/%^()]|\S/g) || [];
  let pos = 0;

  function peek(): string | null {
    return pos < tokens.length ? tokens[pos] : null;
  }

  function consume(expected?: string): string {
    const token = tokens[pos++];
    if (expected && token !== expected) {
      throw new Error(`Expected '${expected}', got '${token}'`);
    }
    return token;
  }

  function parsePrimary(): number {
    const token = peek();
    if (!token) throw new Error("Unexpected end of expression");
    if (token === "(") {
      consume("(");
      const val = parseExpr();
      consume(")");
      return val;
    }
    if (/^\d+(\.\d+)?$/.test(token)) {
      consume();
      return parseFloat(token);
    }
    throw new Error(`Invalid token: '${token}'`);
  }

  function parseExponent(): number {
    let left = parsePrimary();
    while (peek() === "^" || peek() === "**") {
      consume();
      const right = parseUnary();
      left = Math.pow(left, right);
    }
    return left;
  }

  function parseUnary(): number {
    const token = peek();
    if (token === "+") {
      consume();
      return parseUnary();
    }
    if (token === "-") {
      consume();
      return -parseUnary();
    }
    return parseExponent();
  }

  function parseTerm(): number {
    let left = parseUnary();
    while (peek() === "*" || peek() === "/" || peek() === "%") {
      const op = consume();
      const right = parseUnary();
      if (op === "*") left *= right;
      else if (op === "/") {
        if (right === 0) throw new Error("Division by zero");
        left /= right;
      } else if (op === "%") {
        if (right === 0) throw new Error("Modulo by zero");
        left %= right;
      }
    }
    return left;
  }

  function parseExpr(): number {
    let left = parseTerm();
    while (peek() === "+" || peek() === "-") {
      const op = consume();
      const right = parseTerm();
      if (op === "+") left += right;
      else if (op === "-") left -= right;
    }
    return left;
  }

  const result = parseExpr();
  if (pos < tokens.length) {
    throw new Error(`Unexpected trailing input: '${tokens.slice(pos).join(" ")}'`);
  }
  if (!Number.isFinite(result) || Number.isNaN(result)) {
    throw new Error("Complex or non-finite numbers unsupported");
  }
  return Number.isInteger(result) && Math.abs(result) < Number.MAX_SAFE_INTEGER
    ? result.toFixed(0)
    : String(result);
}

const TOOLS: Record<string, ToolDefinition> = {
  echo: {
    description: "Echoes back the input message",
    inputSchema: {
      type: "object",
      properties: { message: { type: "string" } },
      required: ["message"]
    },
    handler: (args) => String(args.message),
    builtin: true
  },
  eval_math: {
    description: "Safely evaluates IEEE-754 double precision arithmetic (+, -, *, /, %, **)",
    inputSchema: {
      type: "object",
      properties: { expression: { type: "string" } },
      required: ["expression"]
    },
    handler: (args) => safeEvalMath(args.expression),
    builtin: true
  },
  system_info: {
    description: "Returns host platform, architecture, and runtime telemetry",
    inputSchema: {
      type: "object",
      properties: {}
    },
    handler: () => {
      const runtime = (globalThis as any).Bun
        ? `bun ${(globalThis as any).Bun.version}`
        : (globalThis as any).Deno
        ? `deno ${(globalThis as any).Deno.version.deno}`
        : `node ${process.version}`;
      return JSON.stringify({
        platform: os.platform(),
        release: os.release(),
        arch: os.arch(),
        runtime
      });
    },
    builtin: true
  }
};

function makeResp(
  id: any,
  result?: any,
  error?: { code: number; message: string; data?: any }
): Record<string, any> {
  const resp: Record<string, any> = { jsonrpc: "2.0", id };
  if (error !== undefined) {
    resp.error = error;
  } else {
    resp.result = result !== undefined ? result : {};
  }
  return resp;
}

function validateSchema(toolName: string, args: any): string | null {
  if (typeof args !== "object" || args === null || Array.isArray(args)) {
    return "Tool arguments must be an object";
  }
  const spec = TOOLS[toolName].inputSchema;
  const required = spec.required || [];
  for (const field of required) {
    if (!(field in args)) {
      return `Missing required property '${field}'`;
    }
  }
  const properties = spec.properties || {};
  for (const [prop, schema] of Object.entries(properties)) {
    if (!(prop in args) || !schema || typeof schema !== "object") continue;
    const expected = (schema as any).type;
    const val = args[prop];
    if (expected === "string" && typeof val !== "string") {
      return `Property '${prop}' must be a string`;
    } else if (expected === "integer" && (typeof val !== "number" || !Number.isInteger(val))) {
      return `Property '${prop}' must be an integer`;
    } else if (expected === "number" && (typeof val !== "number" || !Number.isFinite(val))) {
      return `Property '${prop}' must be a finite number`;
    } else if (expected === "boolean" && typeof val !== "boolean") {
      return `Property '${prop}' must be a boolean`;
    } else if (expected === "array" && !Array.isArray(val)) {
      return `Property '${prop}' must be an array`;
    } else if (expected === "object" && (typeof val !== "object" || val === null || Array.isArray(val))) {
      return `Property '${prop}' must be an object`;
    } else if (expected === "null" && val !== null) {
      return `Property '${prop}' must be null`;
    }
  }
  return null;
}

function parseScopeSegments(s: string): string[] {
  return s.replace(/\./g, ":").split(":").filter(seg => seg.length > 0);
}

function scopeMatches(grantSegs: string[], reqSegs: string[]): boolean {
  if (grantSegs.length === 1 && grantSegs[0] === "*") return true;
  if (grantSegs.length > 0 && grantSegs[grantSegs.length - 1] === "*") {
    const k = grantSegs.length - 1;
    if (reqSegs.length < k) return false;
    for (let i = 0; i < k; i++) {
      if (grantSegs[i] !== reqSegs[i]) return false;
    }
    return true;
  }
  if (grantSegs.length !== reqSegs.length) return false;
  for (let i = 0; i < grantSegs.length; i++) {
    const g = grantSegs[i];
    const r = reqSegs[i];
    if (g === "*" || g === r) continue;
    if (g.endsWith("*") && r.startsWith(g.slice(0, -1))) continue;
    return false;
  }
  return true;
}

function safeGetEnv(name: string): string | undefined {
  try {
    const denoObj = (globalThis as any).Deno;
    if (denoObj && typeof denoObj.permissions?.querySync === "function") {
      const status = denoObj.permissions.querySync({ name: "env", variable: name });
      if (status?.state !== "granted") {
        return undefined;
      }
    }
    return typeof process !== "undefined" && process.env ? process.env[name] : undefined;
  } catch {
    return undefined;
  }
}

function isAuthOrStrictMode(): boolean {
  return Boolean(safeGetEnv("ZEROMCP_AUTH_SECRET")) || safeGetEnv("ZEROMCP_STRICT_SCOPES") === "1";
}

function checkScopeAuthorized(requiredScopes: string[], grantedScopes: string[], toolName?: string): boolean {
  const authOrStrict = isAuthOrStrictMode();
  if (!grantedScopes || grantedScopes.length === 0) {
    return (!requiredScopes || requiredScopes.length === 0) && !authOrStrict;
  }

  const parsedPos: string[][] = [];
  const parsedNeg: string[][] = [];

  for (const g of grantedScopes) {
    const gStr = String(g).trim();
    if (!gStr) continue;
    if (gStr.startsWith("!")) {
      parsedNeg.push(parseScopeSegments(gStr.slice(1)));
    } else {
      parsedPos.push(parseScopeSegments(gStr));
    }
  }

  if (toolName) {
    const toolScopeSegs = parseScopeSegments(`tools:${toolName}`);
    for (const neg of parsedNeg) {
      if (scopeMatches(neg, toolScopeSegs)) return false;
    }
  }

  const effectiveReqs = requiredScopes ? [...requiredScopes] : [];
  if (effectiveReqs.length === 0) {
    if (authOrStrict) {
      if (parsedPos.length === 0) return false;
      const toolScopeSegs = parseScopeSegments(toolName ? `tools:${toolName}` : "tools:*");
      return parsedPos.some(pos => scopeMatches(pos, toolScopeSegs));
    }
    return true;
  }

  if (parsedPos.length === 0) return false;

  for (const req of effectiveReqs) {
    const reqSegs = parseScopeSegments(String(req));
    for (const neg of parsedNeg) {
      if (scopeMatches(neg, reqSegs)) return false;
    }
    let satisfied = false;
    for (const pos of parsedPos) {
      if (scopeMatches(pos, reqSegs)) {
        satisfied = true;
        break;
      }
    }
    if (!satisfied) return false;
  }

  return true;
}

function checkSessionTokenActive(): string | null {
  const hasSecret = Boolean(safeGetEnv("ZEROMCP_AUTH_SECRET"));
  if (STATE.tokenVerified && STATE.tokenClaims) {
    const exp = STATE.tokenClaims.exp;
    if (typeof exp !== "number" || !Number.isFinite(exp)) {
      STATE.tokenVerified = false;
      STATE.clientScopes = [];
      return "Authentication failed: malformed session expiration claim";
    }
    const now = Date.now() / 1000;
    if (now >= exp) {
      STATE.tokenVerified = false;
      STATE.clientScopes = [];
      return `Authentication failed: capability token expired at ${exp}`;
    }
    return null;
  }
  if (hasSecret) {
    return "Authentication required: verified capability token expired or missing";
  }
  return null;
}

function getClientScopes(params: any): string[] {
  const strict = isAuthOrStrictMode();
  if (STATE.tokenVerified && STATE.clientScopes) {
    return STATE.clientScopes;
  }
  if (strict) {
    return [];
  }
  if (params && typeof params === "object") {
    if (Array.isArray(params._meta?.scopes)) {
      return params._meta.scopes.map(String);
    }
    if (Array.isArray(params.scopes)) {
      return params.scopes.map(String);
    }
  }
  if (STATE.clientScopes) {
    return STATE.clientScopes;
  }
  const envScopes = safeGetEnv("ZEROMCP_CLIENT_SCOPES");
  if (envScopes) {
    return envScopes.split(",").map(s => s.trim()).filter(s => s.length > 0);
  }
  return ["*"];
}

function verifyCapabilityToken(token: string, secret: string): Record<string, any> {
  const parts = token.trim().split(".");
  if (parts.length !== 3) throw new Error("Expected 3 dot-delimited segments");
  const [hB64, pB64, sigB64] = parts;
  const signingInput = `${hB64}.${pB64}`;
  const expectedSig = crypto.createHmac("sha256", secret).update(signingInput).digest("base64url");
  const actualBuf = Buffer.from(sigB64);
  const expectedBuf = Buffer.from(expectedSig);
  if (actualBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(actualBuf, expectedBuf)) {
    throw new Error("Cryptographic signature mismatch");
  }
  const header = JSON.parse(Buffer.from(hB64, "base64url").toString("utf-8"));
  if (!header || header.alg !== "HS256") {
    throw new Error(`Unsupported algorithm '${header?.alg}'; expected 'HS256'`);
  }
  const payload = JSON.parse(Buffer.from(pB64, "base64url").toString("utf-8"));
  const now = Date.now() / 1000;
  if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp)) {
    throw new Error("Missing or non-finite required 'exp' claim");
  }
  if (now >= payload.exp) {
    throw new Error(`Token expired at ${payload.exp}`);
  }
  if (payload.iat !== undefined) {
    if (typeof payload.iat !== "number" || !Number.isFinite(payload.iat) || payload.iat > now) {
      throw new Error(`Invalid or future 'iat' claim: ${payload.iat}`);
    }
  }
  return payload;
}

const UNSAFE_NUMERIC_ID_SENTINEL = Object.freeze({ __unsafe_numeric_id__: true });

/**
 * Inspects exact top-level (or top-level batch element) JSON `"id"` raw numeric tokens
 * after grammar validation, marking floats (`1.0`, `1.0000000000000001`), exponents (`1e2`),
 * and out-of-safe-integer literals as invalid without modifying nested tool arguments.
 */
function findInvalidTopLevelNumericIds(rawJson: string): Set<number> {
  const badSlots = new Set<number>();
  const stack: string[] = [];
  const n = rawJson.length;
  let i = 0;
  let batchElemIdx = 0;

  while (i < n) {
    const ch = rawJson[i];
    if (ch === '"') {
      const start = i;
      i++;
      while (i < n) {
        const c2 = rawJson[i];
        if (c2 === "\\") {
          i += 2;
        } else if (c2 === '"') {
          i++;
          break;
        } else {
          i++;
        }
      }
      const inTopObject =
        (stack.length === 1 && stack[0] === "{") ||
        (stack.length === 2 && stack[0] === "[" && stack[1] === "{");
      if (inTopObject) {
        let k = i;
        while (k < n && /\s/.test(rawJson[k])) k++;
        if (k < n && rawJson[k] === ":") {
          let keyName = "";
          try {
            keyName = JSON.parse(rawJson.slice(start, i));
          } catch {
            keyName = "";
          }
          if (keyName === "id") {
            k++;
            while (k < n && /\s/.test(rawJson[k])) k++;
            if (k < n && (rawJson[k] === "-" || (rawJson[k] >= "0" && rawJson[k] <= "9"))) {
              let endTok = k;
              while (endTok < n && !/[\s,}\]]/.test(rawJson[endTok])) endTok++;
              const rawTok = rawJson.slice(k, endTok);
              const slot = stack[0] === "[" ? batchElemIdx : 0;
              if (rawTok === "-0" || !/^-?(?:0|[1-9]\d*)$/.test(rawTok)) {
                badSlots.add(slot);
              } else {
                try {
                  const big = BigInt(rawTok);
                  if (big > MAX_SAFE_INT_BIG || big < -MAX_SAFE_INT_BIG) {
                    badSlots.add(slot);
                  }
                } catch {
                  badSlots.add(slot);
                }
              }
            }
          }
        }
      }
      continue;
    }

    if (ch === "{" || ch === "[") {
      stack.push(ch);
    } else if (ch === "}" || ch === "]") {
      stack.pop();
    } else if (ch === "," && stack.length === 1 && stack[0] === "[") {
      batchElemIdx++;
    }
    i++;
  }
  return badSlots;
}

function handleSingleRequest(msg: any): Record<string, any> | null {
  if (!msg || typeof msg !== "object" || Array.isArray(msg)) {
    return makeResp(null, undefined, { code: INVALID_REQ, message: "Invalid Request: expected object" });
  }

  // Silently drop inbound client responses
  if ("id" in msg && ("result" in msg || "error" in msg) && !("method" in msg)) {
    return null;
  }

  const hasId = "id" in msg;
  const reqId = msg.id;

  if (
    hasId &&
    (typeof reqId === "boolean" ||
      reqId === null ||
      (typeof reqId !== "string" && (typeof reqId !== "number" || !Number.isSafeInteger(reqId))))
  ) {
    return makeResp(null, undefined, { code: INVALID_REQ, message: "Invalid id: must be non-null string or safe integer" });
  }

  if (msg.jsonrpc !== "2.0") {
    return makeResp(reqId ?? null, undefined, { code: INVALID_REQ, message: "Invalid Request: jsonrpc must be '2.0'" });
  }

  const method = msg.method;
  if (typeof method !== "string") {
    return makeResp(reqId ?? null, undefined, { code: INVALID_REQ, message: "Invalid Request: method must be string" });
  }

  if ("params" in msg && (typeof msg.params !== "object" || msg.params === null)) {
    return makeResp(reqId ?? null, undefined, { code: INVALID_REQ, message: "params must be an object or array" });
  }

  if (!hasId) {
    if (method === "notifications/initialized" && STATE.phase === "NEGOTIATED") {
      STATE.phase = "INITIALIZED";
    }
    return null;
  }

  const params = msg.params || {};
  if (Array.isArray(params)) {
    return makeResp(reqId, undefined, { code: INVALID_PARAMS, message: "Positional array params unsupported in MCP" });
  }

  try {
    if (method === "initialize") {
      if (STATE.phase !== "UNINITIALIZED") {
        return makeResp(reqId, undefined, { code: INVALID_REQ, message: "Server already initialized" });
      }
      const { protocolVersion, capabilities, clientInfo } = params;
      if (typeof protocolVersion !== "string" || !capabilities || typeof capabilities !== "object" || Array.isArray(capabilities) || !clientInfo || typeof clientInfo !== "object" || Array.isArray(clientInfo)) {
        return makeResp(reqId, undefined, { code: INVALID_PARAMS, message: "initialize requires string protocolVersion, object capabilities, and object clientInfo" });
      }
      if (typeof clientInfo.name !== "string" || typeof clientInfo.version !== "string") {
        return makeResp(reqId, undefined, { code: INVALID_PARAMS, message: "clientInfo requires string name and version" });
      }

      const authSecret = safeGetEnv("ZEROMCP_AUTH_SECRET");
      let rawToken = params.token || clientInfo.token || (params._meta && params._meta.token);
      if (!rawToken && typeof params.authorization === "string") {
        const authStr = params.authorization.trim();
        rawToken = authStr.toLowerCase().startsWith("bearer ") ? authStr.slice(7).trim() : authStr;
      }

      if (authSecret) {
        if (!rawToken) {
          return makeResp(reqId, undefined, { code: INVALID_PARAMS, message: "Authentication required: missing capability token in initialize params" });
        }
        try {
          const claims = verifyCapabilityToken(rawToken, authSecret);
          STATE.tokenClaims = claims;
          STATE.tokenVerified = true;
          STATE.clientScopes = Array.isArray(claims.scopes) ? claims.scopes.map(String) : [];
        } catch (e: any) {
          return makeResp(reqId, undefined, { code: INVALID_PARAMS, message: `Authentication failed: ${e.message}` });
        }
      } else if (rawToken) {
        try {
          const parts = rawToken.trim().split(".");
          if (parts.length === 3) {
            const claims = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf-8"));
            STATE.tokenClaims = claims;
            STATE.tokenVerified = false;
            if (Array.isArray(claims.scopes) && safeGetEnv("ZEROMCP_STRICT_SCOPES") !== "1") {
              STATE.clientScopes = claims.scopes.map(String);
            }
          }
        } catch {}
      } else if (Array.isArray(clientInfo.scopes) && safeGetEnv("ZEROMCP_STRICT_SCOPES") !== "1") {
        STATE.clientScopes = clientInfo.scopes.map(String);
      } else if (Array.isArray(params._meta && params._meta.scopes) && safeGetEnv("ZEROMCP_STRICT_SCOPES") !== "1") {
        STATE.clientScopes = params._meta.scopes.map(String);
      }

      STATE.phase = "NEGOTIATED";
      return makeResp(reqId, {
        protocolVersion: "2024-11-05",
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "zeromcp-ts", version: "1.0.0-rc1" }
      });
    }

    if (method === "ping") return makeResp(reqId, {});

    if (STATE.phase !== "INITIALIZED" && method.startsWith("tools/")) {
      return makeResp(reqId, undefined, { code: INVALID_REQ, message: "Server uninitialized: initialize handshake required" });
    }

    if (method === "tools/list") {
      const authErr = checkSessionTokenActive();
      if (authErr) {
        return makeResp(reqId, undefined, { code: INVALID_PARAMS, message: authErr });
      }
      const clientScopes = getClientScopes(params);
      const filterUnauth = safeGetEnv("ZEROMCP_FILTER_UNAUTHORIZED_TOOLS") === "1" || (params && params.filter_unauthorized === true);
      const toolsOut: any[] = [];
      for (const [name, spec] of Object.entries(TOOLS)) {
        const reqScopes = spec.requiredScopes || [];
        if (filterUnauth && !checkScopeAuthorized(reqScopes, clientScopes, name)) {
          continue;
        }
        const item: any = {
          name,
          description: spec.description,
          inputSchema: spec.inputSchema
        };
        if (reqScopes.length > 0) {
          item.scopes = reqScopes;
        }
        toolsOut.push(item);
      }
      return makeResp(reqId, { tools: toolsOut });
    }

    if (method === "tools/call") {
      const authErr = checkSessionTokenActive();
      if (authErr) {
        return makeResp(reqId, undefined, { code: INVALID_PARAMS, message: authErr });
      }
      const toolName = params.name;
      if (typeof toolName !== "string" || !Object.prototype.hasOwnProperty.call(TOOLS, toolName)) {
        return makeResp(reqId, undefined, { code: INVALID_PARAMS, message: `Tool '${truncateStr(toolName, 64)}' not found` });
      }
      const toolEntry = TOOLS[toolName];
      const reqScopes = toolEntry.requiredScopes || [];
      const clientScopes = getClientScopes(params);
      if (!checkScopeAuthorized(reqScopes, clientScopes, toolName)) {
        return makeResp(reqId, undefined, {
          code: INVALID_PARAMS,
          message: `Forbidden: access denied for tool '${truncateStr(toolName, 64)}'`
        });
      }
      const toolArgs = params.arguments === undefined || params.arguments === null ? {} : params.arguments;
      const schemaErr = validateSchema(toolName, toolArgs);
      if (schemaErr) return makeResp(reqId, undefined, { code: INVALID_PARAMS, message: schemaErr });

      try {
        const outStr = String(toolEntry.handler(toolArgs));
        return makeResp(reqId, { content: [{ type: "text", text: outStr }], isError: false });
      } catch (err: any) {
        const safeMsg = toolEntry.builtin === true
          ? `Error: ${truncateStr(err?.message || String(err), 256)}`
          : "Error: Tool execution failed";
        return makeResp(reqId, { content: [{ type: "text", text: safeMsg }], isError: true });
      }
    }

    return makeResp(reqId, undefined, { code: METHOD_NOT_FOUND, message: `Method '${truncateStr(method, 64)}' not found` });
  } catch (err: any) {
    process.stderr.write(`[ZeroMCP-ts-Core] Request exception: ${err}\n`);
    return makeResp(reqId, undefined, { code: INTERNAL_ERR, message: "Internal error" });
  }
}

let pauseInputFn: (() => void) | null = null;
let resumeInputFn: (() => void) | null = null;

function emitFrame(payload: any): void {
  try {
    const ok = process.stdout.write(JSON.stringify(payload) + "\n");
    if (!ok && pauseInputFn && resumeInputFn) {
      pauseInputFn();
      process.stdout.once("drain", () => {
        if (resumeInputFn) resumeInputFn();
      });
    }
  } catch {
    process.exit(0);
  }
}

function processRawLine(lineBytes: Buffer, decoder: TextDecoder): void {
  let lineStr: string;
  try {
    lineStr = decoder.decode(lineBytes).trim();
  } catch (err: any) {
    emitFrame(makeResp(null, undefined, { code: PARSE_ERR, message: `Parse error: UTF-8 decode error: ${err?.message || err}` }));
    return;
  }
  if (!lineStr) return;

  let parsed: any;
  try {
    parsed = JSON.parse(lineStr);
  } catch (err: any) {
    emitFrame(makeResp(null, undefined, { code: PARSE_ERR, message: `Parse error: ${err.message}` }));
    return;
  }

  const badIdSlots = findInvalidTopLevelNumericIds(lineStr);
  if (!Array.isArray(parsed) && badIdSlots.has(0) && parsed && typeof parsed === "object") {
    parsed = { ...parsed, id: UNSAFE_NUMERIC_ID_SENTINEL };
  } else if (Array.isArray(parsed) && badIdSlots.size > 0) {
    parsed = parsed.map((item, idx) =>
      badIdSlots.has(idx) && item && typeof item === "object" && !Array.isArray(item)
        ? { ...item, id: UNSAFE_NUMERIC_ID_SENTINEL }
        : item
    );
  }

  try {
    if (Array.isArray(parsed)) {
      if (parsed.length === 0) {
        emitFrame(makeResp(null, undefined, { code: INVALID_REQ, message: "Invalid Request: empty batch" }));
        return;
      }
      if (parsed.length > MAX_BATCH) {
        emitFrame(makeResp(null, undefined, { code: INVALID_REQ, message: `Batch size exceeds maximum of ${MAX_BATCH}` }));
        return;
      }
      const resps = parsed.map(handleSingleRequest).filter((r) => r !== null);
      if (resps.length > 0) emitFrame(resps);
    } else {
      const resp = handleSingleRequest(parsed);
      if (resp !== null) emitFrame(resp);
    }
  } catch (err: any) {
    process.stderr.write(`[ZeroMCP-ts-Core] Unhandled error: ${err}\n`);
    emitFrame(makeResp(null, undefined, { code: INTERNAL_ERR, message: "Internal error" }));
  }
}

function runStdio(): void {
  if (typeof process !== "undefined" && process.stdout && typeof process.stdout.on === "function") {
    process.stdout.on("error", () => {
      process.exit(0);
    });
  }

  pauseInputFn = () => process.stdin.pause();
  resumeInputFn = () => process.stdin.resume();

  const decoder = new TextDecoder("utf-8", { fatal: true });
  const PAGE_SIZE = 65536;
  let pages: Buffer[] = [];
  let pageOffset = 0;
  let lineByteLen = 0;
  let discardingOversized = false;

  const appendSliceToPages = (slice: Buffer): void => {
    let pos = 0;
    while (pos < slice.length) {
      if (pages.length === 0 || pageOffset >= PAGE_SIZE) {
        pages.push(Buffer.allocUnsafe(PAGE_SIZE));
        pageOffset = 0;
      }
      const curPage = pages[pages.length - 1];
      const copyLen = Math.min(PAGE_SIZE - pageOffset, slice.length - pos);
      slice.copy(curPage, pageOffset, pos, pos + copyLen);
      pageOffset += copyLen;
      pos += copyLen;
      lineByteLen += copyLen;
    }
  };

  const takeAssembledLine = (): Buffer => {
    if (pages.length === 0) return Buffer.alloc(0);
    const parts: Buffer[] = [];
    for (let idx = 0; idx < pages.length - 1; idx++) {
      parts.push(pages[idx]);
    }
    parts.push(pages[pages.length - 1].subarray(0, pageOffset));
    const assembled = parts.length === 1 ? Buffer.from(parts[0]) : Buffer.concat(parts, lineByteLen);
    pages = [];
    pageOffset = 0;
    lineByteLen = 0;
    return assembled;
  };

  const resetPages = (): void => {
    pages = [];
    pageOffset = 0;
    lineByteLen = 0;
  };

  process.stdin.on("data", (chunk: Buffer | string) => {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    let offset = 0;

    while (offset < buf.length) {
      const nlIdx = buf.indexOf(0x0a, offset);
      if (nlIdx === -1) {
        if (!discardingOversized) {
          const rem = buf.subarray(offset);
          if (lineByteLen + rem.length >= MAX_FRAME_SIZE) {
            resetPages();
            discardingOversized = true;
          } else {
            appendSliceToPages(rem);
          }
        }
        break;
      }

      if (discardingOversized) {
        emitFrame(makeResp(null, undefined, { code: PARSE_ERR, message: "Frame exceeded maximum allowed size" }));
        discardingOversized = false;
        resetPages();
        offset = nlIdx + 1;
        continue;
      }

      const segment = buf.subarray(offset, nlIdx);
      if (lineByteLen + segment.length >= MAX_FRAME_SIZE) {
        resetPages();
        emitFrame(makeResp(null, undefined, { code: PARSE_ERR, message: "Frame exceeded maximum allowed size" }));
      } else {
        appendSliceToPages(segment);
        const fullLine = takeAssembledLine();
        processRawLine(fullLine, decoder);
      }
      offset = nlIdx + 1;
    }
  });

  process.stdin.on("end", () => {
    if (discardingOversized) {
      emitFrame(makeResp(null, undefined, { code: PARSE_ERR, message: "Frame exceeded maximum allowed size" }));
    } else if (lineByteLen > 0) {
      const tailBuf = takeAssembledLine();
      processRawLine(tailBuf, decoder);
    }
    if (process.stdout.writableLength > 0) {
      process.stdout.once("drain", () => process.exit(0));
    } else {
      process.exit(0);
    }
  });
}

function checkDirectRun(): boolean {
  if (typeof process === "undefined" || !process.argv || !process.argv[1]) return false;
  const noAutoStart = String(safeGetEnv("ZEROMCP_NO_AUTO_START") || "").toLowerCase();
  if (noAutoStart === "1" || noAutoStart === "true") return false;
  if ("main" in import.meta && (import.meta as any).main) return true;
  const rawArg = process.argv[1].replace(/\\/g, "/");
  const metaPath = import.meta.url.replace(/^file:\/\/\/?/, "").replace(/\\/g, "/");
  return metaPath.endsWith(rawArg) || rawArg.endsWith("/zeromcp.ts") || rawArg.endsWith("/zeromcp.js") || rawArg === "zeromcp.ts" || rawArg === "zeromcp.js";
}

if (checkDirectRun()) {
  runStdio();
}

export { runStdio, safeEvalMath, TOOLS };
