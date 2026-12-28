#!/usr/bin/env python3
"""ZeroMCP: Ultra-lean, zero-dependency Model Context Protocol server (stdio, Python 3.10+ / 3.8+)."""
import sys, os, re, json, ast, math, time, operator as op, platform
from typing import Any, Dict, List, Optional, Tuple

PARSE_ERR, INVALID_REQ, METHOD_NOT_FOUND, INVALID_PARAMS, INTERNAL_ERR = -32700, -32600, -32601, -32602, -32603
MAX_FRAME_SIZE, MAX_MATH_LEN, MAX_BATCH = 10 * 1024 * 1024, 1024, 100
SUPPORTED_SCHEMA_TYPES = frozenset({"string", "integer", "number", "boolean", "array", "object", "null"})
SUPPORTED_SCHEMA_KEYWORDS = frozenset({
    "type", "description", "title", "default", "properties", "required",
    "enum", "minimum", "maximum", "minLength", "maxLength", "items", "additionalProperties"
})

_WIRE_STDOUT = None
STATE = {"phase": "UNINITIALIZED"}  # UNINITIALIZED -> NEGOTIATED -> INITIALIZED
SAFE_OPS = {
    ast.Add: op.add, ast.Sub: op.sub, ast.Mult: op.mul, ast.Div: op.truediv,
    ast.Mod: op.mod, ast.Pow: op.pow, ast.USub: op.neg, ast.UAdd: op.pos
}


def safe_eval_math(expr: str) -> str:
    """Evaluates arithmetic safely; IEEE-754 double precision; rejects complex and non-finite outputs."""
    if not isinstance(expr, str) or len(expr) > MAX_MATH_LEN: raise ValueError("Invalid expression")
    def _eval(node):
        if isinstance(node, ast.Expression): return _eval(node.body)
        if isinstance(node, ast.Constant):
            if isinstance(node.value, bool) or not isinstance(node.value, (int, float)):
                raise ValueError(f"Disallowed constant: {type(node.value).__name__}")
            try:
                val = float(node.value)
            except OverflowError:
                raise ValueError("int too large to convert to float") from None
            if not math.isfinite(val): raise ValueError("Non-finite constant disallowed")
            return val
        if isinstance(node, ast.BinOp) and type(node.op) in SAFE_OPS:
            try: res = SAFE_OPS[type(node.op)](_eval(node.left), _eval(node.right))
            except (ZeroDivisionError, OverflowError) as e: raise ValueError("Division by zero" if isinstance(node.op, ast.Div) and isinstance(e, ZeroDivisionError) else ("Modulo by zero" if isinstance(node.op, ast.Mod) and isinstance(e, ZeroDivisionError) else "Complex or non-finite numbers unsupported"))
            if isinstance(res, complex) or not math.isfinite(res): raise ValueError("Complex or non-finite numbers unsupported")
            return float(res)
        if isinstance(node, ast.UnaryOp) and type(node.op) in SAFE_OPS:
            res = SAFE_OPS[type(node.op)](_eval(node.operand))
            if isinstance(res, complex) or not math.isfinite(res): raise ValueError("Complex or non-finite numbers unsupported")
            return float(res)
        raise ValueError(f"Disallowed syntax: {type(node).__name__}")
    v = _eval(ast.parse(expr.strip(), mode="eval"))
    if not math.isfinite(v): raise ValueError("Complex or non-finite numbers unsupported")
    return str(int(v)) if v.is_integer() and abs(v) < 2**53 else str(v)


TOOLS = {
    "echo": {
        "description": "Echoes back the input message",
        "inputSchema": {"type": "object", "properties": {"message": {"type": "string"}}, "required": ["message"]},
        "handler": lambda a: str(a["message"]),
        "required_scopes": [],
        "builtin": True,
    },
    "eval_math": {
        "description": "Safely evaluates IEEE-754 double precision arithmetic (+, -, *, /, %, **)",
        "inputSchema": {"type": "object", "properties": {"expression": {"type": "string"}}, "required": ["expression"]},
        "handler": lambda a: safe_eval_math(a["expression"]),
        "required_scopes": [],
        "builtin": True,
    },
    "system_info": {
        "description": "Returns host platform, architecture, and runtime telemetry",
        "inputSchema": {"type": "object", "properties": {}},
        "handler": lambda a: json.dumps({"system": platform.system(), "machine": platform.machine(), "python": platform.python_version()}),
        "required_scopes": [],
        "builtin": True,
    }
}


def _validate_schema_definition(schema: Any, path: str = "inputSchema") -> None:
    if not isinstance(schema, dict):
        raise ValueError(f"{path} must be a JSON Schema object")
    for kw in schema.keys():
        if kw not in SUPPORTED_SCHEMA_KEYWORDS:
            raise ValueError(f"Unsupported JSON Schema keyword {kw!r} at {path}")
    if "type" in schema:
        ptype = schema["type"]
        if not isinstance(ptype, str) or ptype not in SUPPORTED_SCHEMA_TYPES:
            raise ValueError(f"Unsupported schema type {ptype!r} at {path}")
    if "required" in schema:
        req = schema["required"]
        if not isinstance(req, list) or not all(isinstance(r, str) for r in req):
            raise ValueError(f"{path}.required must be a list of strings")
    if "enum" in schema:
        if not isinstance(schema["enum"], list) or len(schema["enum"]) == 0:
            raise ValueError(f"{path}.enum must be a non-empty list")
    for bound_kw in ("minimum", "maximum"):
        if bound_kw in schema:
            bv = schema[bound_kw]
            if isinstance(bv, bool) or not isinstance(bv, (int, float)) or not math.isfinite(float(bv)):
                raise ValueError(f"{path}.{bound_kw} must be a finite number")
    for len_kw in ("minLength", "maxLength"):
        if len_kw in schema:
            lv = schema[len_kw]
            if isinstance(lv, bool) or not isinstance(lv, int) or lv < 0:
                raise ValueError(f"{path}.{len_kw} must be a non-negative integer")
    if "additionalProperties" in schema and not isinstance(schema["additionalProperties"], bool):
        raise ValueError(f"{path}.additionalProperties must be a boolean")
    if "properties" in schema:
        props = schema["properties"]
        if not isinstance(props, dict):
            raise ValueError(f"{path}.properties must be an object")
        for pname, pspec in props.items():
            if not isinstance(pname, str):
                raise ValueError(f"{path}.properties keys must be strings")
            _validate_schema_definition(pspec, f"{path}.properties.{pname}")
    if "items" in schema:
        _validate_schema_definition(schema["items"], f"{path}.items")


def register_tool(name: str, description: str, input_schema: dict, handler, required_scopes: Optional[List[str]] = None):
    """Programmatically registers or overrides a tool with validated schema and optional FGAC scopes."""
    _validate_schema_definition(input_schema, "inputSchema")
    if "type" in input_schema and input_schema["type"] != "object":
        raise ValueError("Top-level inputSchema type must be 'object'")
    TOOLS[name] = {
        "description": description,
        "inputSchema": input_schema,
        "handler": handler,
        "required_scopes": [str(s) for s in (required_scopes or [])],
        "builtin": False,
    }


# Optional Content-Addressed Storage (CAS) Engine (opt-in via ZEROMCP_CAS_ENABLED=1)
try:
    from zeromcp_cas import ZeroMCPCAS
    CAS_ENGINE = ZeroMCPCAS()
except Exception:
    CAS_ENGINE = None

def register_cas_tools() -> None:
    """Registers built-in CAS inspection tools when CAS_ENGINE is enabled."""
    if not (CAS_ENGINE and CAS_ENGINE.enabled):
        return
    TOOLS["cas_fetch"] = {
        "description": "Retrieves targeted byte or line slice from an offloaded CAS payload",
        "inputSchema": {
            "type": "object",
            "properties": {
                "hash": {"type": "string", "description": "SHA-256 hash or cas://sha256/<hash> reference"},
                "offset": {"type": "integer", "description": "Starting offset (byte or line index, default 0)"},
                "limit": {"type": "integer", "description": "Maximum bytes or lines to retrieve (default 4096)"},
                "mode": {"type": "string", "description": "Retrieval mode: 'bytes' or 'lines'"}
            },
            "required": ["hash"]
        },
        "handler": lambda a: json.dumps(CAS_ENGINE.retrieve(
            str(a["hash"]),
            max(0, int(a.get("offset", 0))),
            min(262144, max(1, int(a.get("limit", 4096)))),
            str(a.get("mode", "bytes"))
        ), indent=2),
        "required_scopes": [],
        "builtin": True,
    }
    TOOLS["cas_search"] = {
        "description": "Searches for matching lines inside an offloaded CAS payload with context lines",
        "inputSchema": {
            "type": "object",
            "properties": {
                "hash": {"type": "string", "description": "SHA-256 hash or cas://sha256/<hash> reference"},
                "query": {"type": "string", "description": "Search keyword or pattern"},
                "max_matches": {"type": "integer", "description": "Maximum matching results (default 10)"},
                "context_lines": {"type": "integer", "description": "Surrounding context lines (default 2)"}
            },
            "required": ["hash", "query"]
        },
        "handler": lambda a: json.dumps(CAS_ENGINE.search(
            str(a["hash"]),
            str(a["query"]),
            min(100, max(1, int(a.get("max_matches", 10)))),
            min(20, max(0, int(a.get("context_lines", 2))))
        ), indent=2),
        "required_scopes": [],
        "builtin": True,
    }
    TOOLS["cas_stats"] = {
        "description": "Returns storage usage metrics of the Content-Addressed Store",
        "inputSchema": {"type": "object", "properties": {}},
        "handler": lambda a: json.dumps(CAS_ENGINE.stats(include_local_path=False), indent=2),
        "required_scopes": [],
        "builtin": True,
    }


register_cas_tools()


def make_resp(req_id: Any, result: Optional[Any] = None, error: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    p: Dict[str, Any] = {"jsonrpc": "2.0", "id": req_id}
    if error is not None: p["error"] = error
    else: p["result"] = result if result is not None else {}
    return p


def _validate_value_against_schema(val: Any, spec: Dict[str, Any], label: str) -> Optional[str]:
    expected_type = spec.get("type")
    if expected_type == "string" and not isinstance(val, str):
        return f"Property '{label}' must be a string"
    if expected_type == "integer" and (isinstance(val, bool) or not isinstance(val, int)):
        return f"Property '{label}' must be an integer"
    if expected_type == "number":
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            return f"Property '{label}' must be a finite number"
        try:
            is_fin = math.isfinite(val) if isinstance(val, float) else math.isfinite(float(val))
        except OverflowError:
            is_fin = False
        if not is_fin:
            return f"Property '{label}' must be a finite number"
    if expected_type == "boolean" and not isinstance(val, bool):
        return f"Property '{label}' must be a boolean"
    if expected_type == "array" and not isinstance(val, list):
        return f"Property '{label}' must be an array"
    if expected_type == "object" and not isinstance(val, dict):
        return f"Property '{label}' must be an object"
    if expected_type == "null" and val is not None:
        return f"Property '{label}' must be null"

    if "enum" in spec:
        allowed = spec["enum"]
        # Enforce strict bool-vs-int distinction in enum membership
        if not any(type(val) is type(cand) and val == cand if isinstance(val, bool) or isinstance(cand, bool) else val == cand for cand in allowed):
            return f"Property '{label}' must be one of {allowed!r}"

    if isinstance(val, (int, float)) and not isinstance(val, bool):
        if "minimum" in spec and val < spec["minimum"]:
            return f"Property '{label}' must be >= {spec['minimum']}"
        if "maximum" in spec and val > spec["maximum"]:
            return f"Property '{label}' must be <= {spec['maximum']}"

    if isinstance(val, str):
        if "minLength" in spec and len(val) < int(spec["minLength"]):
            return f"Property '{label}' must have length >= {spec['minLength']}"
        if "maxLength" in spec and len(val) > int(spec['maxLength']):
            return f"Property '{label}' must have length <= {spec['maxLength']}"

    if isinstance(val, list) and "items" in spec and isinstance(spec["items"], dict):
        for idx, elem in enumerate(val):
            err = _validate_value_against_schema(elem, spec["items"], f"{label}[{idx}]")
            if err:
                return err

    if isinstance(val, dict):
        for req in spec.get("required", []):
            if req not in val:
                return f"Missing required property '{req}'" if label == "__root__" else f"Missing required property '{label}.{req}'"
        props = spec.get("properties", {})
        if spec.get("additionalProperties") is False:
            extra = [k for k in val.keys() if k not in props]
            if extra:
                return f"Unexpected additional property '{extra[0]}'"
        for prop, pspec in props.items():
            if prop in val and isinstance(pspec, dict):
                child_label = prop if label == "__root__" else f"{label}.{prop}"
                err = _validate_value_against_schema(val[prop], pspec, child_label)
                if err:
                    return err

    return None


def validate_schema(tool_name: str, args: Any) -> Optional[str]:
    if not isinstance(args, dict):
        return "Tool arguments must be an object"
    schema = TOOLS[tool_name]["inputSchema"]
    return _validate_value_against_schema(args, schema, "__root__")


def parse_scope_segments(s: str) -> List[str]:
    """Normalizes hierarchical scope strings (. and : delimiters) into canonical segments."""
    return [seg for seg in s.replace(".", ":").split(":") if seg]


def scope_matches(grant_segs: List[str], req_segs: List[str]) -> bool:
    """Evaluates whether a granted scope pattern covers a required scope."""
    if grant_segs == ["*"]:
        return True
    if grant_segs and grant_segs[-1] == "*":
        k = len(grant_segs) - 1
        if len(req_segs) < k:
            return False
        return req_segs[:k] == grant_segs[:k]
    if len(grant_segs) != len(req_segs):
        return False
    for g, r in zip(grant_segs, req_segs):
        if g == "*" or g == r:
            continue
        if g.endswith("*") and r.startswith(g[:-1]):
            continue
        return False
    return True


def check_scope_authorized(required_scopes: list, granted_scopes: list, tool_name: Optional[str] = None) -> bool:
    """
    Verifies that client's granted scopes satisfy tool's required scopes with:
    - Fail-closed handling under ZEROMCP_AUTH_SECRET or ZEROMCP_STRICT_SCOPES=1.
    - Hierarchical dot/colon delimiter parsing and explicit scope negation (!).
    """
    is_auth_or_strict = bool(os.environ.get("ZEROMCP_AUTH_SECRET")) or os.environ.get("ZEROMCP_STRICT_SCOPES") == "1"
    if not granted_scopes:
        return False if (required_scopes or is_auth_or_strict) else True

    parsed_pos: List[List[str]] = []
    parsed_neg: List[List[str]] = []

    for g in granted_scopes:
        g_str = str(g).strip()
        if not g_str:
            continue
        if g_str.startswith("!"):
            parsed_neg.append(parse_scope_segments(g_str[1:]))
        else:
            parsed_pos.append(parse_scope_segments(g_str))

    # 0. Always check implicit tool identity against explicit negations first
    if tool_name:
        tool_scope_segs = parse_scope_segments(f"tools:{tool_name}")
        for neg in parsed_neg:
            if scope_matches(neg, tool_scope_segs):
                return False

    effective_reqs = list(required_scopes) if required_scopes else []
    if not effective_reqs:
        # In authenticated/strict mode, require an explicit positive grant matching tools:<name>
        if is_auth_or_strict:
            if not parsed_pos:
                return False
            tool_scope_segs = parse_scope_segments(f"tools:{tool_name}" if tool_name else "tools:*")
            return any(scope_matches(pos, tool_scope_segs) for pos in parsed_pos)
        return True

    if not parsed_pos:
        return False

    for req in effective_reqs:
        req_segs = parse_scope_segments(str(req))
        # 1. Any negation match immediately denies access
        for neg in parsed_neg:
            if scope_matches(neg, req_segs):
                return False
        # 2. At least one positive grant must cover the required scope
        satisfied = False
        for pos in parsed_pos:
            if scope_matches(pos, req_segs):
                satisfied = True
                break
        if not satisfied:
            return False

    return True


def _check_session_token_active() -> Optional[str]:
    """Enforces session capability token presence & continuous expiration check."""
    has_secret = bool(os.environ.get("ZEROMCP_AUTH_SECRET"))
    if STATE.get("token_verified") and isinstance(STATE.get("token_claims"), dict):
        claims = STATE["token_claims"]
        exp = claims.get("exp")
        if exp is None or isinstance(exp, bool) or not isinstance(exp, (int, float)) or not math.isfinite(float(exp)):
            STATE["token_verified"] = False
            STATE["client_scopes"] = []
            return "Authentication failed: malformed session expiration claim"
        if time.time() >= float(exp):
            STATE["token_verified"] = False
            STATE["client_scopes"] = []
            return f"Authentication failed: capability token expired at {exp}"
        return None
    if has_secret:
        return "Authentication required: verified capability token expired or missing"
    return None


def get_client_scopes(params: Any) -> list:
    """Extracts client scopes from verified token claims, session state, or environment."""
    is_strict = os.environ.get("ZEROMCP_STRICT_SCOPES") == "1"
    has_secret = bool(os.environ.get("ZEROMCP_AUTH_SECRET"))

    # Verified token claims are authoritative
    if STATE.get("token_verified") and "client_scopes" in STATE:
        return STATE["client_scopes"]

    # Fail closed if strict scopes or auth secret is set and token was not verified
    if is_strict or has_secret:
        return []

    # Check request-level scopes (dev / non-strict mode)
    if isinstance(params, dict):
        meta = params.get("_meta")
        if isinstance(meta, dict) and isinstance(meta.get("scopes"), list):
            return [str(s) for s in meta["scopes"]]
        direct_scopes = params.get("scopes")
        if isinstance(direct_scopes, list):
            return [str(s) for s in direct_scopes]

    if "client_scopes" in STATE and not is_strict:
        return STATE["client_scopes"]

    env_scopes = os.environ.get("ZEROMCP_CLIENT_SCOPES")
    if env_scopes:
        return [s.strip() for s in env_scopes.split(",") if s.strip()]

    return ["*"]


def _is_auth_or_strict_mode() -> bool:
    return bool(os.environ.get("ZEROMCP_AUTH_SECRET")) or os.environ.get("ZEROMCP_STRICT_SCOPES") == "1"


def _check_cas_acl(hash_arg: str, client_scopes: list) -> Optional[str]:
    """Verifies tenant and producing-tool scope authority for CAS blob access."""
    if not CAS_ENGINE:
        return None
    auth_or_strict = _is_auth_or_strict_mode()
    acl = CAS_ENGINE.get_acl(hash_arg)
    if not acl:
        if auth_or_strict:
            return "Forbidden: missing or invalid CAS ACL metadata"
        return None
    acl_tenant = acl.get("tenant_id")
    caller_tenant = (STATE.get("token_claims") or {}).get("tenant_id") if STATE.get("token_verified") else None
    if acl_tenant is not None and caller_tenant != acl_tenant:
        return "Forbidden: CAS reference belongs to another tenant"
    if auth_or_strict and caller_tenant is not None and acl_tenant is None:
        return "Forbidden: CAS reference is not bound to caller tenant"
    acl_scopes = acl.get("required_scopes") or []
    acl_tool = acl.get("tool_name")
    if (acl_scopes or acl_tool or auth_or_strict) and not check_scope_authorized(acl_scopes, client_scopes, tool_name=acl_tool):
        return "Forbidden: insufficient scopes to read referenced CAS payload"
    return None


def handle_single_request(msg: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(msg, dict):
        return make_resp(None, error={"code": INVALID_REQ, "message": "Invalid Request: expected object"})

    # Silently drop unexpected inbound responses from clients
    if "id" in msg and ("result" in msg or "error" in msg) and "method" not in msg:
        return None

    has_id, req_id = ("id" in msg), msg.get("id")
    if has_id and (isinstance(req_id, bool) or not isinstance(req_id, (str, int))):
        return make_resp(None, error={"code": INVALID_REQ, "message": "Invalid id: must be non-null string or integer"})
    if msg.get("jsonrpc") != "2.0":
        return make_resp(req_id, error={"code": INVALID_REQ, "message": "Invalid Request: jsonrpc must be '2.0'"})

    method = msg.get("method")
    if not isinstance(method, str):
        return make_resp(req_id, error={"code": INVALID_REQ, "message": "Invalid Request: method must be string"})

    if "params" in msg and not isinstance(msg["params"], (dict, list)):
        return make_resp(req_id, error={"code": INVALID_REQ, "message": "params must be an object or array"})

    # Notifications early exit: valid notifications NEVER receive a response
    if not has_id:
        if method == "notifications/initialized" and STATE["phase"] == "NEGOTIATED":
            STATE["phase"] = "INITIALIZED"
        return None

    params = msg.get("params", {})
    if isinstance(params, list):
        return make_resp(req_id, error={"code": INVALID_PARAMS, "message": "Positional array params unsupported in MCP"})

    try:
        if method == "initialize":
            if STATE["phase"] != "UNINITIALIZED": return make_resp(req_id, error={"code": INVALID_REQ, "message": "Server already initialized"})
            proto, caps, client = params.get("protocolVersion"), params.get("capabilities"), params.get("clientInfo")
            if not isinstance(proto, str) or not isinstance(caps, dict) or not isinstance(client, dict):
                return make_resp(req_id, error={"code": INVALID_PARAMS, "message": "initialize requires string protocolVersion, object capabilities, and object clientInfo"})
            if not isinstance(client.get("name"), str) or not isinstance(client.get("version"), str):
                return make_resp(req_id, error={"code": INVALID_PARAMS, "message": "clientInfo requires string name and version"})
            # Extract capability token from initialize params, clientInfo, _meta, or authorization header
            auth_secret = os.environ.get("ZEROMCP_AUTH_SECRET")
            raw_token = params.get("token")
            if not raw_token and isinstance(client, dict):
                raw_token = client.get("token")
            if not raw_token and isinstance(params.get("_meta"), dict):
                raw_token = params["_meta"].get("token")
            if not raw_token and "authorization" in params:
                auth_str = str(params["authorization"]).strip()
                raw_token = auth_str[7:].strip() if auth_str.lower().startswith("bearer ") else auth_str

            if auth_secret:
                if not raw_token:
                    return make_resp(req_id, error={"code": INVALID_PARAMS, "message": "Authentication required: missing capability token in initialize params"})
                try:
                    sys_dir = os.path.dirname(os.path.abspath(__file__))
                    if sys_dir not in sys.path: sys.path.insert(0, sys_dir)
                    from zeromcp_token import verify_token
                    claims = verify_token(raw_token, auth_secret)
                    STATE["token_claims"] = claims
                    STATE["token_verified"] = True
                    STATE["client_scopes"] = (
                        [str(s) for s in claims["scopes"]] if isinstance(claims.get("scopes"), list) else []
                    )
                except Exception as e:
                    return make_resp(req_id, error={"code": INVALID_PARAMS, "message": f"Authentication failed: {str(e)[:256]}"})
            elif raw_token:
                try:
                    sys_dir = os.path.dirname(os.path.abspath(__file__))
                    if sys_dir not in sys.path: sys.path.insert(0, sys_dir)
                    from zeromcp_token import decode_unverified
                    _, claims = decode_unverified(raw_token)
                    STATE["token_claims"] = claims
                    STATE["token_verified"] = False
                    if isinstance(claims.get("scopes"), list) and os.environ.get("ZEROMCP_STRICT_SCOPES") != "1":
                        STATE["client_scopes"] = [str(s) for s in claims["scopes"]]
                except Exception:
                    pass
            elif isinstance(client.get("scopes"), list) and os.environ.get("ZEROMCP_STRICT_SCOPES") != "1":
                STATE["client_scopes"] = [str(s) for s in client["scopes"]]
            elif isinstance(params.get("_meta"), dict) and isinstance(params["_meta"].get("scopes"), list) and os.environ.get("ZEROMCP_STRICT_SCOPES") != "1":
                STATE["client_scopes"] = [str(s) for s in params["_meta"]["scopes"]]

            STATE["phase"] = "NEGOTIATED"
            return make_resp(req_id, result={"protocolVersion": "2024-11-05", "capabilities": {"tools": {"listChanged": False}}, "serverInfo": {"name": "zeromcp-py", "version": "1.0.0-rc1"}})
        if method == "ping": return make_resp(req_id, result={})
        if STATE["phase"] != "INITIALIZED" and method.startswith("tools/"):
            return make_resp(req_id, error={"code": INVALID_REQ, "message": "Server uninitialized: initialize handshake required"})
        if method == "tools/list":
            auth_err = _check_session_token_active()
            if auth_err:
                return make_resp(req_id, error={"code": INVALID_PARAMS, "message": auth_err})
            client_scopes = get_client_scopes(params)
            filter_unauth = os.environ.get("ZEROMCP_FILTER_UNAUTHORIZED_TOOLS") == "1" or (isinstance(params, dict) and params.get("filter_unauthorized") is True)
            tools_out = []
            for k, v in TOOLS.items():
                req_scopes = v.get("required_scopes", [])
                if filter_unauth and not check_scope_authorized(req_scopes, client_scopes, tool_name=k):
                    continue
                item = {"name": k, "description": v["description"], "inputSchema": v["inputSchema"]}
                if req_scopes:
                    item["scopes"] = req_scopes
                tools_out.append(item)
            return make_resp(req_id, result={"tools": tools_out})
        if method == "tools/call":
            auth_err = _check_session_token_active()
            if auth_err:
                return make_resp(req_id, error={"code": INVALID_PARAMS, "message": auth_err})
            tool_name = params.get("name")
            if not isinstance(tool_name, str) or tool_name not in TOOLS:
                return make_resp(req_id, error={"code": INVALID_PARAMS, "message": f"Tool '{str(tool_name)[:64]}' not found"})

            tool_entry = TOOLS[tool_name]
            req_scopes = tool_entry.get("required_scopes", [])
            client_scopes = get_client_scopes(params)
            if not check_scope_authorized(req_scopes, client_scopes, tool_name=tool_name):
                return make_resp(req_id, error={"code": INVALID_PARAMS, "message": f"Forbidden: access denied for tool '{str(tool_name)[:64]}'"})

            tool_args = {} if params.get("arguments") is None else params.get("arguments")
            schema_err = validate_schema(tool_name, tool_args)
            if schema_err: return make_resp(req_id, error={"code": INVALID_PARAMS, "message": schema_err})

            if tool_name in ("cas_fetch", "cas_search"):
                cas_err = _check_cas_acl(str(tool_args.get("hash", "")), client_scopes)
                if cas_err:
                    return make_resp(req_id, error={"code": INVALID_PARAMS, "message": cas_err})

            try:
                raw_res = str(tool_entry["handler"](tool_args))
                if CAS_ENGINE and CAS_ENGINE.enabled and not tool_name.startswith("cas_"):
                    try:
                        caller_tenant = (STATE.get("token_claims") or {}).get("tenant_id") if STATE.get("token_verified") else None
                        auth_or_strict = _is_auth_or_strict_mode()
                        effective_scopes = (
                            list(req_scopes)
                            if req_scopes
                            else ([f"tools:{tool_name}"] if auth_or_strict else [])
                        )
                        sha256, fpath, b_len, stored = CAS_ENGINE.store(
                            raw_res,
                            tenant_id=caller_tenant,
                            required_scopes=effective_scopes,
                            tool_name=tool_name,
                            require_acl=auth_or_strict,
                        )
                        if stored:
                            summary_txt = CAS_ENGINE.format_pointer_summary(sha256, fpath, raw_res)
                            return make_resp(req_id, result={
                                "content": [{"type": "text", "text": summary_txt}],
                                "isError": False,
                                "cas_ref": f"cas://sha256/{sha256}",
                                "cas_bytes": b_len
                            })
                    except Exception as cas_err:
                        sys.stderr.write(f"[ZeroMCP-CAS] Store fallback ({type(cas_err).__name__})\n")
                return make_resp(req_id, result={"content": [{"type": "text", "text": raw_res}], "isError": False})
            except (ValueError, OverflowError) as e:
                if tool_entry.get("builtin") is True:
                    msg_txt = "int too large to convert to float" if isinstance(e, OverflowError) else str(e)[:256]
                    return make_resp(req_id, result={"content": [{"type": "text", "text": f"Error: {msg_txt}"}], "isError": True})
                detail = f": {str(e)[:256]}" if os.environ.get("ZEROMCP_VERBOSE_ERRORS") == "1" else ""
                sys.stderr.write(f"[ZeroMCP-Tool] Input error in '{tool_name}': {type(e).__name__}{detail}\n")
                return make_resp(req_id, result={"content": [{"type": "text", "text": "Error: Invalid tool input"}], "isError": True})
            except Exception as e:
                detail = f": {str(e)[:256]}" if os.environ.get("ZEROMCP_VERBOSE_ERRORS") == "1" else ""
                sys.stderr.write(f"[ZeroMCP-Tool] Unhandled error in '{tool_name}': {type(e).__name__}{detail}\n")
                return make_resp(req_id, result={"content": [{"type": "text", "text": "Error: Tool execution failed"}], "isError": True})
        return make_resp(req_id, error={"code": METHOD_NOT_FOUND, "message": f"Method '{str(method)[:64]}' not found"})
    except Exception as e:
        sys.stderr.write(f"[ZeroMCP-Core] Request exception: {e}\n")
        return make_resp(req_id, error={"code": INTERNAL_ERR, "message": "Internal error"})


def emit_frame(payload: Any):
    try:
        data = (json.dumps(payload, allow_nan=False, separators=(",", ":")) + "\n").encode("utf-8")
        _WIRE_STDOUT.write(data)
        _WIRE_STDOUT.flush()
    except (BrokenPipeError, OSError): os._exit(0)


def setup_transport():
    global _WIRE_STDOUT
    try:
        _WIRE_STDOUT = os.fdopen(os.dup(1), "wb")
        os.dup2(2, 1); sys.stdout = sys.stderr
    except Exception as e: sys.stderr.write(f"ZeroMCP Fatal: {e}\n"); os._exit(1)


def run_stdio():
    setup_transport()
    chk_flt = lambda s: float(s) if math.isfinite(float(s)) else (_ for _ in ()).throw(ValueError("Overflow"))
    chk_int = lambda s: int(s) if len(s) <= 4300 else (_ for _ in ()).throw(ValueError("Int limit"))
    while True:
        try: raw_bytes = sys.stdin.buffer.readline(MAX_FRAME_SIZE)
        except KeyboardInterrupt: os._exit(0)
        except Exception as e: sys.stderr.write(f"[ZeroMCP-IO] Read error: {e}\n"); break
        if not raw_bytes: break

        if len(raw_bytes) >= MAX_FRAME_SIZE and not raw_bytes.endswith(b"\n"):
            while True:
                chunk = sys.stdin.buffer.readline(MAX_FRAME_SIZE)
                if not chunk or chunk.endswith(b"\n"): break
            emit_frame(make_resp(None, error={"code": PARSE_ERR, "message": "Frame exceeded maximum allowed size"}))
            continue

        try: line_str = raw_bytes.decode("utf-8").strip()
        except UnicodeDecodeError as e:
            emit_frame(make_resp(None, error={"code": PARSE_ERR, "message": f"UTF-8 decode error: {e}"}))
            continue
        if not line_str: continue

        try:
            parsed = json.loads(line_str, parse_constant=lambda c: (_ for _ in ()).throw(ValueError(f"Constant {c} forbidden")),
                                parse_float=chk_flt, parse_int=chk_int)
        except (json.JSONDecodeError, ValueError, RecursionError) as e:
            emit_frame(make_resp(None, error={"code": PARSE_ERR, "message": f"Parse error: {e}"}))
            continue

        try:
            if isinstance(parsed, list):
                if len(parsed) == 0:
                    emit_frame(make_resp(None, error={"code": INVALID_REQ, "message": "Invalid Request: empty batch"}))
                    continue
                if len(parsed) > MAX_BATCH:
                    emit_frame(make_resp(None, error={"code": INVALID_REQ, "message": f"Batch size exceeds maximum of {MAX_BATCH}"}))
                    continue
                active_resps: List[Dict[str, Any]] = []
                batch_bytes = 2
                for item in parsed:
                    r = handle_single_request(item)
                    if r is None:
                        continue
                    r_bytes = len(json.dumps(r, allow_nan=False, separators=(",", ":")).encode("utf-8"))
                    if batch_bytes + r_bytes + 2 > MAX_FRAME_SIZE:
                        r = make_resp(r.get("id"), error={"code": INTERNAL_ERR, "message": "Response exceeded maximum frame size"})
                        r_bytes = len(json.dumps(r, allow_nan=False, separators=(",", ":")).encode("utf-8"))
                    if batch_bytes + r_bytes + 2 <= MAX_FRAME_SIZE:
                        active_resps.append(r)
                        batch_bytes += r_bytes + 1
                if active_resps:
                    emit_frame(active_resps)
            else:
                resp = handle_single_request(parsed)
                if resp is not None: emit_frame(resp)
        except Exception as e:
            sys.stderr.write(f"[ZeroMCP-Core] Unhandled error: {e}\n")
            emit_frame(make_resp(None, error={"code": INTERNAL_ERR, "message": "Internal error"}))


def print_claude_config(server_name: str = "zeromcp"):
    """Outputs ready-to-paste Claude Desktop configuration JSON with absolute paths."""
    config = {
        "mcpServers": {
            server_name: {
                "command": sys.executable,
                "args": [os.path.abspath(__file__)]
            }
        }
    }
    print(json.dumps(config, indent=2))


def list_tools(show_schema: bool = False):
    """Prints a human-readable summary (and full inputSchema when --schema is passed) of registered tools."""
    print(f"\n📦 Registered ZeroMCP Tools ({len(TOOLS)} total):")
    print("=" * 65)
    for name, spec in sorted(TOOLS.items()):
        desc = spec.get("description", "No description")
        schema = spec.get("inputSchema", {})
        props = schema.get("properties", {})
        req = set(schema.get("required", []))
        param_parts = []
        for p, pspec in props.items():
            ptype = pspec.get("type", "any") if isinstance(pspec, dict) else "any"
            star = "*" if p in req else ""
            param_parts.append(f"{p}{star}: {ptype}")
        params_str = ", ".join(param_parts) or "none"
        print(f"• {name}")
        print(f"  Description: {desc}")
        print(f"  Parameters:  {params_str} (* = required)")
        if show_schema:
            schema_txt = json.dumps(schema, indent=2).replace("\n", "\n    ")
            print(f"  inputSchema: {schema_txt}")
        print("-" * 65)


def call_tool_cli(tool_name: str, args_input: Optional[str], raise_on_error: bool = False):
    """Executes a tool directly from CLI with JSON object or verbatim single-argument shorthand."""
    if tool_name not in TOOLS:
        msg = f"Error: Tool '{tool_name}' not found. Available: {', '.join(TOOLS.keys())}"
        if raise_on_error:
            raise ValueError(msg)
        sys.stderr.write(f"❌ {msg}\n")
        sys.exit(1)

    args = {}
    if args_input is not None:
        trimmed = args_input.strip()
        if trimmed.startswith("{") and trimmed.endswith("}"):
            try:
                args = json.loads(trimmed)
            except Exception as e:
                msg = f"Error parsing JSON arguments: {e}"
                if raise_on_error:
                    raise ValueError(msg)
                sys.stderr.write(f"❌ {msg}\n")
                sys.exit(1)
        else:
            # Ergonomic shorthand preserves exact unmodified raw string (including spaces or "")
            req_props = TOOLS[tool_name].get("inputSchema", {}).get("required", [])
            if len(req_props) == 1:
                args = {req_props[0]: args_input}
            elif tool_name == "eval_math":
                args = {"expression": args_input}
            elif tool_name == "echo":
                args = {"message": args_input}
            elif trimmed:
                msg = f"Error: Tool requires structured JSON: '{trimmed}'"
                if raise_on_error:
                    raise ValueError(msg)
                sys.stderr.write(f"❌ {msg}\n")
                sys.exit(1)

    val_err = validate_schema(tool_name, args)
    if val_err:
        msg = f"Schema Validation Error: {val_err}"
        if raise_on_error:
            raise ValueError(msg)
        sys.stderr.write(f"❌ {msg}\n")
        sys.exit(1)

    try:
        handler = TOOLS[tool_name]["handler"]
        res = handler(args)
        print(f"✅ Result ({tool_name}):\n{res}")
    except Exception as e:
        msg = f"Execution Error: {e}"
        if raise_on_error:
            raise RuntimeError(msg)
        sys.stderr.write(f"❌ {msg}\n")
        sys.exit(1)


def run_repl():
    """Interactive developer console for testing tools without raw JSON-RPC."""
    print("⚡ ZeroMCP Interactive Developer Console (type 'exit' or 'quit' to leave)")
    print("Commands: list | eval <expr> | echo <msg> | sysinfo | call <tool> <args>")
    print("-" * 65)
    while True:
        try:
            line = input("zeromcp> ").strip()
            if not line:
                continue
            if line in ("exit", "quit", "q"):
                print("Exiting console.")
                break
            if line in ("list", "--list", "-l"):
                list_tools()
                continue
            if line in ("sysinfo", "system_info"):
                print(TOOLS["system_info"]["handler"]({}))
                continue
            if line.startswith("echo "):
                print(TOOLS["echo"]["handler"]({"message": line[5:]}))
                continue
            if line.startswith("eval "):
                try:
                    print(TOOLS["eval_math"]["handler"]({"expression": line[5:].strip()}))
                except Exception as e:
                    print(f"Evaluation Error: {e}")
                continue
            parts = line.split(maxsplit=2)
            if parts[0] == "call":
                tool = parts[1] if len(parts) > 1 else ""
                args_raw = parts[2] if len(parts) > 2 else None
                try:
                    call_tool_cli(tool, args_raw, raise_on_error=True)
                except Exception as e:
                    print(f"Call Error: {e}")
            else:
                print(f"Unknown command: '{line}'. Try: list, eval <expr>, echo <msg>, sysinfo, call <tool> <args>")
        except (KeyboardInterrupt, EOFError):
            print("\nExiting console.")
            break
        except Exception as e:
            print(f"Console Exception: {e}")


def handle_cli():
    """Parses developer ergonomics CLI flags."""
    args = sys.argv[1:]
    if not args:
        run_stdio()
        return

    cmd = args[0]
    if cmd in ("--config", "--print-config", "--print-claude-config"):
        server_name = args[1] if len(args) > 1 else "zeromcp"
        print_claude_config(server_name)
    elif cmd in ("--list", "-l", "list"):
        list_tools(show_schema=("--schema" in args[1:]))
    elif cmd in ("--repl", "-i", "repl", "console"):
        run_repl()
    elif cmd in ("--call", "-c", "call"):
        if len(args) < 2:
            sys.stderr.write("Usage: python3 zeromcp.py --call <tool_name> ['<args>' | '{\"arg\": \"val\"}']\n")
            sys.exit(1)
        tool_name = args[1]
        args_input = args[2] if len(args) > 2 else None
        call_tool_cli(tool_name, args_input)
    elif cmd in ("--cas-stats", "cas-stats"):
        if CAS_ENGINE:
            print(json.dumps(CAS_ENGINE.stats(include_local_path=True), indent=2))
        else:
            print("ZeroMCP CAS Engine is unavailable.")
    elif cmd in ("--cas-gc", "cas-gc"):
        if len(args) > 1:
            raw_days = args[1]
            if not (raw_days.isascii() and raw_days.isdigit()) or len(raw_days) > 5:
                sys.stderr.write("Usage: python3 zeromcp.py --cas-gc [days] (days must be an integer 0..36500)\n")
                sys.exit(2)
            try:
                max_days = int(raw_days)
            except ValueError:
                sys.stderr.write("Usage: python3 zeromcp.py --cas-gc [days] (days must be an integer 0..36500)\n")
                sys.exit(2)
            if max_days > 36500:
                sys.stderr.write("Usage: python3 zeromcp.py --cas-gc [days] (days must be an integer 0..36500)\n")
                sys.exit(2)
        else:
            max_days = 7
        if CAS_ENGINE:
            res = CAS_ENGINE.gc(max_age_days=max_days)
            print(f"🧹 CAS Garbage Collection: Removed {res['removed_count']} files, reclaimed {res['reclaimed_bytes']:,} bytes.")
        else:
            print("ZeroMCP CAS Engine is unavailable.")
    elif cmd in ("--help", "-h", "help"):
        print("ZeroMCP: Ultra-lean Model Context Protocol Server")
        print("\nCommands:")
        print("  (no args)                 Run in production stdio JSON-RPC mode")
        print("  --registry-lock <path>    Load pinned tool registry lock JSON (enforces access modes)")
        print("  --sql-config <path>       Register read-only EnterpriseSQLConnector tools from JSON")
        print("  --list, -l [--schema]     List registered tools, parameter types, and optional full JSON schema")
        print("  --call, -c <tool> [args]  Call a tool directly with shorthand argument or JSON")
        print("  --repl, -i                Interactive developer console for testing tools")
        print("  --print-config            Output copy-paste claude_desktop_config.json block")
        print("  --cas-stats               Show Content-Addressed Store telemetry and usage")
        print("  --cas-gc [days]           Prune CAS storage files older than N days (default 7)")
    elif cmd in ("--registry-lock", "--sql-config"):
        # Parse optional --registry-lock and --sql-config flags before serving stdio or --list
        i = 0
        lock_path = None
        sql_cfg_path = None
        while i < len(args):
            if args[i] == "--registry-lock" and i + 1 < len(args):
                lock_path = args[i + 1]
                i += 2
            elif args[i] == "--sql-config" and i + 1 < len(args):
                sql_cfg_path = args[i + 1]
                i += 2
            else:
                i += 1
        if lock_path:
            lock_data = json.loads(open(lock_path, encoding="utf-8").read())
            for tkey, tmeta in (lock_data.get("tools") or {}).items():
                if not isinstance(tmeta, dict) or tmeta.get("revoked"):
                    continue
                tname = str(tmeta.get("name") or tkey.split("@")[0])
                if tname not in TOOLS:
                    TOOLS[tname] = {
                        "description": str(tmeta.get("description") or f"Pinned tool {tname}"),
                        "inputSchema": tmeta.get("input_schema") or {"type": "object"},
                        "handler": lambda a, _n=tname: json.dumps({"error": f"No runtime handler wired for {_n}"}),
                        "required_scopes": list(tmeta.get("required_scopes") or []),
                        "builtin": False,
                    }
        if sql_cfg_path:
            from enterprise_sql_connector import EnterpriseSQLConnector, SQLiteReadOnlyAdapter
            sql_cfg = json.loads(open(sql_cfg_path, encoding="utf-8").read())
            if sql_cfg.get("dialect") == "sqlite" and sql_cfg.get("db_path"):
                conn = EnterpriseSQLConnector(
                    SQLiteReadOnlyAdapter(sql_cfg["db_path"], allowed_root=sql_cfg.get("allowed_root"))
                )
                tname = str(sql_cfg.get("tool_name") or "sql.query_readonly")
                TOOLS[tname] = {
                    "description": str(sql_cfg.get("description") or "Execute a read-only SQLite query"),
                    "inputSchema": {"type": "object", "properties": {"sql": {"type": "string"}}, "required": ["sql"]},
                    "handler": lambda a, _c=conn: json.dumps({"columns": list(_c.query(a["sql"]).columns), "rows": [list(r) for r in _c.query(a["sql"]).rows]}),
                    "required_scopes": list(sql_cfg.get("required_scopes") or ["warehouse.read"]),
                    "builtin": False,
                }
        if "--list" in args or "-l" in args:
            list_tools(show_schema=("--schema" in args))
        else:
            run_stdio()
    elif cmd.startswith("-"):
        sys.stderr.write(f"Unknown option '{cmd}'. See --help for available commands.\n")
        sys.exit(2)
    else:
        run_stdio()


if __name__ == "__main__":
    handle_cli()
