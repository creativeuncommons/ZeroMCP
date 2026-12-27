"""
ZeroMCP Python SDK
==================
Zero-dependency Model Context Protocol (MCP) server/client, JSON-RPC 2.0 dispatch,
RFC 8785 JCS canonicalizer, registry pinning, identity policy, and read-only SQL connectors.
"""

from .zeromcp import (
    safe_eval_math,
    register_tool,
    register_cas_tools,
    make_resp,
    validate_schema,
    parse_scope_segments,
    scope_matches,
    check_scope_authorized,
    get_client_scopes,
    handle_single_request,
    run_stdio,
    list_tools,
    call_tool_cli,
    print_claude_config,
)

__version__ = "2.0.0"

__all__ = [
    "safe_eval_math",
    "register_tool",
    "register_cas_tools",
    "make_resp",
    "validate_schema",
    "parse_scope_segments",
    "scope_matches",
    "check_scope_authorized",
    "get_client_scopes",
    "handle_single_request",
    "run_stdio",
    "list_tools",
    "call_tool_cli",
    "print_claude_config",
    "__version__",
]
