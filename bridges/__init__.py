"""ZeroMCP Tri-Model Consensus Bridges."""
from .claude_cli_bridge import query_claude
from .codex_cli_bridge import query_codex

__all__ = ["query_claude", "query_codex"]
