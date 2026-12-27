#!/usr/bin/env python3
"""
ZeroMCP v2.0 — Solo/Local Read-Only Git Connector Pack
======================================================
Pure Python standard library implementation for Gate G3:
- `ReadOnlyGitConnector`: Strictly allowlists read-only git subcommands
  (`status`, `log`, `diff`, `show`, `branch`, `rev-parse`).
- Never uses `shell=True`.
- Blocks dangerous git flags & config overrides (`-c`, `--config-env`, `--exec`,
  `--upload-pack`, `--receive-pack`, `--ext-diff`, `--textconv`, `--output`,
  `--git-dir`, `--work-tree`, `--paginate`, `--pager`), `..` path traversal,
  NUL/control chars, and symlinked repo roots escaping `allowed_root`.
- Caps execution timeout and stdout bytes; masks output via `ZeroLeak` when attached.

Zero external dependencies: 100% Python standard library.
"""

from __future__ import annotations

import os
import re
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, List, Optional, Sequence, Tuple

_ALLOWED_GIT_SUBCOMMANDS = frozenset({"status", "log", "diff", "show", "branch", "rev-parse"})
_FORBIDDEN_FLAG_PREFIXES = (
    "-c",
    "--config-env",
    "--exec",
    "--exec-path",
    "--upload-pack",
    "--receive-pack",
    "--ext-diff",
    "--textconv",
    "--output",
    "--git-dir",
    "--work-tree",
    "--paginate",
    "--pager",
    "--no-pager",
    "--super-prefix",
)
_ALLOWED_BRANCH_FLAGS = frozenset({"--list", "--show-current", "-a", "--all", "-r", "--remotes", "-v", "--verbose", "--no-color"})
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


class GitConnectorError(RuntimeError):
    """Raised when a git command violates read-only policy or execution limits."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class GitCommandResult:
    subcommand: str
    stdout: str
    stderr: str
    returncode: int
    truncated: bool = False
    elapsed_ms: float = 0.0
    masked_with_zeroleak: bool = False


class ReadOnlyGitConnector:
    """Hardened local read-only Git connector with zero shell invocation."""

    def __init__(
        self,
        repo_path: str,
        *,
        allowed_root: Optional[str] = None,
        max_output_bytes: int = 512 * 1024,
        timeout_s: float = 10.0,
        masker: Optional[Any] = None,
        trace_id: str = "git-ro",
    ):
        if type(repo_path) is not str or not repo_path or _CONTROL_RE.search(repo_path):
            raise GitConnectorError("GIT_PATH_DENIED", "Invalid repo_path")
        if ".." in Path(repo_path).parts:
            raise GitConnectorError("GIT_PATH_DENIED", "repo_path must not contain '..'")
        if os.path.islink(repo_path):
            raise GitConnectorError("GIT_PATH_DENIED", "Refusing symlinked repository root")
        real_repo = os.path.realpath(repo_path)
        if allowed_root is not None:
            real_root = os.path.realpath(allowed_root)
            if not (real_repo == real_root or real_repo.startswith(real_root + os.sep)):
                raise GitConnectorError("GIT_PATH_DENIED", "repo_path escapes allowed_root")
        self.repo_path = real_repo
        self.max_output_bytes = int(max_output_bytes)
        self.timeout_s = float(timeout_s)
        self.masker = masker
        self.trace_id = trace_id

    def _validate_args(self, subcommand: str, args: Sequence[str]) -> List[str]:
        if type(subcommand) is not str or subcommand not in _ALLOWED_GIT_SUBCOMMANDS:
            raise GitConnectorError("GIT_SUBCOMMAND_DENIED", f"Disallowed git subcommand: {subcommand!r}")
        clean_args: List[str] = []
        for raw in args:
            if type(raw) is not str:
                raise GitConnectorError("GIT_ARG_DENIED", "All git arguments must be strings")
            if _CONTROL_RE.search(raw):
                raise GitConnectorError("GIT_ARG_DENIED", "Control characters forbidden in git arguments")
            if ".." in raw.split("/") or raw == "..":
                # Allow commit ranges like HEAD~1..HEAD only when no slash traversal
                if "/" in raw or raw == ".." or raw.startswith("../") or "/.." in raw:
                    raise GitConnectorError("GIT_ARG_DENIED", f"Path traversal forbidden in git arg: {raw!r}")
            low = raw.lower()
            for pref in _FORBIDDEN_FLAG_PREFIXES:
                if low == pref or low.startswith(pref + "="):
                    raise GitConnectorError("GIT_FLAG_DENIED", f"Forbidden git flag: {raw!r}")
                if pref == "-c" and raw.startswith("-c") and len(raw) > 2:
                    raise GitConnectorError("GIT_FLAG_DENIED", f"Forbidden git -c flag: {raw!r}")
            if subcommand == "branch" and raw.startswith("-"):
                if raw not in _ALLOWED_BRANCH_FLAGS and not raw.startswith("--format="):
                    raise GitConnectorError("GIT_FLAG_DENIED", f"Non-listing git branch flag forbidden: {raw!r}")
            if subcommand == "diff" and raw.startswith("--no-index"):
                raise GitConnectorError("GIT_FLAG_DENIED", "git diff --no-index is forbidden (arbitrary file read)")
            clean_args.append(raw)
        return clean_args

    def run(self, subcommand: str, args: Sequence[str] = ()) -> GitCommandResult:
        clean_args = self._validate_args(subcommand, args)
        t0 = time.perf_counter()
        # Disable global/system config side effects and external diff/textconv drivers
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": "/nonexistent",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_PAGER": "cat",
            "GIT_OPTIONAL_LOCKS": "0",
        }
        cmd = ["git", "--no-pager", "-C", self.repo_path, subcommand]
        if subcommand in ("diff", "show", "log"):
            cmd.append("--no-ext-diff")
            cmd.append("--no-textconv")
        cmd.extend(clean_args)

        proc = None
        try:
            proc = subprocess.Popen(
                cmd,
                shell=False,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            assert proc.stdout is not None and proc.stderr is not None
            out_buf = bytearray()
            truncated = False
            deadline = time.monotonic() + self.timeout_s
            while True:
                rem_t = deadline - time.monotonic()
                if rem_t <= 0:
                    proc.kill()
                    proc.wait(timeout=2)
                    raise GitConnectorError("GIT_TIMEOUT", f"git {subcommand} exceeded {self.timeout_s}s timeout")
                chunk = proc.stdout.read(min(65536, max(1, (self.max_output_bytes - len(out_buf)) + 1)))
                if not chunk:
                    break
                remaining = self.max_output_bytes - len(out_buf)
                if len(chunk) > remaining:
                    out_buf.extend(chunk[:remaining])
                    truncated = True
                    proc.kill()
                    break
                out_buf.extend(chunk)
            err_raw = proc.stderr.read(4096)
            rc = proc.wait(timeout=2)
        except subprocess.TimeoutExpired as exc:
            if proc is not None:
                proc.kill()
            raise GitConnectorError("GIT_TIMEOUT", f"git {subcommand} exceeded {self.timeout_s}s timeout") from exc
        finally:
            if proc is not None:
                for stream in (getattr(proc, "stdout", None), getattr(proc, "stderr", None)):
                    if stream is not None:
                        try:
                            stream.close()
                        except Exception:
                            pass

        raw_out = bytes(out_buf)
        out_text = raw_out.decode("utf-8", errors="replace")
        err_text = err_raw.decode("utf-8", errors="replace")
        masked = False
        if self.masker is not None:
            out_text = self.masker.mask(out_text, self.trace_id).redacted_transport
            err_text = self.masker.mask(err_text, self.trace_id).redacted_transport
            masked = True
        elapsed = (time.perf_counter() - t0) * 1000.0
        return GitCommandResult(
            subcommand=subcommand,
            stdout=out_text,
            stderr=err_text,
            returncode=rc,
            truncated=truncated,
            elapsed_ms=elapsed,
            masked_with_zeroleak=masked,
        )


__all__ = ["GitConnectorError", "GitCommandResult", "ReadOnlyGitConnector"]
