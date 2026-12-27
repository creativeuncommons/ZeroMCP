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
import signal
import subprocess
import threading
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
    "--recurse-submodules",
    "--submodule",
    "--alternate-refs",
)
_ALLOWED_BRANCH_FLAGS = frozenset({"--list", "--show-current", "-a", "--all", "-r", "--remotes", "-v", "--verbose", "--no-color"})
_FORBIDDEN_BRANCH_FLAGS = frozenset({
    "-d", "-D", "-m", "-M", "-c", "-C", "-f", "--delete", "--move", "--copy",
    "--force", "--set-upstream-to", "--unset-upstream", "--edit-description",
    "--create-reflog", "--track", "--no-track",
})
_UNTRUSTED_CONFIG_KEYS = (
    "core.fsmonitor",
    "core.sshcommand",
    "core.editor",
    "core.pager",
    "core.askpass",
    "core.hookspath",
    "core.alternaterefscommand",
    "credential.helper",
    "gpg.program",
    "gpg.openpgp.program",
    "gpg.ssh.program",
    "gpg.x509.program",
    "diff.external",
    "protocol.ext.allow",
)
_UNTRUSTED_CONFIG_RE = re.compile(
    r"^(?:diff\..*\.(?:textconv|command)|filter\..*\.(?:clean|smudge|process)|alias\..+|include\.path|includeif\..*\.path)$",
    re.I,
)
_SAFE_GIT_CONFIG_OVERRIDES = (
    "-c", "core.fsmonitor=false",
    "-c", "core.hooksPath=/dev/null",
    "-c", "core.sshCommand=false",
    "-c", "core.pager=cat",
    "-c", "gpg.program=false",
    "-c", "diff.external=false",
    "-c", "protocol.ext.allow=never",
)
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")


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
        max_stderr_bytes: int = 16 * 1024,
        timeout_s: float = 10.0,
        allow_trusted_config: bool = False,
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
        real_root = os.path.realpath(allowed_root) if allowed_root is not None else real_repo
        if allowed_root is not None and not (real_repo == real_root or real_repo.startswith(real_root + os.sep)):
            raise GitConnectorError("GIT_PATH_DENIED", "repo_path escapes allowed_root")
        self.repo_path = real_repo
        self.allowed_root = real_root
        self.max_output_bytes = int(max_output_bytes)
        self.max_stderr_bytes = int(max_stderr_bytes)
        self.timeout_s = float(timeout_s)
        self.allow_trusted_config = bool(allow_trusted_config)
        self.masker = masker
        self.trace_id = trace_id
        self._verify_repo_boundaries()

    def _base_env(self) -> dict:
        ceiling = os.path.dirname(self.allowed_root) or self.allowed_root
        return {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": "/nonexistent",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CEILING_DIRECTORIES": ceiling,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_PAGER": "cat",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_ALLOW_PROTOCOL": "",
        }

    @staticmethod
    def _kill_process_group(proc: Any) -> None:
        try:
            pgid = os.getpgid(proc.pid)
            os.killpg(pgid, signal.SIGKILL)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    def _run_bounded(self, cmd: Sequence[str], subcommand: str) -> Tuple[bytes, bytes, int, bool]:
        proc = None
        out_buf = bytearray()
        err_buf = bytearray()
        truncated = False
        stop_event = threading.Event()
        try:
            proc = subprocess.Popen(
                list(cmd),
                shell=False,
                env=self._base_env(),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            assert proc.stdout is not None and proc.stderr is not None

            def _drain(stream: Any, buf: bytearray, cap: int, is_stdout: bool) -> None:
                nonlocal truncated
                while not stop_event.is_set():
                    chunk = stream.read1(min(65536, 16384)) if hasattr(stream, "read1") else stream.read(4096)
                    if not chunk:
                        break
                    rem = cap - len(buf)
                    if rem <= 0:
                        if is_stdout:
                            truncated = True
                            stop_event.set()
                            self._kill_process_group(proc)
                            break
                        # Continue draining excess stderr into discard sink to prevent pipe deadlock
                        continue
                    if len(chunk) > rem:
                        buf.extend(chunk[:rem])
                        if is_stdout:
                            truncated = True
                            stop_event.set()
                            self._kill_process_group(proc)
                            break
                        continue
                    buf.extend(chunk)

            t_out = threading.Thread(target=_drain, args=(proc.stdout, out_buf, self.max_output_bytes, True), daemon=True)
            t_err = threading.Thread(target=_drain, args=(proc.stderr, err_buf, self.max_stderr_bytes, False), daemon=True)
            t_out.start()
            t_err.start()
            deadline = time.monotonic() + self.timeout_s
            while True:
                if proc.poll() is not None:
                    break
                if time.monotonic() >= deadline:
                    stop_event.set()
                    self._kill_process_group(proc)
                    try:
                        proc.wait(timeout=2)
                    except Exception:
                        pass
                    t_out.join(timeout=1.0)
                    t_err.join(timeout=1.0)
                    raise GitConnectorError("GIT_TIMEOUT", f"git {subcommand} exceeded {self.timeout_s}s timeout")
                time.sleep(0.01)
            rc = proc.wait(timeout=2)
            t_out.join(timeout=2.0)
            t_err.join(timeout=2.0)
            return bytes(out_buf), bytes(err_buf), rc, truncated
        finally:
            stop_event.set()
            if proc is not None:
                if proc.poll() is None:
                    self._kill_process_group(proc)
                    try:
                        proc.wait(timeout=1)
                    except Exception:
                        pass
                # Avoid blocking forever on close() if a stubborn daemon thread still holds stream lock
                for stream, thread in (
                    (getattr(proc, "stdout", None), locals().get("t_out")),
                    (getattr(proc, "stderr", None), locals().get("t_err")),
                ):
                    if stream is not None:
                        try:
                            if thread is None or not thread.is_alive():
                                stream.close()
                            else:
                                os.close(stream.fileno())
                        except Exception:
                            pass

    def _verify_repo_boundaries(self) -> None:
        # Ensure repo_path, git-dir, and git-common-dir all resolve inside allowed_root
        cmd_top = [
            "git", "--no-pager", *_SAFE_GIT_CONFIG_OVERRIDES, "-C", self.repo_path,
            "rev-parse", "--show-toplevel", "--git-dir", "--git-common-dir",
        ]
        out_b, _err_b, rc, tr = self._run_bounded(cmd_top, "rev-parse")
        if rc != 0 or tr:
            raise GitConnectorError("GIT_PATH_DENIED", "Target path is not a valid git repository within allowed_root")
        lines = [ln.strip() for ln in out_b.decode("utf-8", errors="replace").splitlines() if ln.strip()]
        if len(lines) < 3:
            raise GitConnectorError("GIT_PATH_DENIED", "Could not verify git toplevel/git-dir/git-common-dir")
        real_top = os.path.realpath(lines[0])
        git_dir_raw = lines[1] if os.path.isabs(lines[1]) else os.path.join(self.repo_path, lines[1])
        real_git_dir = os.path.realpath(git_dir_raw)
        common_raw = lines[2] if os.path.isabs(lines[2]) else os.path.join(self.repo_path, lines[2])
        real_common_dir = os.path.realpath(common_raw)
        for label, p in (("show-toplevel", real_top), ("git-dir", real_git_dir), ("git-common-dir", real_common_dir)):
            if not (p == self.allowed_root or p.startswith(self.allowed_root + os.sep)):
                raise GitConnectorError("GIT_PATH_DENIED", f"Repository {label} escapes allowed_root")
        if not self.allow_trusted_config:
            self._audit_repo_config()

    def _audit_repo_config(self) -> None:
        # Use NUL-delimited `-z` output so `[filter "a=b"] clean=cmd` cannot confuse key parsing
        cmd_cfg = ["git", "--no-pager", *_SAFE_GIT_CONFIG_OVERRIDES, "-C", self.repo_path, "config", "--list", "-z", "--show-origin"]
        out_b, _err_b, rc, tr = self._run_bounded(cmd_cfg, "config")
        if rc != 0 or tr:
            raise GitConnectorError("GIT_UNTRUSTED_CONFIG", "Failed or truncated git config audit (fail-closed)")
        # With `-z --show-origin`, git emits alternating NUL-terminated records: origin\0key\nvalue\0
        recs = out_b.split(b"\x00")
        idx = 0
        while idx + 1 < len(recs):
            origin = recs[idx].decode("utf-8", errors="replace")
            kv_raw = recs[idx + 1].decode("utf-8", errors="replace")
            idx += 2
            if not kv_raw:
                continue
            if origin.startswith("command line"):
                continue
            if "\n" in kv_raw:
                key, val = kv_raw.split("\n", 1)
            else:
                key, val = kv_raw, ""
            klow = key.strip().lower()
            if klow in _UNTRUSTED_CONFIG_KEYS or _UNTRUSTED_CONFIG_RE.match(klow):
                raise GitConnectorError("GIT_UNTRUSTED_CONFIG", f"Executable or include git config key refused: {klow}")
            if klow == "core.worktree":
                wt_raw = val.strip()
                wt_abs = wt_raw if os.path.isabs(wt_raw) else os.path.join(self.repo_path, wt_raw)
                wt_real = os.path.realpath(wt_abs)
                if not (wt_real == self.allowed_root or wt_real.startswith(self.allowed_root + os.sep)):
                    raise GitConnectorError("GIT_UNTRUSTED_CONFIG", "core.worktree escapes allowed_root")

    def _validate_path_operand(self, raw: str) -> None:
        if raw.startswith("/") or raw.startswith("\\") or _WINDOWS_DRIVE_RE.match(raw):
            raise GitConnectorError("GIT_PATH_DENIED", f"Absolute path operand forbidden: {raw!r}")
        if raw.startswith(":(") or raw.startswith(":/") or raw.startswith(":!"):
            raise GitConnectorError("GIT_PATH_DENIED", f"Magic pathspec forbidden: {raw!r}")
        if ".." in raw.split("/") or raw == ".." or raw.startswith("../") or "/.." in raw:
            raise GitConnectorError("GIT_ARG_DENIED", f"Path traversal forbidden in git arg: {raw!r}")
        candidate = os.path.realpath(os.path.join(self.repo_path, raw))
        if not (candidate == self.repo_path or candidate.startswith(self.repo_path + os.sep)):
            raise GitConnectorError("GIT_PATH_DENIED", f"Path operand escapes repo_path: {raw!r}")

    def _validate_args(self, subcommand: str, args: Sequence[str]) -> List[str]:
        if type(subcommand) is not str or subcommand not in _ALLOWED_GIT_SUBCOMMANDS:
            raise GitConnectorError("GIT_SUBCOMMAND_DENIED", f"Disallowed git subcommand: {subcommand!r}")
        clean_args: List[str] = []
        after_ddash = False
        for raw in args:
            if type(raw) is not str:
                raise GitConnectorError("GIT_ARG_DENIED", "All git arguments must be strings")
            if _CONTROL_RE.search(raw):
                raise GitConnectorError("GIT_ARG_DENIED", "Control characters forbidden in git arguments")
            if raw == "--":
                after_ddash = True
                clean_args.append(raw)
                continue
            if after_ddash:
                self._validate_path_operand(raw)
                clean_args.append(raw)
                continue
            if raw.startswith("/") or raw.startswith("\\") or _WINDOWS_DRIVE_RE.match(raw):
                raise GitConnectorError("GIT_PATH_DENIED", f"Absolute path forbidden in git arg: {raw!r}")
            if ".." in raw.split("/") or raw == ".." or raw.startswith("../") or "/.." in raw:
                if "/" in raw or raw == ".." or raw.startswith("../") or "/.." in raw:
                    raise GitConnectorError("GIT_ARG_DENIED", f"Path traversal forbidden in git arg: {raw!r}")
            low = raw.lower()
            for pref in _FORBIDDEN_FLAG_PREFIXES:
                if low == pref or low.startswith(pref + "="):
                    raise GitConnectorError("GIT_FLAG_DENIED", f"Forbidden git flag: {raw!r}")
                if pref == "-c" and raw.startswith("-c") and len(raw) > 2:
                    raise GitConnectorError("GIT_FLAG_DENIED", f"Forbidden git -c flag: {raw!r}")
            if subcommand == "branch":
                if raw in _FORBIDDEN_BRANCH_FLAGS or any(raw.startswith(f + "=") for f in _FORBIDDEN_BRANCH_FLAGS):
                    raise GitConnectorError("GIT_FLAG_DENIED", f"Mutating git branch flag forbidden: {raw!r}")
                if raw.startswith("-") and raw not in _ALLOWED_BRANCH_FLAGS and not raw.startswith("--format="):
                    raise GitConnectorError("GIT_FLAG_DENIED", f"Non-listing git branch flag forbidden: {raw!r}")
            if subcommand == "diff" and raw.startswith("--no-index"):
                raise GitConnectorError("GIT_FLAG_DENIED", "git diff --no-index is forbidden (arbitrary file read)")
            if subcommand == "diff" and not raw.startswith("-"):
                # Reject absolute/parent/outside filesystem paths even without `--`
                if ":" in raw and (raw.split(":", 1)[0].startswith("/") or raw.split(":", 1)[1].startswith("/")):
                    raise GitConnectorError("GIT_PATH_DENIED", f"Absolute rev:path forbidden: {raw!r}")
                if "/" in raw or os.path.lexists(os.path.join(self.repo_path, raw)):
                    # Check if operand looks like a path escaping repo_path
                    if not raw.startswith(("origin/", "refs/")) and (".." not in raw or "/" in raw):
                        cand = os.path.realpath(os.path.join(self.repo_path, raw))
                        if not (cand == self.repo_path or cand.startswith(self.repo_path + os.sep)):
                            raise GitConnectorError("GIT_PATH_DENIED", f"diff operand escapes repo_path: {raw!r}")
            clean_args.append(raw)

        # Force read-only --list mode on `branch` (inspect flags strictly before '--')
        if subcommand == "branch":
            before_dd = clean_args[: clean_args.index("--")] if "--" in clean_args else clean_args
            if "--show-current" in before_dd:
                if clean_args != ["--show-current"]:
                    raise GitConnectorError("GIT_FLAG_DENIED", "--show-current cannot be combined with other branch args")
            elif "--list" not in before_dd:
                clean_args = ["--list", *clean_args]

        return clean_args

    def run(self, subcommand: str, args: Sequence[str] = ()) -> GitCommandResult:
        clean_args = self._validate_args(subcommand, args)
        # Re-audit boundaries and config before EVERY command execution
        self._verify_repo_boundaries()
        t0 = time.perf_counter()
        cmd = ["git", "--no-pager", *_SAFE_GIT_CONFIG_OVERRIDES, "-C", self.repo_path, subcommand]
        if subcommand in ("diff", "show", "log"):
            cmd.append("--no-ext-diff")
            cmd.append("--no-textconv")
        if subcommand in ("status", "diff"):
            cmd.append("--ignore-submodules=all")
        cmd.extend(clean_args)

        raw_out, err_raw, rc, truncated = self._run_bounded(cmd, subcommand)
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
