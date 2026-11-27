#!/usr/bin/env python3
"""
Command Output Distiller: Pure standard library terminal filter.

Filters verbose command outputs (pytest, cargo, git, compiler errors) using bounded
streaming ingestion so oversized subprocess/pipe streams cannot exhaust memory.
"""

from collections import deque
import argparse
import os
import re
import shlex
import subprocess
import sys
from typing import Any, Dict, List, Optional, Tuple

ANSI_ESCAPE_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
MAX_STREAM_BYTES = 2 * 1024 * 1024
MAX_LINE_BYTES = 8192
_HEAD_KEEP = 120
_TAIL_KEEP = 160
_DIAG_KEEP = 240


def strip_ansi(text: str) -> str:
    """Removes terminal ANSI color and formatting escape codes."""
    return ANSI_ESCAPE_RE.sub("", text)


def _read_stream_bounded(stream: Any, max_bytes: int = MAX_STREAM_BYTES) -> Tuple[str, bool]:
    """
    Drains a text or binary pipe incrementally under strict memory bounds.
    Always drains to EOF without holding the full stream in RAM or discarding
    bytes past newlines during oversized-line draining.
    """
    head: List[str] = []
    diag: List[Tuple[int, str]] = []
    tail: deque = deque(maxlen=_TAIL_KEEP)
    total_bytes = 0
    retained_bytes = 0
    truncated = False
    post_head_count = 0
    line_idx = 0

    def _next_line():
        return stream.readline(MAX_LINE_BYTES)

    while True:
        chunk = _next_line()
        if not chunk:
            break
        if isinstance(chunk, (bytes, bytearray)):
            raw_len = len(chunk)
            line_str = bytes(chunk).decode("utf-8", errors="replace")
            if raw_len >= MAX_LINE_BYTES and not chunk.endswith(b"\n"):
                truncated = True
                while True:
                    discard = stream.readline(MAX_LINE_BYTES)
                    total_bytes += len(discard) if discard else 0
                    if not discard or discard.endswith(b"\n"):
                        break
                line_str = line_str.rstrip("\r\n") + " ...[line truncated]\n"
        else:
            raw_len = len(chunk.encode("utf-8", errors="replace"))
            line_str = chunk
            if len(chunk) >= MAX_LINE_BYTES and not chunk.endswith("\n"):
                truncated = True
                while True:
                    discard = stream.readline(MAX_LINE_BYTES)
                    total_bytes += len(discard.encode("utf-8", errors="replace")) if discard else 0
                    if not discard or discard.endswith("\n"):
                        break
                line_str = line_str.rstrip("\r\n") + " ...[line truncated]\n"

        total_bytes += raw_len
        line_clean = line_str.rstrip("\r\n")
        line_bytes = len(line_clean.encode("utf-8", errors="replace"))
        cur_idx = line_idx
        line_idx += 1

        if total_bytes <= max_bytes and retained_bytes + line_bytes <= max_bytes and len(head) < _HEAD_KEEP:
            head.append(line_clean)
            retained_bytes += line_bytes
        else:
            post_head_count += 1
            if total_bytes > max_bytes or retained_bytes + line_bytes > max_bytes:
                truncated = True
            is_diag = any(
                k in line_clean.lower()
                for k in ("error", "fail", "panic", "exception", "fatal", "test result:", "passed", "failed")
            )
            if is_diag and len(diag) < _DIAG_KEEP:
                diag_line = line_clean if len(line_clean) <= 512 else line_clean[:512]
                diag.append((cur_idx, diag_line))
                retained_bytes += len(diag_line.encode("utf-8", errors="replace"))
            tail.append((cur_idx, line_clean if len(line_clean) <= 512 else line_clean[:512]))

    omitted_middle = max(0, post_head_count - len(tail))
    if omitted_middle == 0 and not truncated:
        all_lines = list(head) + [ln for _, ln in tail]
        return "\n".join(all_lines), False

    tail_start_idx = tail[0][0] if tail else line_idx
    mid_diag = [ln for d_idx, ln in diag if d_idx < tail_start_idx]
    parts: List[str] = list(head)
    parts.append(f"... [{omitted_middle} excess lines bounded during streaming ingest] ...")
    seen_mid = set()
    for ln in mid_diag:
        if ln not in seen_mid:
            seen_mid.add(ln)
            parts.append(ln)
    for _, ln in tail:
        parts.append(ln)
    return "\n".join(parts), True


def distill_pytest(raw: str) -> str:
    """Distills pytest output, isolating failures, errors, and test summary."""
    clean = strip_ansi(raw)
    lines = clean.splitlines()

    distilled_lines: List[str] = []
    capture_failure = False
    summary_lines: List[str] = []

    for line in lines:
        stripped = line.strip()
        if re.search(r"(=+\s*(?:FAILURES|ERRORS|short test summary info)\s*=+)", line):
            capture_failure = True
            distilled_lines.append(line)
            continue
        if re.search(r"(=+.*(?:passed|failed|error|skipped).*=+)", line) or line.startswith("FAILED "):
            summary_lines.append(line)
            continue

        if capture_failure:
            if stripped.startswith("-----") or stripped.startswith("====="):
                distilled_lines.append(line)
            elif "E   " in line or line.startswith("FAILED ") or "AssertionError" in line:
                distilled_lines.append(line)
            elif line.startswith(">   "):
                distilled_lines.append(line)
            elif line.startswith("    ") and any(k in line for k in ("def test_", "assert ", "raise ")):
                distilled_lines.append(line)

    if not distilled_lines and not summary_lines:
        if "OK" in clean or "passed" in clean:
            for line in lines:
                if "passed" in line or "OK" in line or "failed" in line:
                    summary_lines.append(line.strip())
            return "\n".join(summary_lines) if summary_lines else "pytest: All tests passed."
        return clean[:2000]

    out = []
    if distilled_lines:
        out.append("--- Pytest Failures ---")
        out.extend(distilled_lines)
    if summary_lines:
        out.append("--- Test Summary ---")
        out.extend(summary_lines)
    return "\n".join(out)


def distill_cargo_test(raw: str, returncode: Optional[int] = None) -> str:
    """Distills cargo test output without inventing a pass when compilation fails or summary is absent."""
    clean = strip_ansi(raw)
    lines = clean.splitlines()

    failures_section = False
    distilled_failures: List[str] = []
    summary_lines: List[str] = []
    compiler_capture = False

    for line in lines:
        if line.startswith("   Compiling ") or line.startswith("    Finished ") or line.startswith("     Running "):
            compiler_capture = False
            continue
        if re.search(r"^test [^\s]+ \.\.\. ok$", line):
            continue

        if line.startswith("error[") or line.startswith("error:") or "could not compile" in line:
            compiler_capture = True
            distilled_failures.append(line)
            continue

        if compiler_capture:
            distilled_failures.append(line)
            continue

        if "failures:" in line:
            failures_section = True
            distilled_failures.append(line)
            continue

        if line.startswith("test result:"):
            failures_section = False
            summary_lines.append(line)
            continue

        if failures_section:
            distilled_failures.append(line)
        elif "FAILED" in line or "panicked at" in line:
            distilled_failures.append(line)

    saw_affirmative_pass = any(re.match(r"^test result:\s*ok\.", l.strip()) for l in summary_lines)

    if not distilled_failures:
        if returncode is not None and returncode != 0:
            parts = [f"cargo test: Failed (exit code {returncode})."]
            if summary_lines:
                parts.extend(["--- Partial Target Summaries ---", *summary_lines])
            tail = [l for l in lines[-15:] if l.strip() and l not in summary_lines]
            if tail:
                parts.extend(["--- Failure Context ---", *tail])
            return "\n".join(parts)
        if summary_lines and (saw_affirmative_pass or returncode == 0):
            return "\n".join(summary_lines)
        return "cargo test: Outcome unknown (no test result summary found in output)."

    out = ["--- Cargo Test Failures ---", *distilled_failures]
    if summary_lines:
        out.extend(["--- Result ---", *summary_lines])
    elif returncode is not None and returncode != 0:
        out.append(f"--- Exit Status: {returncode} ---")
    return "\n".join(out)


def distill_cargo_build(raw: str) -> str:
    """Distills cargo build / check output, highlighting errors and suppressing noise."""
    clean = strip_ansi(raw)
    lines = clean.splitlines()

    errors_and_warnings: List[str] = []
    capture = False

    for line in lines:
        if line.startswith("error[") or line.startswith("error:"):
            capture = True
            errors_and_warnings.append(line)
            continue
        if line.startswith("warning[") or line.startswith("warning:"):
            errors_and_warnings.append(line)
            capture = False
            continue

        if capture:
            if line.startswith("   Compiling ") or line.startswith("    Checking "):
                capture = False
            else:
                errors_and_warnings.append(line)

    if not errors_and_warnings:
        last_lines = [l for l in lines[-5:] if l.strip()]
        return "\n".join(last_lines) if last_lines else "cargo build: Completed successfully."

    return "\n".join(errors_and_warnings)


def distill_git_status(raw: str) -> str:
    """Distills verbose git status into a compact format."""
    clean = strip_ansi(raw)
    lines = clean.splitlines()
    distilled: List[str] = []

    for line in lines:
        stripped = line.strip()
        if stripped.startswith("On branch ") or "Your branch is" in stripped:
            distilled.append(stripped)
        elif stripped.startswith("modified:") or stripped.startswith("new file:") or stripped.startswith("deleted:"):
            distilled.append(f"  {stripped}")
        elif not stripped.startswith("(") and stripped and not stripped.startswith("Changes ") and not stripped.startswith("Untracked "):
            if not stripped.startswith("no changes added to commit"):
                distilled.append(f"  {stripped}")

    return "\n".join(distilled) if distilled else "git status: Clean working tree."


def distill_generic(raw: str, max_lines: int = 100) -> str:
    """Generic fallback filter: removes duplicate lines, progress bars, and trims oversized logs."""
    clean = strip_ansi(raw)
    lines = clean.splitlines()

    filtered: List[str] = []
    prev_line = None

    for line in lines:
        if re.search(r"\[[=\->\s]{5,}\]\s*\d+%", line):
            continue
        stripped = line.strip()
        if stripped == prev_line and not stripped:
            continue
        filtered.append(line)
        prev_line = stripped

    if len(filtered) <= max_lines:
        return "\n".join(filtered)

    head = filtered[:25]
    tail = filtered[-35:]
    middle = filtered[25:-35]
    error_highlights = [
        f"  [L{i+26}] {l}" for i, l in enumerate(middle)
        if any(k in l.lower() for k in ("error", "fail", "panic", "exception", "fatal"))
    ][:20]

    out = list(head)
    out.append(f"\n... [{len(middle)} lines truncated; {len(error_highlights)} diagnostic matches found] ...\n")
    if error_highlights:
        out.extend(error_highlights)
        out.append("")
    out.extend(tail)
    return "\n".join(out)


def distill_output(command: str, raw_output: str, returncode: Optional[int] = None) -> Tuple[str, Dict[str, Any]]:
    """
    Auto-detects command type and distills the output string.
    Returns: (distilled_text, telemetry_metrics)
    """
    raw_chars = len(raw_output)
    raw_tokens = raw_chars // 4

    cmd_lower = command.lower()
    if "pytest" in cmd_lower or ("test" in cmd_lower and "python" in cmd_lower):
        distilled = distill_pytest(raw_output)
    elif "cargo test" in cmd_lower:
        distilled = distill_cargo_test(raw_output, returncode=returncode)
    elif "cargo build" in cmd_lower or "cargo check" in cmd_lower:
        distilled = distill_cargo_build(raw_output)
    elif "git status" in cmd_lower:
        distilled = distill_git_status(raw_output)
    else:
        distilled = distill_generic(raw_output)

    dist_chars = len(distilled)
    dist_tokens = dist_chars // 4
    saved_tokens = max(0, raw_tokens - dist_tokens)
    savings_pct = (1.0 - (dist_chars / raw_chars)) * 100.0 if raw_chars > 0 else 0.0

    telemetry = {
        "command": command,
        "raw_chars": raw_chars,
        "distilled_chars": dist_chars,
        "raw_tokens_est": raw_tokens,
        "distilled_tokens_est": dist_tokens,
        "saved_tokens_est": saved_tokens,
        "savings_percent": round(savings_pct, 1),
    }

    return distilled, telemetry


def run_distilled(cmd_args: List[str]) -> Tuple[int, str, Dict[str, Any]]:
    """Runs a subprocess command with bounded streaming capture and distills output."""
    cmd_str = " ".join(cmd_args)
    try:
        proc = subprocess.Popen(cmd_args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    except OSError as exc:
        return 127, f"Failed to launch command '{cmd_str}': {exc}", {
            "command": cmd_str,
            "raw_chars": 0,
            "distilled_chars": 0,
            "raw_tokens_est": 0,
            "distilled_tokens_est": 0,
            "saved_tokens_est": 0,
            "savings_percent": 0.0,
        }
    bounded_text, _ = _read_stream_bounded(proc.stdout)
    rc = proc.wait()
    distilled, telemetry = distill_output(cmd_str, bounded_text, returncode=rc)
    return rc, distilled, telemetry


def main():
    parser = argparse.ArgumentParser(description="Command Output Distiller (Token-Efficient Output Filter)")
    parser.add_argument("--cmd", type=str, help="Command string to execute and distill (e.g. 'pytest' or 'cargo test')")
    parser.add_argument(
        "--type",
        type=str,
        default="auto",
        choices=["auto", "pytest", "cargo_test", "cargo_build", "git_status", "generic"],
        help="Output format type if piping stdin",
    )
    parser.add_argument("--telemetry", action="store_true", help="Print token savings telemetry header")

    args, _ = parser.parse_known_args()

    if args.cmd:
        cmd_parts = shlex.split(args.cmd)
        code, distilled, telem = run_distilled(cmd_parts)
        if args.telemetry:
            sys.stderr.write(
                f"📊 [Distiller: Saved {telem['savings_percent']}% tokens ({telem['raw_chars']} -> {telem['distilled_chars']} chars)]\n"
            )
        print(distilled)
        sys.exit(code)
    else:
        stream = getattr(sys.stdin, "buffer", sys.stdin)
        raw_input, _ = _read_stream_bounded(stream)
        cmd_type = args.type
        if cmd_type == "pytest":
            distilled = distill_pytest(raw_input)
        elif cmd_type == "cargo_test":
            distilled = distill_cargo_test(raw_input)
        elif cmd_type == "cargo_build":
            distilled = distill_cargo_build(raw_input)
        elif cmd_type == "git_status":
            distilled = distill_git_status(raw_input)
        else:
            distilled, _ = distill_output("generic", raw_input)

        raw_chars = len(raw_input)
        dist_chars = len(distilled)
        pct = (1.0 - (dist_chars / raw_chars)) * 100.0 if raw_chars > 0 else 0.0
        if args.telemetry:
            sys.stderr.write(
                f"📊 [Distiller: Saved {round(pct, 1)}% tokens ({raw_chars} -> {dist_chars} chars)]\n"
            )
        print(distilled)


if __name__ == "__main__":
    main()
