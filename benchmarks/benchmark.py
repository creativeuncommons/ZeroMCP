#!/usr/bin/env python3
"""
ZeroMCP Benchmarking Suite
==========================
Reproducible performance, latency, per-target peak memory (RSS), and throughput
benchmarks for runnable ZeroMCP server implementations.

Zero external dependencies (pure Python standard library).
"""

import json
import os
import platform
import shutil
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional

try:
    import resource
except ImportError:  # Windows native Python
    resource = None  # type: ignore[assignment]

BENCHMARK_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(BENCHMARK_DIR)

PY_TARGET = os.path.join(PROJECT_ROOT, "zeromcp-py", "zeromcp.py")
TS_TARGET = os.path.join(PROJECT_ROOT, "zeromcp-ts", "zeromcp.ts")
RS_TARGET = os.path.join(PROJECT_ROOT, "zeromcp-rs", "target", "release", "zeromcp")


def _extract_child_rss_mb(rusage: Any) -> Optional[float]:
    if rusage is None:
        return None
    factor = 1024 * 1024 if sys.platform == "darwin" else 1024
    return float(rusage.ru_maxrss) / float(factor)


def run_benchmark(cmd: List[str], label: str, iterations: int = 1000) -> Optional[Dict[str, Any]]:
    t_start_process = time.perf_counter()
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    except Exception as exc:
        sys.stderr.write(f"[ZeroMCP-Bench] Failed to launch {label}: {exc}\n")
        return None

    try:
        init_req = json.dumps({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "bench-runner", "version": "1.0.0"},
            },
        }) + "\n"
        proc.stdin.write(init_req)
        proc.stdin.flush()
        init_line = proc.stdout.readline()
        t_handshake_ms = (time.perf_counter() - t_start_process) * 1000.0

        if not init_line:
            raise RuntimeError("Empty EOF on initialize handshake")
        init_obj = json.loads(init_line)
        if init_obj.get("id") != 1 or "error" in init_obj or "result" not in init_obj:
            raise RuntimeError(f"Invalid initialize response: {init_obj}")

        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        proc.stdin.flush()

        call_latencies_us: List[float] = []
        t_start_calls = time.perf_counter()
        for i in range(iterations):
            expected_id = i + 2
            call_req = json.dumps({
                "jsonrpc": "2.0",
                "id": expected_id,
                "method": "tools/call",
                "params": {
                    "name": "eval_math",
                    "arguments": {"expression": "100 + (25 * 4) / 2"},
                },
            }) + "\n"
            c_t0 = time.perf_counter()
            proc.stdin.write(call_req)
            proc.stdin.flush()
            line = proc.stdout.readline()
            c_t1 = time.perf_counter()

            if not line:
                raise RuntimeError(f"Unexpected EOF at iteration {i}")
            resp = json.loads(line)
            if resp.get("id") != expected_id or "error" in resp:
                raise RuntimeError(f"RPC failure at iteration {i}: {resp}")
            res = resp.get("result") or {}
            if res.get("isError") is not False:
                raise RuntimeError(f"Tool execution error at iteration {i}: {resp}")
            content = res.get("content") or []
            actual_val = content[0].get("text") if content and isinstance(content[0], dict) else None
            if str(actual_val) != "150":
                raise RuntimeError(f"Incorrect eval_math answer at iteration {i}: expected '150', got {actual_val!r}")

            call_latencies_us.append((c_t1 - c_t0) * 1_000_000.0)

        t_end_calls = time.perf_counter()
        total_calls_sec = t_end_calls - t_start_calls
        calls_per_sec = iterations / total_calls_sec if total_calls_sec > 0 else 0.0

        proc.stdin.close()
        rss_mb: Optional[float] = None
        if hasattr(os, "wait4") and resource is not None:
            _, status, rusage = os.wait4(proc.pid, 0)
            proc.returncode = os.waitstatus_to_exitcode(status)
            rss_mb = _extract_child_rss_mb(rusage)
        else:
            proc.wait()

        if proc.returncode != 0:
            raise RuntimeError(f"Target exited with code {proc.returncode}")

        call_latencies_us.sort()
        p50 = call_latencies_us[int(len(call_latencies_us) * 0.50)]
        p95 = call_latencies_us[min(len(call_latencies_us) - 1, int(len(call_latencies_us) * 0.95))]
        p99 = call_latencies_us[min(len(call_latencies_us) - 1, int(len(call_latencies_us) * 0.99))]
        mean_lat = sum(call_latencies_us) / len(call_latencies_us)

        return {
            "label": label,
            "handshake_ms": t_handshake_ms,
            "mean_latency_us": mean_lat,
            "p50_us": p50,
            "p95_us": p95,
            "p99_us": p99,
            "throughput_ops_sec": calls_per_sec,
            "rss_mb": rss_mb,
            "deps": 0,
            "iterations": iterations,
        }
    except Exception as exc:
        sys.stderr.write(f"[ZeroMCP-Bench] Target {label!r} verification failed: {exc}\n")
        try:
            proc.kill()
            proc.wait(timeout=2.0)
        except Exception:
            pass
        return None


def main() -> None:
    iterations = 1000
    if len(sys.argv) > 1:
        try:
            iterations = int(sys.argv[1])
        except ValueError:
            sys.stderr.write(f"Usage: python3 benchmarks/benchmark.py [iterations>=1] (got {sys.argv[1]!r})\n")
            sys.exit(2)
        if iterations < 1:
            sys.stderr.write("Usage: python3 benchmarks/benchmark.py [iterations>=1] (iterations must be >= 1)\n")
            sys.exit(2)

    print("=" * 72)
    print("⚡ ZeroMCP Micro-Benchmark Suite (Isolated Per-Process Peak RSS)")
    print(f"Host: {platform.system()} {platform.machine()} | Python {platform.python_version()}")
    print(f"Iterations per target: {iterations:,} verified eval_math tool calls")
    print("=" * 72)

    results: List[Dict[str, Any]] = []
    failed = False

    if os.path.exists(PY_TARGET):
        print("⏱️  Benchmarking ZeroMCP Python (zeromcp.py)...")
        res_py = run_benchmark([sys.executable, PY_TARGET], "ZeroMCP Python (Pure Stdlib)", iterations)
        if res_py:
            results.append(res_py)
        else:
            failed = True

    node_bin = None
    for candidate in ("node", "/opt/homebrew/bin/node", "/usr/local/bin/node"):
        resolved = shutil.which(candidate) if "/" not in candidate else (candidate if os.path.exists(candidate) else None)
        if resolved:
            try:
                v_check = subprocess.run([resolved, "-v"], capture_output=True, text=True, timeout=2)
                if v_check.returncode == 0:
                    node_bin = resolved
                    break
            except Exception:
                pass

    if node_bin and os.path.exists(TS_TARGET):
        print("⏱️  Benchmarking ZeroMCP TypeScript (zeromcp.ts)...")
        res_ts = run_benchmark([node_bin, "--experimental-strip-types", TS_TARGET], "ZeroMCP TypeScript (Zero node_modules)", iterations)
        if res_ts:
            results.append(res_ts)
        else:
            failed = True

    if os.path.exists(RS_TARGET):
        print("⏱️  Benchmarking ZeroMCP Rust Native (zeromcp)...")
        res_rs = run_benchmark([RS_TARGET], "ZeroMCP Rust Native", iterations)
        if res_rs:
            results.append(res_rs)
        else:
            failed = True

    print("\n" + "=" * 72)
    print("📊 MEASURED BENCHMARK RESULTS MATRIX")
    print("=" * 72)
    print(f"{'Implementation':<36} | {'Deps':<5} | {'Handshake':<12} | {'Mean Latency':<12} | {'Throughput':<16} | {'Peak RSS':<8}")
    print("-" * 105)

    for r in results:
        rss_str = f"{r['rss_mb']:>6.1f} MB" if r["rss_mb"] is not None else "    N/A "
        print(
            f"{r['label']:<36} | {r['deps']:<5} | {r['handshake_ms']:>7.2f} ms  | "
            f"{r['mean_latency_us']:>8.1f} µs   | {r['throughput_ops_sec']:>10,.0f} ops/s  | {rss_str}"
        )
    print("=" * 105)

    print("\n📋 Markdown Table (Measured Locally):\n")
    print("| Implementation | 3rd-Party Deps | Handshake Latency (Cold) | Per-Call Latency (Mean) | Throughput (Single-Core) | Peak RSS |")
    print("| :--- | :---: | :---: | :---: | :---: | :---: |")
    for r in results:
        rss_md = f"{r['rss_mb']:.1f} MB" if r["rss_mb"] is not None else "N/A"
        print(
            f"| **{r['label']}** | **0** | **{r['handshake_ms']:.1f} ms** | **{r['mean_latency_us']:.1f} µs** | "
            f"**{r['throughput_ops_sec']:,.0f} calls/sec** | **{rss_md}** |"
        )
    print("\n")

    if failed or not results:
        sys.exit(1)


if __name__ == "__main__":
    main()
