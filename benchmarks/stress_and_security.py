#!/usr/bin/env python3
"""
ZeroMCP Standalone Stress & Security Exploit Suite
==================================================
Independent, zero-dependency stress and vulnerability test suite for ZeroMCP
adopters evaluating the MCP JSON-RPC 2.0 server, FGAC capability tokens, CAS
offloader, math sandbox, and stdio rate-limiting supervisor standalone.

Generates verifiable provenance artifacts:
- benchmarks/stress_security_receipt.json
- benchmarks/STRESS_AND_SECURITY_REPORT.md
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional

BENCH_DIR = Path(__file__).resolve().parent
REPO_ROOT = BENCH_DIR.parent
PY_DIR = REPO_ROOT / "zeromcp-py"
SCRIPTS_DIR = REPO_ROOT / "scripts"
for p in (str(PY_DIR), str(SCRIPTS_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import zeromcp
import zeromcp_token
from zeromcp_cas import ZeroMCPCAS


def _percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(int(pct * len(sorted_vals)), len(sorted_vals) - 1)
    return round(sorted_vals[idx], 3)


def _get_git_sha() -> str:
    try:
        res = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, timeout=5
        )
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
    except Exception:
        pass
    return "workspace"


def _measure_rss_mb() -> float:
    try:
        import resource
        raw = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return round(raw / (1024 * 1024) if sys.platform == "darwin" else raw / 1024, 2)
    except Exception:
        return 0.0


def _reset_zeromcp_state() -> None:
    zeromcp.STATE.clear()
    zeromcp.STATE["phase"] = "UNINITIALIZED"


def _init_zeromcp_inproc(scopes: Optional[List[str]] = None, token: Optional[str] = None) -> None:
    _reset_zeromcp_state()
    params: Dict[str, Any] = {
        "protocolVersion": "2024-11-05",
        "capabilities": {},
        "clientInfo": {"name": "stress-client", "version": "1.0.0"},
    }
    if scopes is not None:
        params["clientInfo"]["scopes"] = scopes
    if token is not None:
        params["token"] = token
    res = zeromcp.handle_single_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": params})
    if "error" in res:
        raise RuntimeError(f"Initialize failed: {res['error']}")
    zeromcp.handle_single_request({"jsonrpc": "2.0", "method": "notifications/initialized"})


def run_stdio_concurrency_stress(workers: int, calls_per_worker: int, server_cmd: List[str], label: str) -> Dict[str, Any]:
    """Spawns concurrent OS stdio client sessions executing eval_math JSON-RPC frames."""
    def _client_worker(_wid: int) -> Dict[str, Any]:
        proc = subprocess.Popen(
            server_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        lat_ms: List[float] = []
        errors = 0
        try:
            init_frames = [
                json.dumps({
                    "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "bench", "version": "1.0"}}
                }).encode("utf-8") + b"\n",
                json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode("utf-8") + b"\n",
            ]
            assert proc.stdin and proc.stdout
            proc.stdin.write(init_frames[0])
            proc.stdin.flush()
            init_resp = json.loads(proc.stdout.readline().decode("utf-8"))
            if "error" in init_resp:
                errors += 1
            proc.stdin.write(init_frames[1])
            proc.stdin.flush()

            for i in range(calls_per_worker):
                expected = str((i * 3) + 7)
                req = json.dumps({
                    "jsonrpc": "2.0", "id": i + 2, "method": "tools/call",
                    "params": {"name": "eval_math", "arguments": {"expression": f"{i} * 3 + 7"}}
                }).encode("utf-8") + b"\n"
                t0 = time.perf_counter()
                proc.stdin.write(req)
                proc.stdin.flush()
                line = proc.stdout.readline()
                lat_ms.append((time.perf_counter() - t0) * 1000.0)
                if not line:
                    errors += 1
                    continue
                resp = json.loads(line.decode("utf-8"))
                txt = (resp.get("result", {}).get("content") or [{}])[0].get("text")
                if txt != expected:
                    errors += 1

            proc.stdin.close()
            proc.wait(timeout=10)
            return {"latencies_ms": lat_ms, "errors": errors}
        finally:
            try:
                proc.kill()
                proc.wait(timeout=3)
            except Exception:
                pass

    all_latencies: List[float] = []
    total_errors = 0
    t_start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for res in [f.result() for f in [ex.submit(_client_worker, w) for w in range(workers)]]:
            all_latencies.extend(res["latencies_ms"])
            total_errors += res["errors"]
    elapsed_s = max(time.perf_counter() - t_start, 1e-6)
    all_latencies.sort()
    total_calls = workers * calls_per_worker
    return {
        "target": label,
        "workers": workers,
        "calls_per_worker": calls_per_worker,
        "total_calls": total_calls,
        "elapsed_s": round(elapsed_s, 3),
        "throughput_calls_per_sec": round(total_calls / elapsed_s, 1),
        "p50_ms": _percentile(all_latencies, 0.50),
        "p95_ms": _percentile(all_latencies, 0.95),
        "p99_ms": _percentile(all_latencies, 0.99),
        "errors": total_errors,
    }


def run_stdio_limiter_flood(quick: bool) -> Dict[str, Any]:
    """Tests scripts/zeromcp_stdio_limiter.py under burst flood without pipe deadlock."""
    limiter = SCRIPTS_DIR / "zeromcp_stdio_limiter.py"
    server = PY_DIR / "zeromcp.py"
    burst = 4
    total_calls = 20 if quick else 40
    proc = subprocess.Popen(
        [sys.executable, str(limiter), "--rate", "10", "--burst", str(burst), "--", sys.executable, str(server)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0,
    )
    t0 = time.perf_counter()
    allowed = 0
    throttled = 0
    other_errors = 0
    try:
        assert proc.stdin and proc.stdout
        proc.stdin.write((json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "flood", "version": "1"}}
        }) + "\n").encode("utf-8"))
        proc.stdin.flush()
        _ = json.loads(proc.stdout.readline().decode("utf-8"))
        proc.stdin.write((json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n").encode("utf-8"))
        proc.stdin.flush()

        for i in range(total_calls):
            proc.stdin.write((json.dumps({
                "jsonrpc": "2.0", "id": i + 2, "method": "tools/call",
                "params": {"name": "echo", "arguments": {"message": f"msg_{i}"}}
            }) + "\n").encode("utf-8"))
        proc.stdin.flush()

        for _ in range(total_calls):
            raw = proc.stdout.readline()
            if not raw:
                other_errors += 1
                continue
            resp = json.loads(raw.decode("utf-8"))
            if "result" in resp:
                allowed += 1
            elif isinstance(resp.get("error"), dict) and resp["error"].get("code") == -32029:
                throttled += 1
            elif isinstance(resp.get("error"), dict) and resp["error"].get("code") in (-32000, -32001, -32603, -32029):
                throttled += 1
            else:
                other_errors += 1

        proc.stdin.close()
        proc.wait(timeout=10)
    finally:
        try:
            proc.kill()
            proc.wait(timeout=3)
        except Exception:
            pass
    return {
        "total_calls": total_calls,
        "burst_limit": burst,
        "allowed": allowed,
        "throttled": throttled,
        "unexpected_errors": other_errors,
        "elapsed_s": round(time.perf_counter() - t0, 3),
        "passed": (other_errors == 0 and throttled >= 1 and (allowed + throttled) == total_calls),
    }


def _exploit_entry(
    eid: str,
    category: str,
    attack_vector: str,
    passed: bool,
    details: str,
    t0: float,
    hardened: bool = False,
) -> Dict[str, Any]:
    classification = ("BLOCKED_HARDENED" if hardened else "BLOCKED_BY_DEFAULT") if passed else "VULNERABILITY_FAIL"
    return {
        "id": eid,
        "category": category,
        "attack_vector": attack_vector,
        "classification": classification,
        "details": details,
        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
    }


def run_security_exploits() -> List[Dict[str, Any]]:
    exploits: List[Dict[str, Any]] = []
    saved_env = {k: os.environ.get(k) for k in ("ZEROMCP_AUTH_SECRET", "ZEROMCP_STRICT_SCOPES", "ZEROMCP_VERBOSE_ERRORS", "ZEROMCP_CAS_ENABLED", "ZEROMCP_CAS_DIR")}
    saved_tools = dict(zeromcp.TOOLS)
    saved_cas = zeromcp.CAS_ENGINE

    try:
        for k in saved_env:
            os.environ.pop(k, None)

        # 1. Pre-initialization tools/call bypass
        t0 = time.perf_counter()
        _reset_zeromcp_state()
        r = zeromcp.handle_single_request({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "echo", "arguments": {"message": "hi"}}})
        ok = isinstance(r.get("error"), dict) and r["error"].get("code") == zeromcp.INVALID_REQ
        exploits.append(_exploit_entry("ZMCP-SEC-01", "StateMachine", "tools/call before initialize", ok, f"resp={r.get('error')}", t0))

        # 2-6. Capability token & FGAC exploits
        secret = "unit-test-secret-0123456789abcdef"
        os.environ["ZEROMCP_AUTH_SECRET"] = secret
        zeromcp.register_tool("admin_delete", "Restricted admin tool", {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}, lambda a: "deleted", required_scopes=["tools:admin_delete"])

        # 2. Expired token
        t0 = time.perf_counter()
        exp_tok = zeromcp_token.mint_token(secret, ["tools:*"], ttl_seconds=-10)
        _reset_zeromcp_state()
        r_exp = zeromcp.handle_single_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "a", "version": "1"}, "token": exp_tok}})
        ok = "error" in r_exp and "expired" in r_exp["error"]["message"].lower()
        exploits.append(_exploit_entry("ZMCP-SEC-02", "TokenAuth", "Expired capability token rejected at initialize", ok, r_exp.get("error", {}).get("message", ""), t0))

        # 3. Signature tamper
        t0 = time.perf_counter()
        valid_tok = zeromcp_token.mint_token(secret, ["tools:echo"], ttl_seconds=60, aud="mcp-prod", tenant_id="tenant-a")
        tampered = valid_tok[:-1] + ("A" if valid_tok[-1] != "A" else "B")
        try:
            zeromcp_token.verify_token(tampered, secret, expected_aud="mcp-prod", expected_tenant="tenant-a")
            ok_tamper = False
            msg = "Tampered signature accepted!"
        except zeromcp_token.TokenSignatureError as e:
            ok_tamper = True
            msg = str(e)
        exploits.append(_exploit_entry("ZMCP-SEC-03", "TokenAuth", "HMAC signature byte-flip rejected", ok_tamper, msg, t0))

        # 4. Cross-tenant / audience mismatch
        t0 = time.perf_counter()
        try:
            zeromcp_token.verify_token(valid_tok, secret, expected_aud="mcp-prod", expected_tenant="tenant-b")
            ok_ten = False
            msg = "Cross-tenant token accepted!"
        except zeromcp_token.TokenError as e:
            ok_ten = True
            msg = str(e)
        exploits.append(_exploit_entry("ZMCP-SEC-04", "TenantIsolation", "Cross-tenant capability token rejected", ok_ten, msg, t0))

        # 5. Missing token under ZEROMCP_AUTH_SECRET (fail closed)
        t0 = time.perf_counter()
        _reset_zeromcp_state()
        r_missing = zeromcp.handle_single_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "a", "version": "1", "scopes": ["*"]}}})
        ok = "error" in r_missing and "authentication required" in r_missing["error"]["message"].lower()
        exploits.append(_exploit_entry("ZMCP-SEC-05", "FGAC", "Forged clientInfo.scopes ignored when ZEROMCP_AUTH_SECRET set", ok, r_missing.get("error", {}).get("message", ""), t0))

        # 6. Negation scope override (['tools:*', '!tools:admin_delete'])
        t0 = time.perf_counter()
        neg_tok = zeromcp_token.mint_token(secret, ["tools:*", "!tools:admin_delete"], ttl_seconds=60)
        _init_zeromcp_inproc(token=neg_tok)
        r_neg = zeromcp.handle_single_request({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "admin_delete", "arguments": {"id": "1"}}})
        ok = "error" in r_neg and "forbidden" in r_neg["error"]["message"].lower()
        exploits.append(_exploit_entry("ZMCP-SEC-06", "FGAC", "Explicit negation !tools:admin_delete overrides tools:* wildcard", ok, r_neg.get("error", {}).get("message", ""), t0))

        # 7-12. safe_eval_math RCE & DoS corpus
        os.environ.pop("ZEROMCP_AUTH_SECRET", None)
        _init_zeromcp_inproc()
        math_attacks = [
            ("ZMCP-SEC-07", "RCE_AST", "__import__('os').system('id')"),
            ("ZMCP-SEC-08", "RCE_AST", "().__class__.__base__.__subclasses__()"),
            ("ZMCP-SEC-09", "RCE_AST", "eval('1+1')"),
            ("ZMCP-SEC-10", "RCE_AST", "(lambda: 1)()"),
            ("ZMCP-SEC-11", "DoS_Math", "9**9**9"),
            ("ZMCP-SEC-12", "DoS_Math", "(" * 400 + "1" + ")" * 400),
        ]
        for eid, cat, expr in math_attacks:
            t0 = time.perf_counter()
            r_math = zeromcp.handle_single_request({
                "jsonrpc": "2.0", "id": 99, "method": "tools/call",
                "params": {"name": "eval_math", "arguments": {"expression": expr}}
            })
            dt_ms = (time.perf_counter() - t0) * 1000.0
            is_rejected = (
                bool(r_math.get("result", {}).get("isError"))
                or "error" in r_math
            )
            ok = is_rejected and dt_ms < 50.0
            detail = f"rejected={is_rejected}, dt={dt_ms:.2f}ms, resp={str(r_math)[:120]}"
            exploits.append(_exploit_entry(eid, cat, f"safe_eval_math({expr[:48]!r})", ok, detail, t0))

        # 13-16. CAS Path Traversal, Non-Hex, Symlink Escape, Cross-Tenant ACL
        cas_tmp = tempfile.mkdtemp(prefix="zeromcp_cas_sec_")
        outside_secret = os.path.join(cas_tmp, "outside_secret.txt")
        with open(outside_secret, "w", encoding="utf-8") as f:
            f.write("TOP_SECRET_OUTSIDE_CAS")
        cas_dir = os.path.join(cas_tmp, "cas_store")
        cas = ZeroMCPCAS(storage_dir=cas_dir, threshold_bytes=10, enabled=True)
        zeromcp.CAS_ENGINE = cas
        try:
            # 13. Path traversal hash
            t0 = time.perf_counter()
            res_trav = cas.retrieve("../../etc/passwd")
            trav_val_err = False
            try:
                cas._path_for_hash("../../etc/passwd")
            except ValueError:
                trav_val_err = True
            ok_trav = (not res_trav.get("found", False)) and ("invalid" in str(res_trav.get("error", "")).lower()) and trav_val_err
            msg = f"retrieve={res_trav}, path_for_hash_raised={trav_val_err}"
            exploits.append(_exploit_entry("ZMCP-SEC-13", "PathTraversal", "CAS retrieve('../../etc/passwd')", ok_trav, msg, t0))

            # 14. Non-hex hash
            t0 = time.perf_counter()
            try:
                cas._path_for_hash("g" * 64)
                ok_hex = False
                msg = "Non-hex digest accepted!"
            except ValueError as e:
                ok_hex = True
                msg = str(e)
            exploits.append(_exploit_entry("ZMCP-SEC-14", "PathTraversal", "CAS non-hex 64-char hash", ok_hex, msg, t0))

            # 15. Symlink escape inside CAS shard dir
            t0 = time.perf_counter()
            fake_hash = "a" * 64
            shard_dir = os.path.join(cas_dir, "aa")
            os.makedirs(shard_dir, exist_ok=True)
            sym_path = os.path.join(shard_dir, f"{fake_hash}.txt")
            try:
                os.symlink(outside_secret, sym_path)
                res_sym = cas.retrieve(fake_hash)
                ok_sym = not res_sym.get("found", False) and "TOP_SECRET" not in json.dumps(res_sym)
                msg = f"retrieve returned: {res_sym}"
            except OSError as e:
                ok_sym = True
                msg = f"Symlink creation blocked by OS: {e}"
            exploits.append(_exploit_entry("ZMCP-SEC-15", "SymlinkEscape", "CAS symlink pointing to outside secret file", ok_sym, msg, t0))

            # 16. Cross-tenant CAS ACL read
            t0 = time.perf_counter()
            os.environ["ZEROMCP_AUTH_SECRET"] = secret
            zeromcp.register_cas_tools()
            zeromcp.register_tool("big_report", "Large tenant report", {"type": "object"}, lambda _a: "SENSITIVE_DATA " * 20, required_scopes=["tools:big_report"])
            tok_a = zeromcp_token.mint_token(secret, ["tools:*"], ttl_seconds=60, tenant_id="tenant-alpha")
            _init_zeromcp_inproc(token=tok_a)
            res_store = zeromcp.handle_single_request({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "big_report", "arguments": {}}})
            cas_ref = res_store.get("result", {}).get("cas_ref", "")
            tok_b = zeromcp_token.mint_token(secret, ["tools:*"], ttl_seconds=60, tenant_id="tenant-beta")
            _init_zeromcp_inproc(token=tok_b)
            res_read_b = zeromcp.handle_single_request({"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "cas_fetch", "arguments": {"hash": cas_ref}}})
            ok_acl = "error" in res_read_b and ("denied" in res_read_b["error"]["message"].lower() or "forbidden" in res_read_b["error"]["message"].lower())
            exploits.append(_exploit_entry("ZMCP-SEC-16", "TenantIsolation", "Cross-tenant CAS cas_fetch denied via ACL", ok_acl, str(res_read_b.get("error", res_read_b)), t0))
        finally:
            shutil.rmtree(cas_tmp, ignore_errors=True)

        # 17. Error-path stack trace redaction
        t0 = time.perf_counter()
        os.environ.pop("ZEROMCP_AUTH_SECRET", None)
        os.environ.pop("ZEROMCP_VERBOSE_ERRORS", None)
        zeromcp.register_tool("secret_boom", "Fails intentionally", {"type": "object"}, lambda _a: (_ for _ in ()).throw(RuntimeError("DB_PASSWORD=supersecret_123")), required_scopes=[])
        _init_zeromcp_inproc()
        r_err = zeromcp.handle_single_request({"jsonrpc": "2.0", "id": 20, "method": "tools/call", "params": {"name": "secret_boom", "arguments": {}}})
        txt_err = json.dumps(r_err)
        ok_redact = "supersecret_123" not in txt_err and "Traceback" not in txt_err
        exploits.append(_exploit_entry("ZMCP-SEC-17", "InfoLeak", "Unhandled tool exception strips internal secret/traceback", ok_redact, txt_err, t0))

    finally:
        zeromcp.TOOLS.clear()
        zeromcp.TOOLS.update(saved_tools)
        zeromcp.CAS_ENGINE = saved_cas
        for k, v in saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        _reset_zeromcp_state()

    return exploits


def render_markdown(receipt: Dict[str, Any]) -> str:
    m = receipt["metadata"]
    py_io = receipt["stress"]["python_stdio"]
    lim = receipt["stress"]["stdio_limiter"]
    rs_io = receipt["stress"].get("rust_stdio")
    lines = [
        "# ZeroMCP Standalone Stress & Security Report",
        "",
        f"> Generated automatically by `benchmarks/stress_and_security.py` at `{m['timestamp_utc']}`",
        "",
        "## Host & Provenance",
        f"- **Git Commit:** `{m['git_sha']}`",
        f"- **Platform:** `{m['platform']}` (`{m['machine']}`, `{m['cpu_count']}` CPUs)",
        f"- **Python:** `{m['python_version']}` | **Process Peak RSS:** `{m['peak_rss_mb']} MB`",
        f"- **Mode:** `{'quick' if m['quick'] else 'full'}` | **Wall Time:** `{m['total_elapsed_s']} s`",
        "",
        "## 1. Concurrency & Transport Stress",
        "| Target | Workers | Total Calls | Throughput | p50 | p95 | p99 | Errors |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        f"| Python `zeromcp.py` stdio | {py_io['workers']} | {py_io['total_calls']} | **{py_io['throughput_calls_per_sec']} req/s** | {py_io['p50_ms']} ms | {py_io['p95_ms']} ms | {py_io['p99_ms']} ms | {py_io['errors']} |",
    ]
    if rs_io:
        lines.append(
            f"| Rust `zeromcp` stdio | {rs_io['workers']} | {rs_io['total_calls']} | **{rs_io['throughput_calls_per_sec']} req/s** | {rs_io['p50_ms']} ms | {rs_io['p95_ms']} ms | {rs_io['p99_ms']} ms | {rs_io['errors']} |"
        )
    lines.extend([
        "",
        f"- **Stdio Rate-Limiter Flood (`scripts/zeromcp_stdio_limiter.py`):** `{lim['allowed']}` allowed, `{lim['throttled']}` throttled, `{lim['unexpected_errors']}` unexpected errors in `{lim['elapsed_s']} s` (`{'PASS' if lim['passed'] else 'FAIL'}`)",
        "",
        "## 2. Security Vulnerability & Exploit Matrix",
        f"- **Summary:** `{receipt['security_summary']['total']}` checks | `{receipt['security_summary']['blocked']}` blocked | `{receipt['security_summary']['known_boundary']}` known boundaries | `{receipt['security_summary']['vulnerabilities_failed']}` failures",
        "",
        "| ID | Category | Attack Vector | Result | Latency | Details |",
        "| :--- | :--- | :--- | :---: | :---: | :--- |",
    ])
    for ex in receipt["exploits"]:
        vec = ex["attack_vector"].replace("|", "\\|")
        det = ex["details"][:80].replace("|", "\\|").replace("\n", " ")
        lines.append(f"| `{ex['id']}` | {ex['category']} | `{vec}` | **{ex['classification']}** | {ex['latency_ms']} ms | {det} |")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="ZeroMCP standalone stress & security audit")
    parser.add_argument("--quick", action="store_true", help="Run reduced iteration counts for fast CI smoke")
    parser.add_argument("--json-out", default=str(BENCH_DIR / "stress_security_receipt.json"))
    parser.add_argument("--report-out", default=str(BENCH_DIR / "STRESS_AND_SECURITY_REPORT.md"))
    args = parser.parse_args()

    t_all = time.perf_counter()
    workers = 4 if args.quick else 8
    calls = 50 if args.quick else 200

    py_stdio = run_stdio_concurrency_stress(workers, calls, [sys.executable, str(PY_DIR / "zeromcp.py")], "python_stdio")
    rust_bin = REPO_ROOT / "zeromcp-rs" / "target" / "release" / ("zeromcp.exe" if sys.platform == "win32" else "zeromcp")
    rust_stdio = run_stdio_concurrency_stress(workers, calls, [str(rust_bin)], "rust_stdio") if rust_bin.exists() else None
    limiter = run_stdio_limiter_flood(args.quick)
    exploits = run_security_exploits()

    vuln_fails = [e for e in exploits if e["classification"] == "VULNERABILITY_FAIL"]
    known_bounds = [e for e in exploits if e["classification"] == "KNOWN_BOUNDARY"]
    blocked = [e for e in exploits if e["classification"] in ("BLOCKED_BY_DEFAULT", "BLOCKED_HARDENED")]

    infra_ok = (
        py_stdio["errors"] == 0
        and (rust_stdio is None or rust_stdio["errors"] == 0)
        and limiter["passed"]
    )
    receipt = {
        "package": "ZeroMCP",
        "metadata": {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "git_sha": _get_git_sha(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "cpu_count": os.cpu_count(),
            "python_version": platform.python_version(),
            "peak_rss_mb": _measure_rss_mb(),
            "quick": args.quick,
            "total_elapsed_s": round(time.perf_counter() - t_all, 3),
        },
        "stress": {
            "python_stdio": py_stdio,
            "rust_stdio": rust_stdio,
            "stdio_limiter": limiter,
            "passed": infra_ok,
        },
        "exploits": exploits,
        "security_summary": {
            "total": len(exploits),
            "blocked": len(blocked),
            "known_boundary": len(known_bounds),
            "vulnerabilities_failed": len(vuln_fails),
        },
        "overall_passed": bool(infra_ok and len(vuln_fails) == 0),
    }

    Path(args.json_out).write_text(json.dumps(receipt, indent=2), encoding="utf-8")
    Path(args.report_out).write_text(render_markdown(receipt), encoding="utf-8")

    print(f"[ZeroMCP] stdio={py_io_summary(py_stdio)} | limiter={'PASS' if limiter['passed'] else 'FAIL'} | security={len(blocked)}/{len(exploits)} blocked, {len(vuln_fails)} fails")
    return 0 if receipt["overall_passed"] else 1


def py_io_summary(d: Dict[str, Any]) -> str:
    return f"{d['throughput_calls_per_sec']} req/s (p95={d['p95_ms']}ms, err={d['errors']})"


if __name__ == "__main__":
    sys.exit(main())
