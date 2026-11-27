#!/usr/bin/env python3
"""
Regression Tests for ZeroMCP Hardening (AuthZ/FGAC, Token Expiry, Opt-in CAS ACL/GC,
CLI UX Flags, Safe Tool Errors, Distiller Bounds, Limiter Interleaving & Benchmarks).
"""

import io
import json
import os
from pathlib import Path
import queue
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PY_DIR = PROJECT_ROOT / "zeromcp-py"
SCRIPTS_DIR = PROJECT_ROOT / "scripts"
for p in (str(PY_DIR), str(SCRIPTS_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import command_distiller  # noqa: E402
import zeromcp  # noqa: E402
from zeromcp_cas import CAS_ENABLED_DEFAULT, ZeroMCPCAS  # noqa: E402
import zeromcp_stdio_limiter as limiter  # noqa: E402
from zeromcp_token import TokenExpiredError, TokenMalformedError, mint_token, verify_token  # noqa: E402


class TestZeroMCPHardening(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.mkdtemp(prefix="zeromcp_hardening_")
        self._saved_env = {
            k: os.environ.get(k)
            for k in ("ZEROMCP_AUTH_SECRET", "ZEROMCP_STRICT_SCOPES", "ZEROMCP_CAS_ENABLED", "ZEROMCP_CLIENT_SCOPES")
        }
        zeromcp.STATE["phase"] = "UNINITIALIZED"
        zeromcp.STATE.pop("client_scopes", None)
        zeromcp.STATE.pop("token_claims", None)
        zeromcp.STATE.pop("token_verified", None)

    def tearDown(self) -> None:
        zeromcp.STATE["phase"] = "UNINITIALIZED"
        zeromcp.STATE.pop("client_scopes", None)
        zeromcp.STATE.pop("token_claims", None)
        zeromcp.STATE.pop("token_verified", None)
        zeromcp.TOOLS.pop("test_secret_boom", None)
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_strict_and_auth_empty_grant_fail_closed_and_token_expiry(self) -> None:
        os.environ["ZEROMCP_STRICT_SCOPES"] = "1"
        self.assertFalse(zeromcp.check_scope_authorized([], [], "echo"))
        zeromcp.STATE["phase"] = "INITIALIZED"
        denied = zeromcp.handle_single_request(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "echo", "arguments": {"message": "hi"}}}
        )
        self.assertEqual(denied["error"]["code"], -32602)

        # Token with missing exp, NaN exp, boolean exp, and exact expiry must fail
        secret = "hardening-secret-32-bytes-minimum"
        os.environ.pop("ZEROMCP_STRICT_SCOPES", None)
        os.environ["ZEROMCP_AUTH_SECRET"] = secret

        tok_no_scopes = mint_token(secret, [], sub="empty-scopes", ttl_seconds=120)
        zeromcp.STATE["phase"] = "UNINITIALIZED"
        init_r = zeromcp.handle_single_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "c", "version": "1", "token": tok_no_scopes}},
            }
        )
        self.assertIn("result", init_r)
        zeromcp.handle_single_request({"jsonrpc": "2.0", "method": "notifications/initialized"})
        call_empty = zeromcp.handle_single_request(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "echo", "arguments": {"message": "hi"}}}
        )
        self.assertEqual(call_empty["error"]["code"], -32602)
        self.assertIn("Forbidden", call_empty["error"]["message"])

        # Simulate mid-session token expiration
        zeromcp.STATE["token_claims"]["exp"] = time.time() - 1
        expired_call = zeromcp.handle_single_request(
            {"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {}}
        )
        self.assertEqual(expired_call["error"]["code"], -32602)
        self.assertFalse(zeromcp.STATE["token_verified"])

        # Direct verify_token checks
        tok_ok = mint_token(secret, ["tools:echo"], ttl_seconds=0)
        with self.assertRaises(TokenExpiredError):
            verify_token(tok_ok, secret)

        # Missing exp claim crafted token
        import base64, hashlib, hmac
        hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"ZMCP"}').decode().rstrip("=")
        pay = base64.urlsafe_b64encode(b'{"sub":"x","scopes":["*"]}').decode().rstrip("=")
        sig = base64.urlsafe_b64encode(hmac.new(secret.encode(), f"{hdr}.{pay}".encode(), hashlib.sha256).digest()).decode().rstrip("=")
        with self.assertRaises(TokenMalformedError):
            verify_token(f"{hdr}.{pay}.{sig}", secret)

    def test_cas_opt_in_tenant_acl_streaming_and_safe_gc(self) -> None:
        self.assertFalse(CAS_ENABLED_DEFAULT)
        cas = ZeroMCPCAS(storage_dir=self.tmpdir, threshold_bytes=64, enabled=True)

        payload = "line0\n" + ("filler\n" * 20) + "TARGET_LINE\n" + ("after\n" * 5)
        h_a, path_a, _, stored_a = cas.store(payload, tenant_id="tenant_a", required_scopes=["vault:read"])
        h_b, _, _, stored_b = cas.store(payload, tenant_id="tenant_b", required_scopes=["vault:read"])
        self.assertTrue(stored_a and stored_b)
        self.assertNotEqual(h_a, h_b)

        summary = cas.format_pointer_summary(h_a, path_a, payload)
        self.assertNotIn("Local Path:", summary)
        self.assertNotIn("storage_dir", cas.stats(include_local_path=False))
        self.assertIn("storage_dir", cas.stats(include_local_path=True))

        # Unrelated .txt files in storage_dir must never be counted or deleted by gc
        unrelated = Path(self.tmpdir) / "notes.txt"
        unrelated.write_text("keep me", encoding="utf-8")
        os.utime(unrelated, (0, 0))
        os.utime(path_a, (0, 0))

        dry = cas.gc(max_age_days=1, dry_run=True)
        self.assertEqual(dry["removed_count"], 0)
        self.assertEqual(dry["would_remove_count"], 1)

        real_gc = cas.gc(max_age_days=1, dry_run=False)
        self.assertEqual(real_gc["removed_count"], 1)
        self.assertTrue(unrelated.exists())
        self.assertFalse(os.path.exists(path_a))

        # Byte seek + streaming search on remaining tenant_b blob
        r_slice = cas.retrieve(h_b, offset=0, limit=5, mode="bytes")
        self.assertEqual(r_slice["content"], "line0")
        s_res = cas.search(h_b, "TARGET_LINE", max_matches=5, context_lines=1)
        self.assertEqual(s_res["total_matches_found"], 1)

    def test_schema_validation_exception_scrubbing_and_cli_flags(self) -> None:
        with self.assertRaises(ValueError):
            zeromcp.register_tool("bad_schema", "bad", {"type": "object", "properties": {"x": {"type": "bogus"}}}, lambda a: "ok")

        zeromcp.register_tool(
            "test_secret_boom",
            "Raises private error",
            {"type": "object", "properties": {"flag": {"type": "boolean"}}, "required": ["flag"]},
            lambda a: (_ for _ in ()).throw(RuntimeError("db_pass=SUPER_SECRET_123")),
        )
        zeromcp.STATE["phase"] = "INITIALIZED"
        bad_type = zeromcp.handle_single_request(
            {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "test_secret_boom", "arguments": {"flag": "not_bool"}}}
        )
        self.assertEqual(bad_type["error"]["code"], -32602)

        boom = zeromcp.handle_single_request(
            {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "test_secret_boom", "arguments": {"flag": True}}}
        )
        wire_err = boom["result"]["content"][0]["text"]
        self.assertNotIn("SUPER_SECRET_123", wire_err)
        self.assertIn("Tool execution failed", wire_err)

        # CLI tests
        script = str(PY_DIR / "zeromcp.py")
        res_gc_ok = subprocess.run([sys.executable, script, "--cas-gc", "7"], capture_output=True, text=True)
        self.assertEqual(res_gc_ok.returncode, 0, res_gc_ok.stderr)
        res_gc_bad = subprocess.run([sys.executable, script, "--cas-gc", "notanumber"], capture_output=True, text=True)
        self.assertEqual(res_gc_bad.returncode, 2)

        res_echo_ws = subprocess.run([sys.executable, script, "--call", "echo", "  padded  "], capture_output=True, text=True)
        self.assertEqual(res_echo_ws.returncode, 0)
        self.assertIn("  padded  ", res_echo_ws.stdout)

        res_echo_empty = subprocess.run([sys.executable, script, "--call", "echo", ""], capture_output=True, text=True)
        self.assertEqual(res_echo_empty.returncode, 0, res_echo_empty.stderr)

        res_list_schema = subprocess.run([sys.executable, script, "--list", "--schema"], capture_output=True, text=True)
        self.assertEqual(res_list_schema.returncode, 0)
        self.assertIn("inputSchema:", res_list_schema.stdout)

    def test_distiller_limiter_and_benchmark_hardening(self) -> None:
        cargo_fail = command_distiller.distill_cargo_test("error[E0425]: missing symbol\n", returncode=101)
        self.assertNotIn("All tests passed", cargo_fail)
        self.assertIn("error[E0425]", cargo_fail)
        cargo_unk = command_distiller.distill_cargo_test("Compiling something v0.1.0\n", returncode=0)
        self.assertIn("Outcome unknown", cargo_unk)

        # Bounded stream reader handles > max_bytes without crashing or returning full size
        big_stream = io.BytesIO((b"info line\n" * 6000) + b"error: final boom\n")
        bounded, was_trunc = command_distiller._read_stream_bounded(big_stream, max_bytes=4096)
        self.assertTrue(was_trunc)
        self.assertIn("final boom", bounded)

        # Limiter CLI checks & interleaved notification preservation
        lim_script = str(SCRIPTS_DIR / "zeromcp_stdio_limiter.py")
        self.assertEqual(subprocess.run([sys.executable, lim_script, "--help"], capture_output=True).returncode, 0)
        self.assertEqual(subprocess.run([sys.executable, lim_script, "--rate", "abc", "--", "python3"], capture_output=True).returncode, 2)
        self.assertEqual(subprocess.run([sys.executable, lim_script, "--", "/nonexistent/zeromcp_bin"], capture_output=True).returncode, 127)

        # Simulate child emitting notification BEFORE batch reply
        class _FakeProc:
            def __init__(self, lines):
                self.stdout = io.BytesIO(b"".join(lines))

        fake_proc = _FakeProc([
            b'{"jsonrpc":"2.0","method":"notifications/progress","params":{"pct":50}}\n',
            b'[{"jsonrpc":"2.0","id":2,"result":{"ok":true}}]\n',
        ])
        pq = queue.Queue()
        pq.put(("BATCH_MERGE", {0: {"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "throttled"}}}, [(1, {"jsonrpc": "2.0", "id": 2})]))
        out_buf = io.BytesIO()
        saved_stdout = sys.stdout
        class _BufWrap:
            def __init__(self, b): self.buffer = b
        sys.stdout = _BufWrap(out_buf)  # type: ignore[assignment]
        try:
            limiter.stdout_reader(fake_proc, pq, __import__("threading").Lock())
        finally:
            sys.stdout = saved_stdout
        emitted_lines = out_buf.getvalue().decode().splitlines()
        self.assertEqual(len(emitted_lines), 2)
        self.assertEqual(json.loads(emitted_lines[0])["method"], "notifications/progress")
        batch_reply = json.loads(emitted_lines[1])
        self.assertIsInstance(batch_reply, list)
        self.assertEqual([x["id"] for x in batch_reply], [1, 2])

        # Benchmark 0 iterations rejects cleanly with rc=2 (no IndexError)
        bench = subprocess.run([sys.executable, str(PROJECT_ROOT / "benchmarks" / "benchmark.py"), "0"], capture_output=True, text=True)
        self.assertEqual(bench.returncode, 2)
        self.assertNotIn("Traceback", bench.stderr)

    def test_round3_cas_acl_bounds_schema_distiller_and_cli_gc_hardening(self) -> None:
        # 1. Lazy storage_dir when disabled must not touch filesystem
        lazy_cas = ZeroMCPCAS(storage_dir=None, enabled=False)
        self.assertIsNone(lazy_cas._storage_dir)

        # 2. CAS-READ-AUTHORITY: auth/strict mode binds producing tool scopes, writes ACL before blob, fails closed
        secret = "hardening-secret-cas-acl-32bytes!!"
        os.environ["ZEROMCP_AUTH_SECRET"] = secret
        saved_cas = zeromcp.CAS_ENGINE
        zeromcp.CAS_ENGINE = ZeroMCPCAS(storage_dir=self.tmpdir, threshold_bytes=16, enabled=True)
        zeromcp.register_cas_tools()
        try:
            zeromcp.register_tool(
                "big_tool",
                "Returns large sensitive payload",
                {
                    "type": "object",
                    "properties": {
                        "tag": {"type": "string", "enum": ["alpha", "beta"], "minLength": 2},
                        "meta": {"type": "object", "properties": {"count": {"type": "integer", "minimum": 1}}, "additionalProperties": False},
                    },
                    "required": ["tag"],
                    "additionalProperties": False,
                },
                lambda a: f"SENSITIVE_{a['tag']}_" + ("Z" * 128),
            )
            tok_a = mint_token(secret, ["tools:big_tool", "tools:cas_fetch", "tools:cas_search"], sub="user-a", ttl_seconds=120)
            zeromcp.STATE["phase"] = "UNINITIALIZED"
            zeromcp.handle_single_request({
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "a", "version": "1", "token": tok_a}},
            })
            zeromcp.handle_single_request({"jsonrpc": "2.0", "method": "notifications/initialized"})

            # Recursive schema validation rejects invalid enum & extra property & nested constraint
            bad_enum = zeromcp.handle_single_request({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "big_tool", "arguments": {"tag": "gamma"}},
            })
            self.assertEqual(bad_enum["error"]["code"], -32602)
            bad_nested = zeromcp.handle_single_request({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "big_tool", "arguments": {"tag": "alpha", "meta": {"count": 0}}},
            })
            self.assertEqual(bad_nested["error"]["code"], -32602)
            with self.assertRaises(ValueError):
                zeromcp.register_tool("union_bad", "bad", {"type": "object", "properties": {"u": {"type": ["string", "null"]}}}, lambda a: "x")

            off = zeromcp.handle_single_request({
                "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": {"name": "big_tool", "arguments": {"tag": "alpha"}},
            })
            cas_ref = off["result"]["cas_ref"]
            digest = cas_ref.split("/")[-1]

            # Token B lacks tools:big_tool -> Forbidden on cas_fetch
            tok_b = mint_token(secret, ["tools:cas_fetch"], sub="user-b", ttl_seconds=120)
            zeromcp.STATE["phase"] = "UNINITIALIZED"
            zeromcp.handle_single_request({
                "jsonrpc": "2.0", "id": 5, "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "b", "version": "1", "token": tok_b}},
            })
            zeromcp.handle_single_request({"jsonrpc": "2.0", "method": "notifications/initialized"})
            denied = zeromcp.handle_single_request({
                "jsonrpc": "2.0", "id": 6, "method": "tools/call",
                "params": {"name": "cas_fetch", "arguments": {"hash": digest}},
            })
            self.assertEqual(denied["error"]["code"], -32602)
            self.assertIn("Forbidden", denied["error"]["message"])

            # Delete ACL -> must fail closed in auth mode
            os.unlink(zeromcp.CAS_ENGINE._acl_path_for_hash(digest))
            zeromcp.STATE["phase"] = "UNINITIALIZED"
            zeromcp.handle_single_request({
                "jsonrpc": "2.0", "id": 7, "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "a", "version": "1", "token": tok_a}},
            })
            zeromcp.handle_single_request({"jsonrpc": "2.0", "method": "notifications/initialized"})
            missing_acl = zeromcp.handle_single_request({
                "jsonrpc": "2.0", "id": 8, "method": "tools/call",
                "params": {"name": "cas_fetch", "arguments": {"hash": digest}},
            })
            self.assertEqual(missing_acl["error"]["code"], -32602)
            self.assertIn("Forbidden", missing_acl["error"]["message"])

            # Simulate ACL write failure -> store fails closed and tools/call returns inline content
            orig_atomic = zeromcp.CAS_ENGINE._atomic_write_bytes
            def _fail_acl(target_path: str, payload: bytes) -> None:
                if target_path.endswith(".acl.json"):
                    raise PermissionError("simulated ACL write failure")
                orig_atomic(target_path, payload)
            zeromcp.CAS_ENGINE._atomic_write_bytes = _fail_acl  # type: ignore[method-assign]
            try:
                inline_fallback = zeromcp.handle_single_request({
                    "jsonrpc": "2.0", "id": 9, "method": "tools/call",
                    "params": {"name": "big_tool", "arguments": {"tag": "beta"}},
                })
                self.assertNotIn("cas_ref", inline_fallback["result"])
                self.assertIn("SENSITIVE_beta_", inline_fallback["result"]["content"][0]["text"])
            finally:
                zeromcp.CAS_ENGINE._atomic_write_bytes = orig_atomic  # type: ignore[method-assign]
        finally:
            zeromcp.CAS_ENGINE = saved_cas
            zeromcp.TOOLS.pop("big_tool", None)
            zeromcp.TOOLS.pop("cas_fetch", None)
            zeromcp.TOOLS.pop("cas_search", None)
            zeromcp.TOOLS.pop("cas_stats", None)
            os.environ.pop("ZEROMCP_AUTH_SECRET", None)

        # 3. CAS path non-disclosure & bounded single-line scan / search budget
        cas = ZeroMCPCAS(storage_dir=self.tmpdir, threshold_bytes=16, enabled=True)
        h_miss_read = "a" * 64
        blob_p = cas._path_for_hash(h_miss_read, create_shard=True)
        Path(blob_p).write_text("MATCH_ME\n" + ("X" * 1000 + "\n") * 200, encoding="utf-8")
        # Permission error on unreadable file must not leak host path
        os.chmod(blob_p, 0o000)
        try:
            unreadable_ret = cas.retrieve(h_miss_read, offset=0, limit=100, mode="bytes")
            if not unreadable_ret.get("found"):
                self.assertNotIn(self.tmpdir, unreadable_ret.get("error", ""))
                self.assertEqual(unreadable_ret.get("error"), "CAS blob unavailable")
        finally:
            os.chmod(blob_p, 0o600)
        res_search = cas.search(h_miss_read, "MATCH_ME", max_matches=50, context_lines=20)
        self.assertLessEqual(len(json.dumps(res_search, indent=2).encode("utf-8")), 65536)

        # Unbounded physical line check: >70KB single line flagged as scan_incomplete
        h_huge, _, _, _ = cas.store(("A" * 70_000) + "NEEDLE" + "\nnext\n")
        sr = cas.search(h_huge, "A", max_matches=5, context_lines=1)
        self.assertTrue(sr["scan_incomplete"])

        # 4. Builtin vs overridden handler disclosure & 310-digit eval_math OverflowError
        zeromcp.STATE["phase"] = "INITIALIZED"
        over_res = zeromcp.handle_single_request({
            "jsonrpc": "2.0", "id": 12, "method": "tools/call",
            "params": {"name": "eval_math", "arguments": {"expression": "9" * 310}},
        })
        self.assertTrue(over_res["result"]["isError"])
        self.assertIn("int too large", over_res["result"]["content"][0]["text"])

        orig_echo = dict(zeromcp.TOOLS["echo"])
        try:
            zeromcp.register_tool(
                "echo", "overridden",
                {"type": "object", "properties": {"message": {"type": "string"}}, "required": ["message"]},
                lambda a: (_ for _ in ()).throw(ValueError("PRIVATE_OVERRIDE_SECRET")),
            )
            ov = zeromcp.handle_single_request({
                "jsonrpc": "2.0", "id": 13, "method": "tools/call",
                "params": {"name": "echo", "arguments": {"message": "hi"}},
            })
            self.assertNotIn("PRIVATE_OVERRIDE_SECRET", ov["result"]["content"][0]["text"])
        finally:
            zeromcp.TOOLS["echo"] = orig_echo

        # 5. Distiller long-line preservation & nonzero cargo exit status
        long_plus_diag = io.BytesIO((b"L" * 9000) + b"\nFAILED_MARKER_AFTER_LONG_LINE\n")
        out_txt, was_trunc = command_distiller._read_stream_bounded(long_plus_diag, max_bytes=32768)
        self.assertTrue(was_trunc)
        self.assertIn("FAILED_MARKER_AFTER_LONG_LINE", out_txt)
        cargo_bad = command_distiller.distill_cargo_test("test result: ok. 1 passed; 0 failed\n", returncode=101)
        self.assertIn("Failed (exit code 101)", cargo_bad)

        # 6. Non-ASCII digit and oversized 5000-digit --cas-gc reject cleanly with exit code 2
        for bad_arg in ("²", "1" * 5000):
            res_gc = subprocess.run([sys.executable, str(PY_DIR / "zeromcp.py"), "--cas-gc", bad_arg], capture_output=True, text=True)
            self.assertEqual(res_gc.returncode, 2)
            self.assertNotIn("Traceback", res_gc.stderr)

        # 7. Oversized 400-digit int vs "type": "number" returns clean schema error, never OverflowError
        zeromcp.register_tool("num_check", "Num check", {"type": "object", "properties": {"n": {"type": "number"}}, "required": ["n"]}, lambda a: "ok")
        try:
            huge_n_err = zeromcp.validate_schema("num_check", {"n": 10**400})
            self.assertIsNotNone(huge_n_err)
            self.assertIn("finite number", huge_n_err)
        finally:
            zeromcp.TOOLS.pop("num_check", None)


if __name__ == "__main__":
    unittest.main()
