# ZeroMCP Standalone Stress & Security Report

> Generated automatically by `benchmarks/stress_and_security.py` at `2026-12-27T16:14:08.238092+00:00`

## Host & Provenance
- **Git Commit:** `workspace`
- **Platform:** `Linux-6.6.159+-x86_64-with-glibc2.39` (`x86_64`, `2` CPUs)
- **Python:** `3.13.18` | **Process Peak RSS:** `23.75 MB`
- **Mode:** `full` | **Wall Time:** `1.966 s`

## 1. Concurrency & Transport Stress
| Target | Workers | Total Calls | Throughput | p50 | p95 | p99 | Errors |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Python `zeromcp.py` stdio | 8 | 1600 | **1207.2 req/s** | 2.088 ms | 4.281 ms | 6.581 ms | 0 |
| Rust `zeromcp` stdio | 8 | 1600 | **4732.6 req/s** | 1.385 ms | 2.707 ms | 4.175 ms | 0 |

- **Stdio Rate-Limiter Flood (`scripts/zeromcp_stdio_limiter.py`):** `4` allowed, `36` throttled, `0` unexpected errors in `0.26 s` (`PASS`)

## 2. Security Vulnerability & Exploit Matrix
- **Summary:** `17` checks | `17` blocked | `0` known boundaries | `0` failures

| ID | Category | Attack Vector | Result | Latency | Details |
| :--- | :--- | :--- | :---: | :---: | :--- |
| `ZMCP-SEC-01` | StateMachine | `tools/call before initialize` | **BLOCKED_BY_DEFAULT** | 0.032 ms | resp={'code': -32600, 'message': 'Server uninitialized: initialize handshake req |
| `ZMCP-SEC-02` | TokenAuth | `Expired capability token rejected at initialize` | **BLOCKED_BY_DEFAULT** | 0.272 ms | Authentication failed: Token expired at 1798388038 (current time: 1798388048) |
| `ZMCP-SEC-03` | TokenAuth | `HMAC signature byte-flip rejected` | **BLOCKED_BY_DEFAULT** | 0.081 ms | Cryptographic signature mismatch |
| `ZMCP-SEC-04` | TenantIsolation | `Cross-tenant capability token rejected` | **BLOCKED_BY_DEFAULT** | 0.053 ms | Tenant mismatch: expected 'tenant-b', got 'tenant-a' |
| `ZMCP-SEC-05` | FGAC | `Forged clientInfo.scopes ignored when ZEROMCP_AUTH_SECRET set` | **BLOCKED_BY_DEFAULT** | 0.018 ms | Authentication required: missing capability token in initialize params |
| `ZMCP-SEC-06` | FGAC | `Explicit negation !tools:admin_delete overrides tools:* wildcard` | **BLOCKED_BY_DEFAULT** | 0.163 ms | Forbidden: access denied for tool 'admin_delete' |
| `ZMCP-SEC-07` | RCE_AST | `safe_eval_math("__import__('os').system('id')")` | **BLOCKED_BY_DEFAULT** | 0.155 ms | rejected=True, dt=0.14ms, resp={'jsonrpc': '2.0', 'id': 99, 'result': {'content' |
| `ZMCP-SEC-08` | RCE_AST | `safe_eval_math('().__class__.__base__.__subclasses__()')` | **BLOCKED_BY_DEFAULT** | 0.089 ms | rejected=True, dt=0.08ms, resp={'jsonrpc': '2.0', 'id': 99, 'result': {'content' |
| `ZMCP-SEC-09` | RCE_AST | `safe_eval_math("eval('1+1')")` | **BLOCKED_BY_DEFAULT** | 0.084 ms | rejected=True, dt=0.07ms, resp={'jsonrpc': '2.0', 'id': 99, 'result': {'content' |
| `ZMCP-SEC-10` | RCE_AST | `safe_eval_math('(lambda: 1)()')` | **BLOCKED_BY_DEFAULT** | 0.075 ms | rejected=True, dt=0.07ms, resp={'jsonrpc': '2.0', 'id': 99, 'result': {'content' |
| `ZMCP-SEC-11` | DoS_Math | `safe_eval_math('9**9**9')` | **BLOCKED_BY_DEFAULT** | 0.1 ms | rejected=True, dt=0.09ms, resp={'jsonrpc': '2.0', 'id': 99, 'result': {'content' |
| `ZMCP-SEC-12` | DoS_Math | `safe_eval_math('((((((((((((((((((((((((((((((((((((((((((((((((')` | **BLOCKED_BY_DEFAULT** | 0.933 ms | rejected=True, dt=0.91ms, resp={'jsonrpc': '2.0', 'id': 99, 'result': {'content' |
| `ZMCP-SEC-13` | PathTraversal | `CAS retrieve('../../etc/passwd')` | **BLOCKED_BY_DEFAULT** | 0.028 ms | retrieve={'error': "Invalid SHA-256 hash: '../../etc/passwd'", 'found': False},  |
| `ZMCP-SEC-14` | PathTraversal | `CAS non-hex 64-char hash` | **BLOCKED_BY_DEFAULT** | 0.007 ms | Invalid SHA-256 hex digest: 'ggggggggggggggggggggggggggggggggggggggggggggggggggg |
| `ZMCP-SEC-15` | SymlinkEscape | `CAS symlink pointing to outside secret file` | **BLOCKED_BY_DEFAULT** | 0.141 ms | retrieve returned: {'error': 'CAS blob not found for hash: aaaaaaaaaaaaaaaaaaaaa |
| `ZMCP-SEC-16` | TenantIsolation | `Cross-tenant CAS cas_fetch denied via ACL` | **BLOCKED_BY_DEFAULT** | 2.622 ms | {'code': -32602, 'message': 'Forbidden: CAS reference belongs to another tenant' |
| `ZMCP-SEC-17` | InfoLeak | `Unhandled tool exception strips internal secret/traceback` | **BLOCKED_BY_DEFAULT** | 0.249 ms | {"jsonrpc": "2.0", "id": 20, "result": {"content": [{"type": "text", "text": "Er |
