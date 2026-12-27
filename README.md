# ZeroMCP: Raw JSON-RPC Model Context Protocol Core

[![Protocol](https://img.shields.io/badge/MCP_Spec-2024--11--05-blue.svg)](https://spec.modelcontextprotocol.io/)
[![Dependencies](https://img.shields.io/badge/Dependencies-Zero-brightgreen.svg)]()
[![License](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-APACHE)
[![CI Build](https://github.com/creativeuncommons/ZeroMCP/actions/workflows/release.yml/badge.svg)](https://github.com/creativeuncommons/ZeroMCP/actions)

> **Ultra-lean, zero-third-party-dependency, production-grade Model Context Protocol (MCP) server implementations directly on raw JSON-RPC 2.0 over standard I/O (`stdio`).**

---

## Why ZeroMCP?
Official MCP SDKs bundle substantial runtime dependencies (Pydantic, AnyIO, Starlette, websockets) that introduce supply chain vulnerability surface, binary bloat, and deployment friction in constrained or enterprise environments.

**ZeroMCP strips out all middleware bloat**, implementing the pure wire protocol directly with:
- **Zero Third-Party Packages**: Pure standard library or minimal native async primitives.
- **Sub-Millisecond Execution**: ~29 µs verified mean tool dispatch latency (~29,700 calls/sec on Darwin arm64 / Python 3.12.2).
- **Strict Transport Isolation**: Standard output (`stdout`) reserved exclusively for JSON-RPC 2.0 framing; diagnostics routed strictly to `stderr`.
- **Scoped Security & Delegation**: Sub-5 microsecond ephemeral capability tokens (`zeromcp_token.py`) with hierarchical multi-tenant scopes and negation (`['tools:*', '!tools:execute_shell']`).
- **Rigorous Verification**: 43 automated wire conformance checks, FGAC security tests, CAS tests, and supervisor regression tests; external `tools/call` rate limiting is enforced via `scripts/zeromcp_stdio_limiter.py`.

### Benchmark Comparison *(Measured Locally)*

| Implementation | 3rd-Party Deps | Handshake Latency (Cold) | Per-Call Latency (Mean) | Throughput (Single-Core) | Peak RSS |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **ZeroMCP Python (`zeromcp.py`)** | **0** | **52.5 ms** | **28.0 µs** | **30,279 calls/sec** | **22.8 MB** |
| **ZeroMCP TypeScript (`zeromcp.ts`)** | **0** | **167.5 ms** | **23.1 µs** | **36,865 calls/sec** | **98.1 MB** |
| **ZeroMCP Rust Native (`zeromcp`)** | **0** | **5.1 ms** | **17.5 µs** | **45,981 calls/sec** | **2.5 MB** |

> *Measured locally via `python3 benchmarks/benchmark.py 1000` (Darwin arm64, Python 3.12.2, Node v24.22.3, Rust 1.100.0, isolated child Peak RSS via `os.wait4`, verifying `eval_math` outputs). Multi-language conformance (43/43 tests) is verified locally across Python, Node v24, Bun 1.4, Deno 2.9, Rust native, and WebAssembly WASI.*

---

## 30-Second Quickstart

### 1. Claude Desktop (`claude_desktop_config.json`)
Add ZeroMCP directly to your Claude Desktop configuration:
* macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`
* Windows: `%APPDATA%\Claude\claude_desktop_config.json`

```json
{
  "mcpServers": {
    "zeromcp": {
      "command": "python3",
      "args": ["/ABSOLUTE/PATH/TO/ZeroMCP/zeromcp-py/zeromcp.py"]
    }
  }
}
```

### 2. Cursor IDE (`.cursor/mcp.json`)
Add to your project workspace root at `.cursor/mcp.json`:
```json
{
  "mcpServers": {
    "zeromcp": {
      "type": "stdio",
      "command": "python3",
      "args": ["/ABSOLUTE/PATH/TO/ZeroMCP/zeromcp-py/zeromcp.py"]
    }
  }
}
```

### 3. Developer Ergonomics & Direct Terminal Inspection
ZeroMCP eliminates awkward JSON piping with built-in developer CLI tools:
```bash
# List all registered tools & schemas in an aligned table
python3 zeromcp-py/zeromcp.py --list

# Call tool directly with human shorthand (no JSON escaping required)
python3 zeromcp-py/zeromcp.py --call eval_math "42 * 1024 / 8"

# Launch interactive REPL console for ad-hoc tool testing
python3 zeromcp-py/zeromcp.py --repl

# Print auto-resolved claude_desktop_config.json block
python3 zeromcp-py/zeromcp.py --print-config

# View CAS storage metrics or prune old cached blobs
python3 zeromcp-py/zeromcp.py --cas-stats
python3 zeromcp-py/zeromcp.py --cas-gc 7
```

### 4. Token-Efficiency Primitives: CAS & Output Distiller
Keep agent context windows lean without third-party sidecars:
* **Content-Addressed Storage (CAS, opt-in via `ZEROMCP_CAS_ENABLED=1`)**: When enabled, tool responses $\ge 4\text{KB}$ are atomically saved to local sharded storage (`~/.zeromcp/cas/` or private temp fallback). ZeroMCP returns a compact `cas://sha256/<hash>` token pointer + preview without exposing local filesystem paths on the wire. Agents can inspect slices using `cas_fetch` and `cas_search`.
* **Command Output Distiller**: Pre-filters verbose test runners (`pytest`, `cargo test`, `git status`) before feeding stdout to the model:
  ```bash
  python3 zeromcp-py/command_distiller.py --cmd "pytest" --telemetry
  # 📊 [Distiller: Saved 64.2% tokens (12,400 -> 4,440 chars)]
  ```

### 5. Direct Smoke Test via Raw JSON-RPC Stdio
Verify raw wire compliance in one line:
```bash
printf '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}\n{"jsonrpc":"2.0","method":"notifications/initialized"}\n{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"message":"hello world"}}}\n' | python3 zeromcp-py/zeromcp.py
```

### 6. Standalone `v2.0.0` Controls (No Full ZeroStack Required)
Use `ToolRegistry` (RFC 8785 schema pinning + default-deny `UNCLASSIFIED_DENY`), multi-dialect read-only `EnterpriseSQLConnector` (Snowflake, BigQuery, Databricks, Postgres, Redshift, MySQL, MSSQL, Oracle, DuckDB, SQLite), and `ReadOnlyGitConnector` independently with only `zeromcp-py`:

```bash
PYTHONPATH=zeromcp-py python3 -c '
from enterprise_sql_connector import validate_readonly_sql
print(validate_readonly_sql("SELECT id, region FROM orders LIMIT 10", dialect="snowflake"))
'
```

> **Common 2-Package Pairing:** Pair **ZeroMCP + [HyperGate](https://github.com/creativeuncommons/HyperGate)** (BM25 catalog pruning + micro-dollar budgets) or **ZeroMCP + [ZeroLeak](https://github.com/creativeuncommons/ZeroLeak)** (PII-masked query results). Need the full 6-engine stack? See [ZeroStack](https://github.com/creativeuncommons/ZeroStack).

---

## 🌐 The CreativeUnCommons Agent Architecture Ecosystem

ZeroMCP is a cornerstone protocol primitive in the **CreativeUnCommons** agent architecture suite. Each tool in the ecosystem is engineered under a strict **Zero-Third-Party-Dependency Mandate** (Python standard library only), **Sub-Millisecond Execution Budgets**, and **Deterministic Correctness**. They can be deployed independently or composed into a hardened, enterprise-grade autonomous runtime:

```mermaid
flowchart TD
    subgraph S1["1. Durability & State Machine"]
        ZL["⚡ <b>ZeroLoop</b><br/>• Event-Sourced SQLite WAL<br/>• Idempotent Tool Execution<br/>• Deterministic Crash Recovery"]
    end

    subgraph S2["2. Privacy & Compliance Boundary"]
        ZLeak["🛡️ <b>ZeroLeak</b><br/>• Sub-50µs Reversible PII Masking<br/>• Ephemeral In-Memory Vault<br/>• Prompt-Injection Firewall"]
    end

    subgraph S3["3. Context & Cost Routing"]
        HG["🚪 <b>HyperGate</b><br/>• In-Memory BM25 Tool Pruning (&lt;1ms)<br/>• System-1 Fast Path (90/10 Split)<br/>• Budget Ceiling Circuit-Breaker"]
    end

    subgraph S4["4. Tool Execution & Wire Protocol"]
        ZMCP["🔌 <b>ZeroMCP</b> (This Package)<br/>• Raw JSON-RPC 2.0 Stdio Core<br/>• Content-Addressed Storage (CAS)<br/>• Scoped Capability Delegation"]
    end

    subgraph S5["5. Universal Observability"]
        AT["🌲 <b>AgentTrace</b><br/>• W3C Distributed Context (traceparent)<br/>• OpenTelemetry GenAI Semantics<br/>• Sub-ms JSONL / SQLite & OTLP Exporter"]
    end

    Task["User / Autonomous Task"] --> ZL
    ZL -->|"Step 1: Ingest State"| ZLeak
    ZLeak -->|"Step 2: Redacted Safe Prompt"| HG
    HG -->|"Step 3: Pruned Tool Schemas"| Model["Cloud / Local LLM"]
    Model -->|"Step 4: Tool Call"| ZMCP
    ZMCP -->|"Step 5: CAS Output Pointer"| ZLeak
    ZLeak -->|"Step 6: Restored Data"| ZL
    ZL -->|"Step 7: Verified Result"| Done["Task Completion"]

    ZL -.->|"State Transitions"| AT
    ZLeak -.->|"Sanitization Spans"| AT
    HG -.->|"Token & Cost Metrics"| AT
    ZMCP -.->|"Tool IPC Spans"| AT
```

### Complete Runtime Synergy

| Package | Role in Unified Stack | Standalone Capability | What You Achieve Together |
| :--- | :--- | :--- | :--- |
| **[⚡ ZeroLoop](https://github.com/creativeuncommons/ZeroLoop)** | **Durable Orchestrator** | Event-sourced state machine with crash recovery & async human pauses. | Tasks resume after crashes in $<5\text{ms}$ without double-charging cards, re-sending emails, or burning duplicate tokens. |
| **[🛡️ ZeroLeak](https://github.com/creativeuncommons/ZeroLeak)** | **Privacy Sentinel** | Sub-$50\text{µs}$ reversible PII & credential redaction with in-memory vaulted restitution. | Eliminates HIPAA/GDPR/SOC2 blockers; guarantees no real customer PII or raw API keys cross the network boundary to LLMs. |
| **[🚪 HyperGate](https://github.com/creativeuncommons/HyperGate)** | **Inference Router & Tool Pruner** | Sub-millisecond BM25 inverted index tool pruner, System-1 classifier, and budget kill-switch. | Shrinks 500+ tool schemas down to relevant sets in $<1\text{ms}$ (saving $70\text{--}90\%$ context tokens) and hard-stops runaway agent spend. |
| **[🔌 ZeroMCP](https://github.com/creativeuncommons/ZeroMCP)** | **Tool Protocol & CAS Engine** *(This Package)* | Zero-dependency Model Context Protocol (MCP) stdio runtime with opt-in CAS storage. | ~29 µs mean dispatch; opt-in CAS offloads large tool outputs so LLM context stays lean. |
| **[🌲 AgentTrace](https://github.com/creativeuncommons/AgentTrace)** | **Distributed Telemetry & Auditing** | W3C traceparent context propagation, GenAI semantic conventions, and native OTLP export. | Provides distributed end-to-end trace trees of every state change, redaction event, prompt token cost, and tool execution. |

---

## Multi-Language Implementations & Distribution

| Implementation | Distribution Target | Runtime Dependencies | Conformance Status | User Compilation Required? |
| :--- | :--- | :--- | :---: | :---: |
| **`zeromcp-py`** | Standalone script (`zeromcp.py`) | Pure Python stdlib (`sys`, `os`, `json`, `ast`, `math`) | ✅ **43/43 (100%)** | **No** (Direct `python3 zeromcp.py`) |
| **`zeromcp-ts`** | Standalone script (`zeromcp.ts`) | Pure ECMAScript (Node 22+, Bun, Deno) | ✅ Verified (CI Node 24) | **No** (Direct `bun` or `node --experimental-strip-types`) |
| **`zeromcp-rs`** | Pre-compiled static binaries (`dist/`) | Zero (self-contained native binary) | ⚙️ 6-Target CI Release Matrix | **No** (Pre-built via GitHub Actions) |
| **`zeromcp.wasm`** | Universal WASI module | `wasmtime`, `wasmer`, or Node WASI runner | ⚙️ WASI Preview 1 Bytecode | **No** (Pre-built universal bytecode) |

For comprehensive client setup (Claude Desktop, Cursor, VS Code, Docker, WebAssembly), consult the **[ZeroMCP Complete Usage & Integration Guide](USAGE.md)**.
For release history and security updates, see the **[Changelog](CHANGELOG.md)**.

---

## Conformance & Verification Suites
Run the cross-language compliance suite (43 checks):
```bash
python3 tests/conformance_test_runner.py
```

Run the stdio rate-limiting supervisor test suite (24 regression tests):
```bash
python3 tests/test_stdio_limiter.py
```

Validates:
- Protocol Handshake (`initialize`) & Capability Negotiation
- Notifications (`notifications/initialized` - verifying zero response leakage)
- Diagnostic Heartbeat (`ping`)
- Tool Discovery (`tools/list`) & Schema Validation
- Tool Execution (`echo`, `eval_math`, `system_info`)
- Error Taxonomy (`-32700`, `-32600`, `-32601`, `-32602`, `-32603`)
- Framing & 10 MiB Bounds
- Token-Bucket Throttling, Batch Aggregation & Clean EOF Drain

---

## Reproducible Stress & Security Verification
Verified across both **Apple Silicon (`macOS arm64`)** and **Colab `Linux x86_64` (`Python 3.13.16`, native Linux Rust)**:
- **`macOS arm64`:** [STRESS_AND_SECURITY_REPORT.md](benchmarks/STRESS_AND_SECURITY_REPORT.md) / [stress_security_receipt.json](benchmarks/stress_security_receipt.json) — `17/17` exploits blocked (`0` fails); Python stdio `1,708.1 req/s`, Rust stdio `1,815.6 req/s`, stdio limiter PASS.
- **`Linux x86_64`:** [LINUX_X86_64_STRESS_REPORT.md](benchmarks/LINUX_X86_64_STRESS_REPORT.md) / [linux_x86_64_receipt.json](benchmarks/linux_x86_64_receipt.json) — `17/17` exploits blocked (`0` fails); Python stdio `1,165.4 req/s`, Rust stdio `1,157.6 req/s`, stdio limiter PASS.
```bash
python3 benchmarks/stress_and_security.py
```

---

## License

Dual-licensed under either of:
- [Apache License, Version 2.0](LICENSE-APACHE)
- [MIT License](LICENSE-MIT)

at your option. Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this repository shall be dual-licensed as above, without any additional terms or conditions.
