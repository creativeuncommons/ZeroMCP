#!/usr/bin/env python3
"""
ZeroMCP v2.0 — Multi-Dialect Read-Only Enterprise SQL Connector Pack
====================================================================
Pure Python standard library implementation for Gate G3:
- Shared `validate_readonly_sql(sql, dialect="generic", allow_show=False)` lexer
  enforcing strict read-only single-statement lexical defense-in-depth (NOT a
  full SQL AST parser; always pair with least-privilege read-only DB principals):
  * Supports `--` (CR/LF-terminated; MySQL trailing-whitespace rule), `#`
    (mysql/bigquery), `//` (snowflake), and `/* ... */` comments (nested for
    postgres/redshift/snowflake/duckdb/mssql; rejects unterminated, `/*!`, `/*+`).
  * Supports `'...'`, `E'...'` (postgres/duckdb/snowflake), BigQuery triple-single
    and triple-double quoted strings, `"..."` (backslash-aware in mysql/bigquery/databricks),
    Oracle `q'[...]'`, `` `...` ``, `[...]`, and positional `$tag$...$tag$`
    literals (rejects ambiguous unquoted non-ASCII tokens consistently with Rust).
  * Rejects NUL/control chars, non-ASCII whitespace outside literals,
    multi-statement `;`, and non-`SELECT`/`WITH`/`EXPLAIN SELECT|WITH` (optional
    `SHOW`) roots.
  * Blocks DDL/DML/DCL/file/proc/admin keywords and dangerous quoted functions
    symmetrically with `zeroguard-rs/src/g3_runtime.rs`.
- Zero-dep adapters:
  * `SQLiteReadOnlyAdapter` (`?mode=ro`, `PRAGMA query_only=ON`, `progress_handler`
    timeout, symlink/`..` rejection, row/byte caps, `ZeroLeak` masking).
  * `PEP249ReadOnlyAdapter` (dialects: `postgres`, `redshift`, `snowflake`,
    `databricks`, `mssql`, `oracle`, `mysql`, `duckdb`; read-only preamble,
    `fetchmany(max_rows + 1)`, `ZeroLeak` masking, unconditional `conn.rollback()`).
  * HTTPS SQL API adapters routed exclusively through Gate G2 `PinnedEgressHTTPAdapter`:
    - `SnowflakeSQLAPIAdapter` (`POST /api/v2/statements`)
    - `BigQueryRESTAdapter` (`POST /bigquery/v2/projects/{project}/queries` w/ `maximumBytesBilled`)
    - `DatabricksSQLAPIAdapter` (`POST /api/2.0/sql/statements`)
- `EnterpriseSQLConnector`: Registers schema-pinned `sql.<dialect>.query@1.0.0` in
  `ToolRegistry` and routes every execution through `AuthoritativeEnforcer` (when wired)
  + `validate_readonly_sql` + adapter + `ZeroLeak`.

Zero external dependencies: 100% Python standard library.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Protocol, Sequence, Tuple
from urllib.parse import quote

SUPPORTED_SQL_DIALECTS = frozenset({
    "generic",
    "sqlite",
    "postgres",
    "redshift",
    "snowflake",
    "bigquery",
    "databricks",
    "mssql",
    "oracle",
    "mysql",
    "duckdb",
})

_FORBIDDEN_SQL_KEYWORDS = frozenset({
    # DML / DDL / DCL / TCL
    "INSERT", "UPDATE", "DELETE", "MERGE", "UPSERT", "REPLACE",
    "DROP", "ALTER", "CREATE", "TRUNCATE", "RENAME",
    "GRANT", "REVOKE", "DENY",
    "COPY", "CALL", "EXEC", "EXECUTE", "ATTACH", "DETACH",
    "PRAGMA", "VACUUM", "REINDEX", "ANALYZE",
    "LOAD", "IMPORT", "EXPORT", "PUT", "GET", "REMOVE", "UNDROP",
    "SET", "RESET", "USE",
    "BEGIN", "START", "COMMIT", "ROLLBACK", "SAVEPOINT", "RELEASE", "LOCK", "UNLOCK",
    "DO", "PREPARE", "DEALLOCATE", "LISTEN", "NOTIFY", "UNLISTEN",
    "INTO", "OUTFILE", "DUMPFILE",
    "EXPLAIN_ANALYZE", "WAITFOR", "SHUTDOWN", "KILL", "INSTALL",
    # Dangerous file / network / proc / sleep / dynamic-exec functions across dialects
    "PG_READ_FILE", "PG_READ_BINARY_FILE", "PG_LS_DIR", "PG_STAT_FILE",
    "PG_LS_LOGDIR", "PG_LS_WALDIR", "PG_LS_TMPDIR", "PG_LS_ARCHIVE_STATUSDIR",
    "PG_SLEEP", "PG_SLEEP_FOR", "PG_SLEEP_UNTIL",
    "PG_TERMINATE_BACKEND", "PG_CANCEL_BACKEND",
    "QUERY_TO_XML", "QUERY_TO_XMLSCHEMA", "QUERY_TO_XML_AND_XMLSCHEMA", "TABLE_TO_XML",
    "SET_CONFIG",
    "LO_IMPORT", "LO_EXPORT", "LO_GET", "LO_PUT", "LO_UNLINK",
    "DBLINK", "DBLINK_EXEC", "DBLINK_CONNECT", "DBLINK_CONNECT_U",
    "DBLINK_SEND_QUERY", "DBLINK_OPEN",
    "BACKUP", "RESTORE", "DBCC",
    "XP_CMDSHELL", "SP_CONFIGURE", "SP_OACREATE", "SP_EXECUTESQL",
    "OPENROWSET", "OPENDATASOURCE", "OPENQUERY",
    "LOAD_FILE", "SYS_EXEC", "BENCHMARK", "SLEEP",
    "UTL_HTTP", "UTL_FILE", "UTL_TCP", "UTL_SMTP", "DBMS_PIPE", "DBMS_SCHEDULER",
    "READ_CSV", "READ_CSV_AUTO", "READ_PARQUET", "PARQUET_SCAN",
    "PARQUET_METADATA", "PARQUET_SCHEMA",
    "READ_JSON", "READ_JSON_AUTO", "READ_JSON_OBJECTS", "READ_TEXT", "READ_BLOB",
    "READ_NDJSON", "READ_NDJSON_AUTO", "READ_NDJSON_OBJECTS",
    "SQLITE_SCAN", "POSTGRES_SCAN", "MYSQL_SCAN",
    "QUERY", "QUERY_TABLE", "ICEBERG_SCAN", "DELTA_SCAN",
    "GLOB", "SNIFF_CSV", "SQLITE_ATTACH", "POSTGRES_ATTACH", "MYSQL_ATTACH",
    "HTTP_REQUEST", "READ_FILES", "REMOTE_QUERY", "AI_QUERY", "EXTERNAL_QUERY",
    "FN_XE_FILE_TARGET_READ_FILE", "FN_GET_AUDIT_FILE", "FN_TRACE_GETTABLE",
    "TS_STAT",
    "DECLARE", "REVERT", "RECONFIGURE", "WRITETEXT", "UPDATETEXT", "WHILE",
    "JAVA_METHOD", "REFLECT", "SECRET",
    "HTTPURITYPE",
    "EXTERNAL_ACCESS", "SYSTEM",
})

_DANGEROUS_QUOTED_PREFIXES = (
    "PG_", "LO_", "XP_", "SP_", "SYSTEM$", "DBLINK", "UTL_", "DBMS_",
)
_GLOBAL_FORBIDDEN_PREFIXES = (
    "PG_", "LO_", "DBLINK", "UTL_", "DBMS_", "SYSTEM$",
)
_DANGEROUS_QUOTED_EXACT = frozenset({
    "LOAD_FILE", "SYS_EXEC", "BENCHMARK", "SLEEP",
    "QUERY_TO_XML", "QUERY_TO_XMLSCHEMA", "QUERY_TO_XML_AND_XMLSCHEMA", "TABLE_TO_XML",
    "SET_CONFIG", "BACKUP", "RESTORE", "DBCC",
    "OPENROWSET", "OPENDATASOURCE", "OPENQUERY",
    "READ_CSV", "READ_CSV_AUTO", "READ_PARQUET", "PARQUET_SCAN",
    "PARQUET_METADATA", "PARQUET_SCHEMA",
    "READ_JSON", "READ_JSON_AUTO", "READ_JSON_OBJECTS", "READ_TEXT", "READ_BLOB",
    "READ_NDJSON", "READ_NDJSON_AUTO", "READ_NDJSON_OBJECTS",
    "SQLITE_SCAN", "POSTGRES_SCAN", "MYSQL_SCAN",
    "QUERY_TABLE", "ICEBERG_SCAN", "DELTA_SCAN",
    "GLOB", "SNIFF_CSV", "SQLITE_ATTACH", "POSTGRES_ATTACH", "MYSQL_ATTACH",
    "HTTP_REQUEST", "READ_FILES", "REMOTE_QUERY", "AI_QUERY", "EXTERNAL_QUERY",
    "FN_XE_FILE_TARGET_READ_FILE", "FN_GET_AUDIT_FILE", "FN_TRACE_GETTABLE",
    "TS_STAT",
    "JAVA_METHOD", "REFLECT", "SECRET", "HTTPURITYPE",
})
_ASCII_UPPER_TRANS = str.maketrans("abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
_DOLLAR_TAG_RE = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$")

_ALLOWED_SHOW_FIRST = frozenset({"TABLES", "SCHEMAS", "DATABASES", "COLUMNS", "VIEWS", "WAREHOUSES"})
_SAFE_IDENT_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_BQ_PROJECT_RE = re.compile(r"^[a-z0-9][a-z0-9-]{4,62}$")


class SQLValidationError(ValueError):
    """Raised when SQL fails read-only validation."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class SQLAdapterError(RuntimeError):
    """Raised on SQL adapter runtime, timeout, or boundary violations."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class SQLQueryResult:
    dialect: str
    columns: Tuple[str, ...]
    rows: Tuple[Tuple[Any, ...], ...]
    truncated: bool = False
    row_count: int = 0
    bytes_scanned: Optional[int] = None
    elapsed_ms: float = 0.0
    masked_with_zeroleak: bool = False


def _ascii_upper(s: str) -> str:
    return s.translate(_ASCII_UPPER_TRANS)


def _emit_quoted_ident_token(ident: str, *, dialect: str = "generic") -> str:
    up = _ascii_upper(ident)
    if up.startswith(_DANGEROUS_QUOTED_PREFIXES) or up in _DANGEROUS_QUOTED_EXACT:
        return up
    if dialect == "duckdb" and any(ch in ident for ch in (".", "/", "\\")):
        return "__QPATH__"
    return "__IDENT__"


def _is_ascii_ws(ch: str) -> bool:
    return ch in (" ", "\t", "\r", "\n")


def _tokenize_readonly_sql(sql: str, dialect: str) -> Tuple[List[str], bool]:
    """
    Single-pass lexical scanner returning `(uppercase_tokens_outside_literals, had_trailing_only_semicolon)`.
    Enforces an explicit dialect subset synchronized identically with `zeroguard-rs/src/g3_runtime.rs`.
    """
    if type(sql) is not str:
        raise SQLValidationError("SQL_INVALID", "SQL query must be a string")
    if not sql or len(sql) > 256_000:
        raise SQLValidationError("SQL_INVALID", "SQL query is empty or exceeds 256 KB limit")
    for ch in sql:
        oc = ord(ch)
        if oc == 0 or (oc < 32 and ch not in ("\t", "\r", "\n")) or oc == 127:
            raise SQLValidationError("SQL_CONTROL_CHAR", "SQL query contains forbidden NUL or control character")

    d = dialect.lower()
    allow_hash_comment = d in ("mysql", "bigquery")
    allow_slash_comment = d == "snowflake"
    mysql_dash_ws = d == "mysql"
    reject_cr_in_line_comment = d == "mysql"
    allow_backslash_sq = d in ("mysql", "bigquery", "snowflake", "databricks", "redshift")
    allow_backslash_dq = d in ("mysql", "bigquery", "databricks")
    allow_backslash_bt = d == "bigquery"
    allow_raw_string = d == "databricks"
    allow_escape_sq = d in ("postgres", "duckdb", "snowflake", "generic")
    allow_triple = d == "bigquery"
    allow_oracle_q = d == "oracle"
    allow_dollar = d in ("postgres", "redshift", "snowflake", "duckdb", "generic")
    allow_nested_comments = d in ("postgres", "redshift", "duckdb", "mssql", "databricks")
    reject_nested_comments = d == "snowflake"
    n = len(sql)
    i = 0
    tokens: List[str] = []
    seen_semicolon = False
    tokens_after_semicolon = False
    prev_was_escape_str = False
    saw_newline_since_escape_str = False

    def _emit_token(tok: str) -> None:
        nonlocal tokens_after_semicolon, prev_was_escape_str, saw_newline_since_escape_str
        if seen_semicolon:
            tokens_after_semicolon = True
        tokens.append(tok)
        if tok != "__STR__":
            prev_was_escape_str = False
            saw_newline_since_escape_str = False

    def _scan_quoted(quote_char: str, allow_bs: bool, allow_double_quote_escape: bool = True) -> str:
        nonlocal i
        i += 1
        closed = False
        buf: List[str] = []
        while i < n:
            c = sql[i]
            if allow_bs and c == "\\":
                if i + 1 >= n:
                    raise SQLValidationError("SQL_UNTERMINATED_LITERAL", "Dangling backslash in quoted literal")
                buf.append(sql[i + 1])
                i += 2
                continue
            if c == quote_char:
                if allow_double_quote_escape and i + 1 < n and sql[i + 1] == quote_char:
                    buf.append(quote_char)
                    i += 2
                    continue
                i += 1
                closed = True
                break
            buf.append(c)
            i += 1
        if not closed:
            raise SQLValidationError("SQL_UNTERMINATED_LITERAL", f"Unterminated {quote_char}-quoted literal")
        return "".join(buf)

    def _scan_triple_quoted(quote_char: str) -> None:
        nonlocal i
        delim = quote_char * 3
        i += 3
        while i < n:
            c = sql[i]
            if c == "\\":
                if i + 1 >= n:
                    raise SQLValidationError("SQL_UNTERMINATED_LITERAL", "Dangling backslash in triple-quoted literal")
                i += 2
                continue
            if sql.startswith(delim, i):
                i += 3
                return
            i += 1
        raise SQLValidationError("SQL_UNTERMINATED_LITERAL", f"Unterminated {delim} triple-quoted literal")

    while i < n:
        ch = sql[i]
        oc = ord(ch)
        if _is_ascii_ws(ch):
            if prev_was_escape_str and ch in ("\r", "\n"):
                saw_newline_since_escape_str = True
            i += 1
            continue
        if oc > 127:
            raise SQLValidationError("SQL_NON_ASCII_TOKEN", "Ambiguous unquoted non-ASCII character outside literal/comment")
        # Line comment: -- (terminated at LF/CR; MySQL rejects bare CR & requires following ASCII ws/EOF)
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            is_comment = True
            if mysql_dash_ws and i + 2 < n and not _is_ascii_ws(sql[i + 2]):
                is_comment = False
            if is_comment:
                i += 2
                while i < n and sql[i] != "\n":
                    if sql[i] == "\r":
                        if reject_cr_in_line_comment:
                            raise SQLValidationError("SQL_FORBIDDEN_COMMENT", "Bare CR inside MySQL line comment is forbidden")
                        break
                    i += 1
                continue
        # Snowflake // line comment (terminated at LF or CR)
        if allow_slash_comment and ch == "/" and i + 1 < n and sql[i + 1] == "/":
            i += 2
            while i < n and sql[i] not in ("\n", "\r"):
                i += 1
            continue
        # MySQL / BigQuery # line comment (MySQL rejects bare CR)
        if allow_hash_comment and ch == "#":
            i += 1
            while i < n and sql[i] != "\n":
                if sql[i] == "\r":
                    if reject_cr_in_line_comment:
                        raise SQLValidationError("SQL_FORBIDDEN_COMMENT", "Bare CR inside MySQL # comment is forbidden")
                    break
                i += 1
            continue
        # Block comment: /* ... */ (forbid /*!, /*+, /*M! executable/hint comments; handle nesting)
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            if i + 2 < n and sql[i + 2] in ("!", "+"):
                raise SQLValidationError("SQL_FORBIDDEN_COMMENT", "Conditional/hint block comments (/*!, /*+) are forbidden")
            if i + 3 < n and sql[i + 2] in ("M", "m") and sql[i + 3] == "!":
                raise SQLValidationError("SQL_FORBIDDEN_COMMENT", "MariaDB executable block comment (/*M!) is forbidden")
            i += 2
            depth = 1
            while i + 1 < n and depth > 0:
                if sql[i] == "/" and sql[i + 1] == "*":
                    if i + 2 < n and sql[i + 2] in ("!", "+"):
                        raise SQLValidationError("SQL_FORBIDDEN_COMMENT", "Nested conditional/hint block comments are forbidden")
                    if i + 3 < n and sql[i + 2] in ("M", "m") and sql[i + 3] == "!":
                        raise SQLValidationError("SQL_FORBIDDEN_COMMENT", "Nested MariaDB executable block comment is forbidden")
                    if reject_nested_comments:
                        raise SQLValidationError("SQL_FORBIDDEN_COMMENT", "Ambiguous nested block comment opener is forbidden")
                    if allow_nested_comments:
                        depth += 1
                        i += 2
                        continue
                if sql[i] == "*" and sql[i + 1] == "/":
                    depth -= 1
                    i += 2
                    continue
                i += 1
            if depth != 0:
                raise SQLValidationError("SQL_UNTERMINATED_COMMENT", "Unterminated /* block comment")
            continue
        if ch == ";":
            if seen_semicolon:
                raise SQLValidationError("SQL_MULTI_STATEMENT", "Multiple semicolons / statements are forbidden")
            seen_semicolon = True
            i += 1
            continue
        # PostgreSQL Unicode escaped identifiers/strings U&"..." / U&'...'
        if ch in ("U", "u") and i + 2 < n and sql[i + 1] == "&" and sql[i + 2] in ('"', "'"):
            raise SQLValidationError("SQL_FORBIDDEN_SYNTAX", "Unicode-escaped identifiers/strings (U&...) are forbidden")
        # Oracle national-char alternative quoting nq'[...]' / NQ'[...]'
        if allow_oracle_q and ch in ("n", "N") and i + 2 < n and sql[i + 1] in ("q", "Q") and sql[i + 2] == "'":
            raise SQLValidationError("SQL_FORBIDDEN_SYNTAX", "Oracle nq'...' alternative quoting is forbidden")
        # Databricks raw string literals r'...' / R'...' / r"..." / R"..." (no backslash OR doubled-quote escapes)
        if allow_raw_string and ch in ("r", "R") and i + 1 < n and sql[i + 1] in ("'", '"'):
            qchar = sql[i + 1]
            i += 1
            _scan_quoted(qchar, False, allow_double_quote_escape=False)
            _emit_token("__STR__")
            continue
        # Escape string E'...' / e'...' (postgres, duckdb, snowflake, generic)
        if allow_escape_sq and ch in ("E", "e") and i + 1 < n and sql[i + 1] == "'":
            i += 1
            _scan_quoted("'", True)
            _emit_token("__STR__")
            prev_was_escape_str = True
            saw_newline_since_escape_str = False
            continue
        # Oracle alternative quoting q'[...]' / Q'[...]'
        if allow_oracle_q and ch in ("q", "Q") and i + 1 < n and sql[i + 1] == "'":
            if i + 2 >= n:
                raise SQLValidationError("SQL_UNTERMINATED_LITERAL", "Unterminated Oracle q-quote literal")
            opener = sql[i + 2]
            if ord(opener) <= 32 or ord(opener) >= 127:
                raise SQLValidationError("SQL_UNTERMINATED_LITERAL", "Invalid Oracle q-quote delimiter")
            closer = {"[": "]", "(": ")", "{": "}", "<": ">"}.get(opener, opener)
            end_marker = closer + "'"
            end_idx = sql.find(end_marker, i + 3)
            if end_idx == -1:
                raise SQLValidationError("SQL_UNTERMINATED_LITERAL", "Unterminated Oracle q-quote literal")
            i = end_idx + 2
            _emit_token("__STR__")
            continue
        # BigQuery triple-quoted string literals '''...''' / """..."""
        if allow_triple and ch in ("'", '"') and i + 2 < n and sql[i + 1] == ch and sql[i + 2] == ch:
            _scan_triple_quoted(ch)
            _emit_token("__STR__")
            continue
        if ch == "'":
            # Postgres/DuckDB newline-separated continuation after E'...' stays in escape mode!
            if allow_escape_sq and prev_was_escape_str and saw_newline_since_escape_str:
                raise SQLValidationError("SQL_FORBIDDEN_SYNTAX", "Multiline string continuation after E'...' is forbidden")
            _scan_quoted("'", allow_backslash_sq)
            _emit_token("__STR__")
            continue
        # Dollar-quoted string literal $tag$...$tag$ (positional regex, cannot attach to preceding ident char)
        if allow_dollar and ch == "$":
            prev_is_ident = i > 0 and (
                (sql[i - 1].isascii() and (sql[i - 1].isalnum() or sql[i - 1] in ("_", "$")))
                or ord(sql[i - 1]) > 127
            )
            if not prev_is_ident:
                m = _DOLLAR_TAG_RE.match(sql, i)
                if m:
                    delim = m.group(0)
                    end_idx = sql.find(delim, m.end())
                    if end_idx == -1:
                        raise SQLValidationError("SQL_UNTERMINATED_LITERAL", "Unterminated dollar-quoted literal")
                    i = end_idx + len(delim)
                    _emit_token("__STR__")
                    continue
            i += 1
            _emit_token("$")
            continue
        if ch == '"':
            ident = _scan_quoted('"', allow_backslash_dq)
            if allow_backslash_dq:
                _emit_token("__STR__")
            else:
                _emit_token(_emit_quoted_ident_token(ident, dialect=d))
            continue
        if ch == "`":
            ident = _scan_quoted("`", allow_backslash_bt)
            _emit_token(_emit_quoted_ident_token(ident, dialect=d))
            continue
        if ch == "[" and d in ("mssql", "generic"):
            i += 1
            closed = False
            buf = []
            while i < n:
                c = sql[i]
                if c == "]":
                    if i + 1 < n and sql[i + 1] == "]":
                        buf.append("]")
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                buf.append(c)
                i += 1
            if not closed:
                raise SQLValidationError("SQL_UNTERMINATED_LITERAL", "Unterminated bracket identifier")
            _emit_token(_emit_quoted_ident_token("".join(buf), dialect=d))
            continue
        if ("A" <= ch <= "Z") or ("a" <= ch <= "z") or ch == "_":
            start = i
            i += 1
            while i < n:
                c = sql[i]
                if ("A" <= c <= "Z") or ("a" <= c <= "z") or ("0" <= c <= "9") or c in ("_", "$"):
                    i += 1
                else:
                    break
            _emit_token(_ascii_upper(sql[start:i]))
            continue
        if "0" <= ch <= "9":
            # Strict numeric grammar: reject digits immediately glued to identifier letters (e.g. MSSQL `1DELETE`)
            has_dot = False
            while i < n and (("0" <= sql[i] <= "9") or (sql[i] == "." and not has_dot)):
                if sql[i] == ".":
                    has_dot = True
                i += 1
            # Optional scientific exponent [eE][+-]?[0-9]+
            if i < n and sql[i] in ("e", "E"):
                j = i + 1
                if j < n and sql[j] in ("+", "-"):
                    j += 1
                if j < n and "0" <= sql[j] <= "9":
                    i = j
                    while i < n and "0" <= sql[i] <= "9":
                        i += 1
            if i < n and (("A" <= sql[i] <= "Z") or ("a" <= sql[i] <= "z") or sql[i] == "_"):
                raise SQLValidationError("SQL_FORBIDDEN_SYNTAX", "Numeric literal immediately followed by identifier character is forbidden")
            _emit_token("__NUM__")
            continue
        _emit_token(ch)
        i += 1

    if tokens_after_semicolon:
        raise SQLValidationError("SQL_MULTI_STATEMENT", "Statements after ';' are forbidden")
    return tokens, seen_semicolon


def validate_readonly_sql(
    sql: str,
    dialect: str = "generic",
    *,
    allow_show: bool = False,
) -> str:
    """
    Validates that `sql` is a single read-only query (`SELECT`, `WITH`, `EXPLAIN SELECT|WITH`,
    or optional `SHOW`). Returns the stripped query on success, or raises `SQLValidationError`.
    """
    if type(dialect) is not str or not dialect.isascii():
        raise SQLValidationError("SQL_UNSUPPORTED_DIALECT", f"Unsupported SQL dialect: {dialect!r}")
    d = dialect.lower()
    if d not in SUPPORTED_SQL_DIALECTS:
        raise SQLValidationError("SQL_UNSUPPORTED_DIALECT", f"Unsupported SQL dialect: {dialect!r}")
    tokens, _had_semi = _tokenize_readonly_sql(sql, d)
    if not tokens:
        raise SQLValidationError("SQL_EMPTY", "SQL query contains no executable tokens")

    first = tokens[0]
    if first in ("SELECT", "WITH"):
        pass
    elif first == "EXPLAIN":
        if len(tokens) < 2 or tokens[1] not in ("SELECT", "WITH"):
            raise SQLValidationError("SQL_NON_READONLY", "EXPLAIN is permitted only for SELECT or WITH statements")
        if len(tokens) >= 2 and tokens[1] == "ANALYZE":
            raise SQLValidationError("SQL_NON_READONLY", "EXPLAIN ANALYZE is forbidden")
    elif first == "SHOW" and allow_show:
        if len(tokens) < 2 or tokens[1] not in _ALLOWED_SHOW_FIRST:
            raise SQLValidationError("SQL_NON_READONLY", f"SHOW target {tokens[1] if len(tokens) > 1 else ''!r} is not allowlisted")
    else:
        raise SQLValidationError("SQL_NON_READONLY", f"Statement starting with {first!r} is forbidden (read-only SELECT/WITH only)")

    # Scan EVERY token for forbidden DDL/DML/DCL/file/proc/prefix calls
    _from_clause_end = frozenset({
        "WHERE", "GROUP", "ORDER", "HAVING", "LIMIT", "OFFSET",
        "UNION", "INTERSECT", "EXCEPT", "SELECT", "WITH", "QUALIFY",
        "WINDOW", "FETCH", "ON", "USING", "VALUES", "SET",
    })
    from_stack: List[bool] = [False]
    _call_only_safe = frozenset({"REPLACE", "GET"})
    _ident_safe_not_stmt_start = frozenset({"QUERY", "RELEASE", "START"})
    for idx, tok in enumerate(tokens):
        nxt = tokens[idx + 1] if idx + 1 < len(tokens) else ""
        # Context-aware analytics allowance:
        # 1) REPLACE(...) and GET(...) in scalar/JSON function-call position
        if tok in _call_only_safe and idx > 0 and nxt == "(":
            continue
        # 2) Column/alias identifiers QUERY, RELEASE, START when NOT function-call, statement-leading, or TCL
        if tok in _ident_safe_not_stmt_start and idx > 0 and nxt not in ("(", "TRANSACTION", "SAVEPOINT"):
            continue
        if tok in _FORBIDDEN_SQL_KEYWORDS:
            raise SQLValidationError("SQL_FORBIDDEN_KEYWORD", f"Forbidden SQL keyword/function: {tok}")
        if tok.startswith(_GLOBAL_FORBIDDEN_PREFIXES):
            raise SQLValidationError("SQL_FORBIDDEN_KEYWORD", f"Forbidden SQL prefix function: {tok}")
        if d == "mssql" and tok.startswith(("XP_", "SP_")):
            raise SQLValidationError("SQL_FORBIDDEN_KEYWORD", f"Forbidden MSSQL extended/system procedure: {tok}")
        if d == "duckdb":
            if tok == "(":
                from_stack.append(False)
            elif tok == ")":
                if len(from_stack) > 1:
                    from_stack.pop()
            elif tok in ("FROM", "JOIN"):
                from_stack[-1] = True
            elif tok in _from_clause_end:
                from_stack[-1] = False
            elif from_stack[-1] and tok in ("__STR__", "__QPATH__"):
                raise SQLValidationError("SQL_FORBIDDEN_KEYWORD", "DuckDB path-as-table literal or quoted path in FROM/JOIN is forbidden")

    return sql.strip()


def _mask_cell_recursive(val: Any, masker: Any, trace_id: str) -> Any:
    if isinstance(val, str):
        return masker.mask(val, trace_id).redacted_transport
    if isinstance(val, (bytes, bytearray)):
        return f"<bytes:{len(val)}>"
    if isinstance(val, list):
        return [_mask_cell_recursive(x, masker, trace_id) for x in val]
    if isinstance(val, tuple):
        return tuple(_mask_cell_recursive(x, masker, trace_id) for x in val)
    if isinstance(val, dict):
        return {
            (masker.mask(k, trace_id).redacted_transport if isinstance(k, str) else k): _mask_cell_recursive(v, masker, trace_id)
            for k, v in val.items()
        }
    return val


def _mask_rows_if_enabled(
    columns: Sequence[str],
    rows: Sequence[Sequence[Any]],
    masker: Optional[Any],
    trace_id: str,
    max_bytes: int,
) -> Tuple[Tuple[str, ...], Tuple[Tuple[Any, ...], ...], bool]:
    masked_cols: List[str] = []
    total_bytes = 0
    for c in columns:
        col_str = str(c)
        if masker is not None:
            col_str = masker.mask(col_str, trace_id).redacted_transport
        total_bytes += len(col_str.encode("utf-8", errors="replace"))
        if total_bytes > max_bytes:
            return tuple(masked_cols), (), True
        masked_cols.append(col_str)
    out_cols = tuple(masked_cols)
    out_rows: List[Tuple[Any, ...]] = []
    for row in rows:
        cells: List[Any] = []
        for val in row:
            if masker is not None:
                val_out = _mask_cell_recursive(val, masker, trace_id)
            elif isinstance(val, (bytes, bytearray)):
                val_out = f"<bytes:{len(val)}>"
            else:
                val_out = val
            total_bytes += len(str(val_out).encode("utf-8", errors="replace"))
            if total_bytes > max_bytes:
                return out_cols, tuple(out_rows), True
            cells.append(val_out)
        out_rows.append(tuple(cells))
    return out_cols, tuple(out_rows), False


class SQLReadOnlyAdapter(Protocol):
    dialect: str

    def execute(self, sql: str, params: Optional[Sequence[Any]] = None) -> SQLQueryResult:
        ...


class SQLiteReadOnlyAdapter:
    """Hardened read-only SQLite adapter (`?mode=ro`, `query_only=ON`, timeout, symlink reject, ZeroLeak)."""

    dialect = "sqlite"

    def __init__(
        self,
        db_path: str,
        *,
        allowed_root: Optional[str] = None,
        max_rows: int = 1000,
        max_bytes: int = 2 * 1024 * 1024,
        timeout_s: float = 5.0,
        masker: Optional[Any] = None,
        trace_id: str = "sql-sqlite",
    ):
        if type(db_path) is not str or not db_path:
            raise SQLAdapterError("SQL_PATH_DENIED", "db_path must be a non-empty string")
        if ".." in Path(db_path).parts:
            raise SQLAdapterError("SQL_PATH_DENIED", "db_path must not contain '..' traversal")
        if os.path.islink(db_path):
            raise SQLAdapterError("SQL_PATH_DENIED", "Refusing symlinked SQLite database path")
        resolved = os.path.realpath(db_path)
        if allowed_root is not None:
            root_real = os.path.realpath(allowed_root)
            if not (resolved == root_real or resolved.startswith(root_real + os.sep)):
                raise SQLAdapterError("SQL_PATH_DENIED", "db_path escapes allowed_root")
        self.db_path = resolved
        self.max_rows = int(max_rows)
        self.max_bytes = int(max_bytes)
        self.timeout_s = float(timeout_s)
        self.masker = masker
        self.trace_id = trace_id

    def execute(self, sql: str, params: Optional[Sequence[Any]] = None) -> SQLQueryResult:
        clean_sql = validate_readonly_sql(sql, dialect="sqlite")
        t0 = time.perf_counter()
        uri = f"file:{quote(self.db_path, safe='/')}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=self.timeout_s)
        try:
            conn.execute("PRAGMA query_only=ON;")
            deadline = time.monotonic() + self.timeout_s
            timed_out = False

            def _progress() -> int:
                nonlocal timed_out
                if time.monotonic() >= deadline:
                    timed_out = True
                    return 1
                return 0

            conn.set_progress_handler(_progress, 10_000)
            cur = conn.execute(clean_sql, tuple(params or ()))
            cols = tuple(d[0] for d in (cur.description or ()))
            raw_rows = cur.fetchmany(self.max_rows + 1)
            if timed_out:
                raise SQLAdapterError("SQL_TIMEOUT", f"SQLite query exceeded {self.timeout_s}s timeout")
            truncated = len(raw_rows) > self.max_rows
            if truncated:
                raw_rows = raw_rows[: self.max_rows]
            masked_cols, masked_rows, byte_trunc = _mask_rows_if_enabled(cols, raw_rows, self.masker, self.trace_id, self.max_bytes)
            elapsed = (time.perf_counter() - t0) * 1000.0
            return SQLQueryResult(
                dialect=self.dialect,
                columns=masked_cols,
                rows=masked_rows,
                truncated=truncated or byte_trunc,
                row_count=len(masked_rows),
                elapsed_ms=elapsed,
                masked_with_zeroleak=self.masker is not None,
            )
        except sqlite3.OperationalError as exc:
            if "interrupted" in str(exc).lower():
                raise SQLAdapterError("SQL_TIMEOUT", f"SQLite query exceeded {self.timeout_s}s timeout") from exc
            raise SQLAdapterError("SQL_EXEC_ERROR", "SQLite read-only execution error") from exc
        finally:
            conn.close()


_PEP249_READONLY_PREAMBLE: Dict[str, Tuple[str, ...]] = {
    "postgres": ("SET TRANSACTION READ ONLY", "SET LOCAL statement_timeout = {timeout_ms}"),
    "redshift": ("SET TRANSACTION READ ONLY", "SET statement_timeout TO {timeout_ms}"),
    "mysql": ("SET TRANSACTION READ ONLY", "SET SESSION max_execution_time = {timeout_ms}"),
    "mssql": ("SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED", "SET LOCK_TIMEOUT {timeout_ms}"),
    "oracle": ("SET TRANSACTION READ ONLY",),
    "snowflake": ("ALTER SESSION SET STATEMENT_TIMEOUT_IN_SECONDS = {timeout_s}",),
    "databricks": (),
    "duckdb": (),
    "generic": (),
}


class PEP249ReadOnlyAdapter:
    """
    Dependency-free PEP-249 DB-API 2.0 read-only adapter supporting:
    postgres, redshift, snowflake, databricks, mssql, oracle, mysql, duckdb.
    Always rolls back in `finally` to guarantee zero side effects.
    """

    def __init__(
        self,
        conn_factory: Callable[[], Any],
        dialect: str = "postgres",
        *,
        max_rows: int = 1000,
        max_bytes: int = 2 * 1024 * 1024,
        timeout_s: float = 5.0,
        allow_show: bool = False,
        apply_preamble: bool = True,
        close_conn: bool = True,
        masker: Optional[Any] = None,
        trace_id: str = "sql-pep249",
    ):
        d = dialect.lower()
        if d not in SUPPORTED_SQL_DIALECTS:
            raise ValueError(f"Unsupported dialect: {dialect!r}")
        self.conn_factory = conn_factory
        self.dialect = d
        self.max_rows = int(max_rows)
        self.max_bytes = int(max_bytes)
        self.timeout_s = float(timeout_s)
        self.allow_show = allow_show
        self.apply_preamble = apply_preamble
        self.close_conn = bool(close_conn)
        self.masker = masker
        self.trace_id = trace_id

    def execute(self, sql: str, params: Optional[Sequence[Any]] = None) -> SQLQueryResult:
        clean_sql = validate_readonly_sql(sql, dialect=self.dialect, allow_show=self.allow_show)
        t0 = time.perf_counter()
        conn = self.conn_factory()
        cur = None
        rollback_err: Optional[Exception] = None
        try:
            if self.apply_preamble and self.dialect in ("postgres", "redshift", "mysql", "oracle"):
                if getattr(conn, "autocommit", None) is True:
                    try:
                        conn.autocommit = False
                    except Exception as exc:
                        raise SQLAdapterError("SQL_READONLY_VIOLATION", f"Cannot disable autocommit for {self.dialect}") from exc
                    if getattr(conn, "autocommit", None) is True:
                        raise SQLAdapterError("SQL_READONLY_VIOLATION", f"autocommit remained True for {self.dialect}")
            cur = conn.cursor()
            if self.apply_preamble:
                t_ms = max(1, int(self.timeout_s * 1000))
                t_sec = max(1, int(self.timeout_s))
                for stmt in _PEP249_READONLY_PREAMBLE.get(self.dialect, ()):
                    cur.execute(stmt.format(timeout_ms=t_ms, timeout_s=t_sec))
            if params:
                cur.execute(clean_sql, tuple(params))
            else:
                cur.execute(clean_sql)
            cols = tuple(d[0] for d in (cur.description or ()))
            raw_rows = cur.fetchmany(self.max_rows + 1)
            truncated = len(raw_rows) > self.max_rows
            if truncated:
                raw_rows = raw_rows[: self.max_rows]
            masked_cols, masked_rows, byte_trunc = _mask_rows_if_enabled(cols, raw_rows, self.masker, self.trace_id, self.max_bytes)
            elapsed = (time.perf_counter() - t0) * 1000.0
            return SQLQueryResult(
                dialect=self.dialect,
                columns=masked_cols,
                rows=masked_rows,
                truncated=truncated or byte_trunc,
                row_count=len(masked_rows),
                elapsed_ms=elapsed,
                masked_with_zeroleak=self.masker is not None,
            )
        finally:
            if cur is not None:
                try:
                    cur.close()
                except Exception:
                    pass
            try:
                conn.rollback()
            except Exception as exc:
                rollback_err = exc
            if self.close_conn and hasattr(conn, "close"):
                try:
                    conn.close()
                except Exception:
                    pass
            if rollback_err is not None and not isinstance(rollback_err, AttributeError):
                import sys as _sys
                if _sys.exc_info()[0] is None:
                    raise SQLAdapterError("SQL_ROLLBACK_FAILED", "Read-only transaction rollback failed") from rollback_err


class SnowflakeSQLAPIAdapter:
    """
    Pure-stdlib Snowflake SQL REST API v2 adapter (`POST /api/v2/statements`)
    routed exclusively through Gate G2 `PinnedEgressHTTPAdapter`.
    """

    dialect = "snowflake"

    def __init__(
        self,
        *,
        account_host: str,
        egress_adapter: Any,
        auth_headers_fn: Callable[[], Dict[str, str]],
        warehouse: Optional[str] = None,
        database: Optional[str] = None,
        schema: Optional[str] = None,
        role: Optional[str] = None,
        max_rows: int = 1000,
        max_bytes: int = 2 * 1024 * 1024,
        timeout_s: int = 30,
        allow_show: bool = False,
        masker: Optional[Any] = None,
        trace_id: str = "sql-snowflake",
    ):
        if not account_host or not _SAFE_IDENT_RE.fullmatch(account_host):
            raise ValueError(f"Invalid Snowflake account_host: {account_host!r}")
        self.url = f"https://{account_host}/api/v2/statements"
        self.egress_adapter = egress_adapter
        self.auth_headers_fn = auth_headers_fn
        self.warehouse = warehouse
        self.database = database
        self.schema = schema
        self.role = role
        self.max_rows = int(max_rows)
        self.max_bytes = int(max_bytes)
        self.timeout_s = int(timeout_s)
        self.allow_show = allow_show
        self.masker = masker
        self.trace_id = trace_id

    def execute(self, sql: str, params: Optional[Sequence[Any]] = None) -> SQLQueryResult:
        clean_sql = validate_readonly_sql(sql, dialect="snowflake", allow_show=self.allow_show)
        t0 = time.perf_counter()
        payload: Dict[str, Any] = {
            "statement": clean_sql,
            "timeout": self.timeout_s,
            "parameters": {"ROWS_PER_RESULTSET": self.max_rows},
        }
        if self.warehouse:
            payload["warehouse"] = self.warehouse
        if self.database:
            payload["database"] = self.database
        if self.schema:
            payload["schema"] = self.schema
        if self.role:
            payload["role"] = self.role
        if params:
            def _sf_bind(val: Any) -> Dict[str, str]:
                if isinstance(val, bool):
                    return {"type": "BOOLEAN", "value": "true" if val else "false"}
                if isinstance(val, int):
                    return {"type": "FIXED", "value": str(val)}
                if isinstance(val, float):
                    return {"type": "REAL", "value": str(val)}
                return {"type": "TEXT", "value": str(val)}
            payload["bindings"] = {
                str(idx + 1): _sf_bind(val)
                for idx, val in enumerate(params)
            }
        headers = dict(self.auth_headers_fn())
        headers["Content-Type"] = "application/json"
        headers["Accept"] = "application/json"
        resp = self.egress_adapter.request(
            "POST",
            self.url,
            headers=headers,
            body=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
        )
        if resp.status == 202:
            # Bounded async polling for warehouse auto-resume / long queries
            data_p = json.loads(resp.body.decode("utf-8")) if resp.body else {}
            status_url = data_p.get("statementStatusUrl")
            if status_url:
                from urllib.parse import urljoin
                poll_url = urljoin(self.url, str(status_url))
                deadline_p = time.monotonic() + max(1.0, float(self.timeout_s))
                while time.monotonic() < deadline_p:
                    time.sleep(0.25)
                    pr = self.egress_adapter.request("GET", poll_url, headers=headers)
                    if pr.status == 200:
                        resp = pr
                        break
                    if pr.status != 202:
                        raise SQLAdapterError("SQL_UPSTREAM_ERROR", f"Snowflake poll returned HTTP {pr.status}")
            if resp.status == 202:
                raise SQLAdapterError("SQL_QUERY_INCOMPLETE", "Snowflake query still executing asynchronously (HTTP 202)")
        if resp.status < 200 or resp.status >= 300:
            raise SQLAdapterError("SQL_UPSTREAM_ERROR", f"Snowflake SQL API returned HTTP {resp.status}")
        data = json.loads(resp.body.decode("utf-8"))
        if data.get("code") not in (None, "090001") and data.get("statementStatusUrl") and "data" not in data:
            raise SQLAdapterError("SQL_QUERY_INCOMPLETE", "Snowflake query did not return terminal inline data")
        meta = data.get("resultSetMetaData", {})
        row_type = meta.get("rowType", [])
        cols = tuple(str(c.get("name", "")) for c in row_type)
        raw_rows = list(data.get("data", []))
        part_info = meta.get("partitionInfo", [])
        has_extra_partitions = isinstance(part_info, list) and len(part_info) > 1
        truncated = len(raw_rows) >= self.max_rows or has_extra_partitions
        if len(raw_rows) > self.max_rows:
            raw_rows = raw_rows[: self.max_rows]
        masked_cols, masked_rows, byte_trunc = _mask_rows_if_enabled(cols, raw_rows, self.masker, self.trace_id, self.max_bytes)
        elapsed = (time.perf_counter() - t0) * 1000.0
        return SQLQueryResult(
            dialect=self.dialect,
            columns=masked_cols,
            rows=masked_rows,
            truncated=truncated or byte_trunc,
            row_count=len(masked_rows),
            elapsed_ms=elapsed,
            masked_with_zeroleak=self.masker is not None,
        )


class BigQueryRESTAdapter:
    """
    Pure-stdlib Google BigQuery REST API adapter (`POST /bigquery/v2/projects/{project}/queries`)
    routed exclusively through Gate G2 `PinnedEgressHTTPAdapter`.
    Always forces `useLegacySql: false` and `maximumBytesBilled`.
    """

    dialect = "bigquery"

    def __init__(
        self,
        *,
        project_id: str,
        egress_adapter: Any,
        auth_headers_fn: Callable[[], Dict[str, str]],
        api_host: str = "bigquery.googleapis.com",
        maximum_bytes_billed: int = 100 * 1024 * 1024,
        max_rows: int = 1000,
        max_bytes: int = 2 * 1024 * 1024,
        timeout_ms: int = 10_000,
        allow_show: bool = False,
        dry_run_validate: bool = False,
        masker: Optional[Any] = None,
        trace_id: str = "sql-bigquery",
    ):
        if not _BQ_PROJECT_RE.fullmatch(project_id):
            raise ValueError(f"Invalid BigQuery project_id: {project_id!r}")
        if not _SAFE_IDENT_RE.fullmatch(api_host):
            raise ValueError(f"Invalid BigQuery api_host: {api_host!r}")
        if type(maximum_bytes_billed) is not int or maximum_bytes_billed <= 0:
            raise ValueError("maximum_bytes_billed must be a positive int")
        self.project_id = project_id
        self.url = f"https://{api_host}/bigquery/v2/projects/{project_id}/queries"
        self.egress_adapter = egress_adapter
        self.auth_headers_fn = auth_headers_fn
        self.maximum_bytes_billed = maximum_bytes_billed
        self.max_rows = int(max_rows)
        self.max_bytes = int(max_bytes)
        self.timeout_ms = int(timeout_ms)
        self.allow_show = allow_show
        self.dry_run_validate = bool(dry_run_validate)
        self.masker = masker
        self.trace_id = trace_id

    def execute(self, sql: str, params: Optional[Sequence[Any]] = None) -> SQLQueryResult:
        clean_sql = validate_readonly_sql(sql, dialect="bigquery", allow_show=self.allow_show)
        t0 = time.perf_counter()
        payload: Dict[str, Any] = {
            "query": clean_sql,
            "useLegacySql": False,
            "maxResults": self.max_rows,
            "timeoutMs": self.timeout_ms,
            "maximumBytesBilled": str(self.maximum_bytes_billed),
        }
        if params:
            payload["parameterMode"] = "POSITIONAL"
            payload["queryParameters"] = [
                {"parameterType": {"type": "STRING"}, "parameterValue": {"value": str(v)}}
                for v in params
            ]
        headers = dict(self.auth_headers_fn())
        headers["Content-Type"] = "application/json"
        headers["Accept"] = "application/json"
        if self.dry_run_validate:
            dry_payload = dict(payload)
            dry_payload["dryRun"] = True
            dry_resp = self.egress_adapter.request(
                "POST",
                self.url,
                headers=headers,
                body=json.dumps(dry_payload, separators=(",", ":")).encode("utf-8"),
            )
            if dry_resp.status < 200 or dry_resp.status >= 300:
                raise SQLAdapterError("SQL_UPSTREAM_ERROR", f"BigQuery dry-run returned HTTP {dry_resp.status}")
            dry_data = json.loads(dry_resp.body.decode("utf-8"))
            stmt_type = (dry_data.get("statistics", {}).get("query", {}) or {}).get("statementType")
            if stmt_type is not None and stmt_type != "SELECT":
                raise SQLAdapterError("SQL_NON_READONLY", f"BigQuery dry-run statementType={stmt_type!r} is not SELECT")
        resp = self.egress_adapter.request(
            "POST",
            self.url,
            headers=headers,
            body=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
        )
        if resp.status < 200 or resp.status >= 300:
            raise SQLAdapterError("SQL_UPSTREAM_ERROR", f"BigQuery API returned HTTP {resp.status}")
        data = json.loads(resp.body.decode("utf-8"))
        if data.get("jobComplete") is False:
            raise SQLAdapterError("SQL_QUERY_INCOMPLETE", "BigQuery job did not complete within timeout")
        fields = data.get("schema", {}).get("fields", [])
        cols = tuple(str(f.get("name", "")) for f in fields)
        raw_rows = [[cell.get("v") for cell in r.get("f", [])] for r in data.get("rows", [])]
        truncated = len(raw_rows) > self.max_rows or bool(data.get("pageToken"))
        if len(raw_rows) > self.max_rows:
            raw_rows = raw_rows[: self.max_rows]
        bytes_scanned_raw = data.get("totalBytesProcessed")
        bytes_scanned = int(bytes_scanned_raw) if isinstance(bytes_scanned_raw, (int, str)) and str(bytes_scanned_raw).isdigit() else None
        masked_cols, masked_rows, byte_trunc = _mask_rows_if_enabled(cols, raw_rows, self.masker, self.trace_id, self.max_bytes)
        elapsed = (time.perf_counter() - t0) * 1000.0
        return SQLQueryResult(
            dialect=self.dialect,
            columns=masked_cols,
            rows=masked_rows,
            truncated=truncated or byte_trunc,
            row_count=len(masked_rows),
            bytes_scanned=bytes_scanned,
            elapsed_ms=elapsed,
            masked_with_zeroleak=self.masker is not None,
        )


class DatabricksSQLAPIAdapter:
    """
    Pure-stdlib Databricks SQL Statement Execution API adapter (`POST /api/2.0/sql/statements`)
    routed exclusively through Gate G2 `PinnedEgressHTTPAdapter`.
    """

    dialect = "databricks"

    def __init__(
        self,
        *,
        workspace_host: str,
        warehouse_id: str,
        egress_adapter: Any,
        auth_headers_fn: Callable[[], Dict[str, str]],
        catalog: Optional[str] = None,
        schema: Optional[str] = None,
        max_rows: int = 1000,
        max_bytes: int = 2 * 1024 * 1024,
        wait_timeout_s: int = 30,
        allow_show: bool = False,
        masker: Optional[Any] = None,
        trace_id: str = "sql-databricks",
    ):
        if not workspace_host or not _SAFE_IDENT_RE.fullmatch(workspace_host):
            raise ValueError(f"Invalid Databricks workspace_host: {workspace_host!r}")
        if not warehouse_id or not _SAFE_IDENT_RE.fullmatch(warehouse_id):
            raise ValueError(f"Invalid Databricks warehouse_id: {warehouse_id!r}")
        self.url = f"https://{workspace_host}/api/2.0/sql/statements"
        self.warehouse_id = warehouse_id
        self.egress_adapter = egress_adapter
        self.auth_headers_fn = auth_headers_fn
        self.catalog = catalog
        self.schema = schema
        self.max_rows = int(max_rows)
        self.max_bytes = int(max_bytes)
        self.wait_timeout_s = max(5, min(50, int(wait_timeout_s)))
        self.allow_show = allow_show
        self.masker = masker
        self.trace_id = trace_id

    def execute(self, sql: str, params: Optional[Sequence[Any]] = None) -> SQLQueryResult:
        clean_sql = validate_readonly_sql(sql, dialect="databricks", allow_show=self.allow_show)
        t0 = time.perf_counter()
        payload: Dict[str, Any] = {
            "warehouse_id": self.warehouse_id,
            "statement": clean_sql,
            "row_limit": self.max_rows,
            "wait_timeout": f"{self.wait_timeout_s}s",
            "disposition": "INLINE",
            "format": "JSON_ARRAY",
        }
        if self.catalog:
            payload["catalog"] = self.catalog
        if self.schema:
            payload["schema"] = self.schema
        if params:
            payload["parameters"] = [
                {"name": f"p{idx}", "value": str(v), "type": "STRING"}
                for idx, v in enumerate(params)
            ]
        headers = dict(self.auth_headers_fn())
        headers["Content-Type"] = "application/json"
        headers["Accept"] = "application/json"
        resp = self.egress_adapter.request(
            "POST",
            self.url,
            headers=headers,
            body=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
        )
        if resp.status < 200 or resp.status >= 300:
            raise SQLAdapterError("SQL_UPSTREAM_ERROR", f"Databricks SQL API returned HTTP {resp.status}")
        data = json.loads(resp.body.decode("utf-8"))
        st_state = (data.get("status") or {}).get("state")
        if st_state is not None and st_state != "SUCCEEDED":
            raise SQLAdapterError("SQL_QUERY_INCOMPLETE", f"Databricks statement state is {st_state!r}, not SUCCEEDED")
        manifest = data.get("manifest", {})
        result_obj = data.get("result", {})
        schema_cols = manifest.get("schema", {}).get("columns", [])
        cols = tuple(str(c.get("name", "")) for c in schema_cols)
        raw_rows = list(result_obj.get("data_array", []))
        total_chunks = int(manifest.get("total_chunk_count", 1) or 1)
        has_more_chunks = total_chunks > 1 or result_obj.get("next_chunk_index") is not None
        truncated = bool(manifest.get("truncated", False)) or has_more_chunks or len(raw_rows) > self.max_rows
        if len(raw_rows) > self.max_rows:
            raw_rows = raw_rows[: self.max_rows]
        masked_cols, masked_rows, byte_trunc = _mask_rows_if_enabled(cols, raw_rows, self.masker, self.trace_id, self.max_bytes)
        elapsed = (time.perf_counter() - t0) * 1000.0
        return SQLQueryResult(
            dialect=self.dialect,
            columns=masked_cols,
            rows=masked_rows,
            truncated=truncated or byte_trunc,
            row_count=len(masked_rows),
            elapsed_ms=elapsed,
            masked_with_zeroleak=self.masker is not None,
        )


class EnterpriseSQLConnector:
    """
    Unified read-only multi-dialect SQL connector registering schema-pinned
    `sql.<dialect>.query@1.0.0` in `ToolRegistry` and enforcing `AuthoritativeEnforcer`
    (when supplied) + `validate_readonly_sql` + `ZeroLeak`.
    """

    def __init__(
        self,
        adapter: SQLReadOnlyAdapter,
        *,
        registry: Optional[Any] = None,
        enforcer: Optional[Any] = None,
        access_mode_name: str = "SENSITIVE_READ",
        required_scopes: Tuple[str, ...] = (),
        version: str = "1.0.0",
        allow_show: bool = False,
    ):
        self.adapter = adapter
        self.dialect = adapter.dialect
        self.tool_name = f"sql.{self.dialect}.query"
        self.version = version
        self.registry = registry
        self.enforcer = enforcer
        self.allow_show = allow_show
        if registry is not None:
            try:
                from zeromcp_registry import AccessMode, ToolManifestEntry
            except ImportError:
                from .zeromcp_registry import AccessMode, ToolManifestEntry
            mode = AccessMode.coerce(access_mode_name)
            entry = ToolManifestEntry(
                name=self.tool_name,
                version=version,
                description=f"Read-only parameterized SQL query connector for dialect '{self.dialect}'",
                input_schema={
                    "type": "object",
                    "required": ["sql"],
                    "properties": {
                        "sql": {"type": "string", "minLength": 1, "maxLength": 256000},
                        "params": {"type": "array"},
                    },
                    "additionalProperties": False,
                },
                admin_access_mode=mode,
                required_scopes=frozenset(required_scopes),
            )
            registry.register(entry)

    def query(
        self,
        sql: str,
        *,
        params: Optional[Sequence[Any]] = None,
        identity: Optional[Any] = None,
        tenant_id: str = "default",
    ) -> SQLQueryResult:
        # 1. Always enforce read-only SQL lexer BEFORE invoking enforcer/adapter
        clean_sql = validate_readonly_sql(sql, dialect=self.dialect, allow_show=self.allow_show)
        # 2. Enforce AuthoritativeEnforcer when configured
        if self.enforcer is not None:
            if identity is None:
                raise SQLAdapterError("AUTH_REQUIRED", "IdentityContext required when enforcer is configured")
            from zerostack.enforcement import CanonicalOperation
            op = CanonicalOperation(
                entry_point="mcp",
                tenant_id=tenant_id,
                tool_name=self.tool_name,
                tool_version=self.version,
                destination=f"sql://{self.dialect}",
                arguments={"sql": clean_sql, "params": list(params or ())},
            )
            dec = self.enforcer.authorize(op, identity)
            if not dec.allowed or str(getattr(dec.decision, "value", dec.decision)) != "ALLOW_LIVE":
                raise SQLAdapterError(dec.error_code or "ACCESS_DENIED", "SQL query denied by authoritative policy")
        return self.adapter.execute(clean_sql, params=params)


__all__ = [
    "SUPPORTED_SQL_DIALECTS",
    "SQLValidationError",
    "SQLAdapterError",
    "SQLQueryResult",
    "validate_readonly_sql",
    "SQLiteReadOnlyAdapter",
    "PEP249ReadOnlyAdapter",
    "SnowflakeSQLAPIAdapter",
    "BigQueryRESTAdapter",
    "DatabricksSQLAPIAdapter",
    "EnterpriseSQLConnector",
]
