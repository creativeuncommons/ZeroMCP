#!/usr/bin/env python3
"""
ZeroMCP Strict JSON Parser & RFC 8785 (JCS) Canonicalizer
=========================================================
Pure Python standard library implementation enforcing ZeroStack v2.0 G1 parity:
- Rejects duplicate object keys (including escaped-equivalent keys like {"a":1,"\\u0061":2}).
- Rejects NaN, Infinity, and -Infinity.
- Rejects unpaired UTF-16 lone surrogates in keys or string values.
- Rejects raw JSON integer tokens (no '.' or 'e'/'E') with |n| > 2^53 - 1.
- Enforces max nesting depth (64) and safe decimal-string length guards.
- Serializes JSON per RFC 8785 (UTF-16 code-unit key sort + Sec 3.2.2.3 numbers
  using shortest-roundtrip representation with zero integral-float shortcut bugs).

Zero external dependencies: 100% Python standard library.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any, List, Tuple

SAFE_INT_MAX = (1 << 53) - 1  # 9007199254740991
INT64_MIN = -(1 << 63)
INT64_MAX = (1 << 63) - 1
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 100_000
MAX_JSON_BYTES = 4 * 1024 * 1024
MAX_JSON_NUMBER_LEN = 1024
MAX_INT_STR_LEN = 20  # len("-9223372036854775808") == 20

_CANONICAL_INT64_RE = re.compile(r"^(?:0|-?[1-9][0-9]*)$")


class JCSValidationError(ValueError):
    """Raised when strict JSON parsing or RFC 8785 canonicalization fails."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def clone_strict_json(value: Any, *, max_depth: int = MAX_JSON_DEPTH, max_nodes: int = MAX_JSON_NODES) -> Any:
    """Iterative exact-type JSON validator & cloner with upfront pending-node budget (zero copy.deepcopy)."""
    scheduled = 1

    def _account() -> None:
        nonlocal scheduled
        scheduled += 1
        if scheduled > max_nodes:
            raise ValueError(f"JSON node budget exceeded ({max_nodes})")

    def _new_node(obj: Any, depth: int) -> Any:
        t = type(obj)
        if t is dict:
            if depth >= max_depth:
                raise JCSValidationError("INVALID_JSON", f"JSON nesting depth exceeds {max_depth}")
            return {}
        if t is list:
            if depth >= max_depth:
                raise JCSValidationError("INVALID_JSON", f"JSON nesting depth exceeds {max_depth}")
            return []
        if obj is None or t is bool or t is int or t is float or t is str:
            return obj
        raise TypeError(f"Unsupported non-JSON value type: {t.__name__}")

    root = _new_node(value, 0)
    if type(value) is not dict and type(value) is not list:
        return root

    stack: List[Tuple[Any, Any, int]] = [(value, root, 0)]
    while stack:
        src, dst, depth = stack.pop()
        if type(src) is dict:
            for k, v in src.items():
                if type(k) is not str:
                    raise TypeError("JSON object keys must be exact built-in strings")
                _account()
                child = _new_node(v, depth + 1)
                dst[k] = child
                if type(v) is dict or type(v) is list:
                    stack.append((v, child, depth + 1))
        else:
            for item in src:
                _account()
                child = _new_node(item, depth + 1)
                dst.append(child)
                if type(item) is dict or type(item) is list:
                    stack.append((item, child, depth + 1))
    return root


def _utf8_char_len(cp: int) -> int:
    if cp < 0x80:
        return 1
    if cp < 0x800:
        return 2
    if cp < 0x10000:
        return 3
    return 4


def _prescan_raw_json(raw: str) -> None:
    """Single-pass pre-materialization guard for byte size, depth, node count, and lone surrogates."""
    if len(raw) > MAX_JSON_BYTES:
        raise JCSValidationError("INVALID_JSON", f"Raw JSON exceeds maximum byte limit ({MAX_JSON_BYTES})")
    i = 0
    n = len(raw)
    utf8_bytes = 0
    nodes = 0
    stack: List[str] = []
    expect_key = False
    hex_digits = "0123456789abcdefABCDEF"

    def _add_bytes(count: int) -> None:
        nonlocal utf8_bytes
        utf8_bytes += count
        if utf8_bytes > MAX_JSON_BYTES:
            raise JCSValidationError("INVALID_JSON", f"Raw JSON exceeds maximum byte limit ({MAX_JSON_BYTES})")

    def _add_node() -> None:
        nonlocal nodes
        nodes += 1
        if nodes > MAX_JSON_NODES:
            raise JCSValidationError("INVALID_JSON", f"JSON node budget exceeded ({MAX_JSON_NODES})")

    while i < n:
        ch = raw[i]
        if ch in " \t\r\n":
            _add_bytes(1)
            i += 1
            continue
        if ch == "{" or ch == "[":
            _add_bytes(1)
            if len(stack) >= MAX_JSON_DEPTH:
                raise JCSValidationError("INVALID_JSON", f"JSON nesting depth exceeds {MAX_JSON_DEPTH}")
            _add_node()
            stack.append(ch)
            expect_key = ch == "{"
            i += 1
            continue
        if ch == "}" or ch == "]":
            _add_bytes(1)
            if stack:
                stack.pop()
            expect_key = False
            i += 1
            continue
        if ch == ":":
            _add_bytes(1)
            expect_key = False
            i += 1
            continue
        if ch == ",":
            _add_bytes(1)
            expect_key = bool(stack and stack[-1] == "{")
            i += 1
            continue
        if ch == '"':
            _add_bytes(1)
            if expect_key:
                expect_key = False
            else:
                _add_node()
            i += 1
            while i < n:
                sc = raw[i]
                if sc == "\\":
                    _add_bytes(1)
                    if i + 1 >= n:
                        raise JCSValidationError("INVALID_JSON", "Truncated escape sequence")
                    nxt = raw[i + 1]
                    if nxt == "u":
                        if i + 6 > n:
                            raise JCSValidationError("INVALID_JSON_LONE_SURROGATE", "Truncated \\u escape")
                        hex_part = raw[i + 2 : i + 6]
                        if not all(c in hex_digits for c in hex_part):
                            raise JCSValidationError("INVALID_JSON_LONE_SURROGATE", f"Invalid \\u escape: {hex_part}")
                        _add_bytes(5)
                        cp = int(hex_part, 16)
                        if 0xD800 <= cp <= 0xDBFF:
                            if i + 12 > n or raw[i + 6 : i + 8] != "\\u":
                                raise JCSValidationError("INVALID_JSON_LONE_SURROGATE", f"Unpaired high surrogate \\u{hex_part}")
                            low_hex = raw[i + 8 : i + 12]
                            if not all(c in hex_digits for c in low_hex):
                                raise JCSValidationError("INVALID_JSON_LONE_SURROGATE", f"Invalid low surrogate: {low_hex}")
                            low_cp = int(low_hex, 16)
                            if not (0xDC00 <= low_cp <= 0xDFFF):
                                raise JCSValidationError("INVALID_JSON_LONE_SURROGATE", f"Invalid surrogate pair \\u{hex_part}\\u{low_hex}")
                            _add_bytes(6)
                            i += 12
                            continue
                        if 0xDC00 <= cp <= 0xDFFF:
                            raise JCSValidationError("INVALID_JSON_LONE_SURROGATE", f"Unpaired low surrogate \\u{hex_part}")
                        i += 6
                        continue
                    _add_bytes(_utf8_char_len(ord(nxt)))
                    i += 2
                    continue
                if sc == '"':
                    _add_bytes(1)
                    i += 1
                    break
                cp = ord(sc)
                if 0xD800 <= cp <= 0xDFFF:
                    raise JCSValidationError("INVALID_JSON_LONE_SURROGATE", f"Raw lone surrogate U+{cp:04X}")
                _add_bytes(_utf8_char_len(cp))
                i += 1
            continue
        # Non-delimiter literal/number token
        _add_node()
        tok_start = i
        is_num_start = raw[i] in "-0123456789"
        while i < n and raw[i] not in ' \t\r\n,:{}[]"':
            cp = ord(raw[i])
            if 0xD800 <= cp <= 0xDFFF:
                raise JCSValidationError("INVALID_JSON_LONE_SURROGATE", f"Raw lone surrogate U+{cp:04X}")
            _add_bytes(_utf8_char_len(cp))
            i += 1
        if is_num_start and (i - tok_start) > MAX_JSON_NUMBER_LEN:
            raise JCSValidationError("INVALID_JSON", f"JSON number token exceeds {MAX_JSON_NUMBER_LEN} bytes")


def _check_no_lone_surrogates(s: str) -> None:
    for ch in s:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            raise JCSValidationError("INVALID_JSON_LONE_SURROGATE", f"Lone surrogate U+{cp:04X}")


def _check_json_limits(root: Any, *, max_depth: int = MAX_JSON_DEPTH, max_nodes: int = MAX_JSON_NODES) -> None:
    """Iterative depth and node-budget guard shared by parse_json_strict and jcs_dumps."""
    nodes = 1
    stack: List[Tuple[Any, int]] = [(root, 0)]
    while stack:
        obj, depth = stack.pop()
        if isinstance(obj, dict):
            children = obj.values()
        elif isinstance(obj, (list, tuple)):
            children = obj
        else:
            continue
        if depth >= max_depth:
            raise JCSValidationError("INVALID_JSON", f"JSON nesting depth exceeds {max_depth}")
        for child in children:
            nodes += 1
            if nodes > max_nodes:
                raise JCSValidationError("INVALID_JSON", f"JSON node budget exceeded ({max_nodes})")
            if isinstance(child, (dict, list, tuple)):
                stack.append((child, depth + 1))


def parse_json_strict(raw: str) -> Any:
    """
    Strictly parses a JSON string enforcing ZeroStack v2.0 G1 security invariants:
    - Rejects lone UTF-16 surrogates (raw or escaped).
    - Rejects duplicate keys after unescaping (including escaped-equivalent keys).
    - Rejects NaN, Infinity, -Infinity.
    - Rejects raw integer tokens with |n| > 2^53 - 1 (length-guarded against Python int limit).
    - Enforces MAX_JSON_BYTES = 4 MiB, MAX_JSON_DEPTH = 64, and MAX_JSON_NODES = 100_000 prior to materialization.
    """
    if type(raw) is not str:
        raise TypeError("raw JSON input must be a built-in string")

    _prescan_raw_json(raw)

    def _object_pairs_hook(pairs: List[Tuple[str, Any]]) -> dict:
        out: dict = {}
        for k, v in pairs:
            _check_no_lone_surrogates(k)
            if k in out:
                raise JCSValidationError(
                    "INVALID_JSON_DUPLICATE_KEY",
                    f"Duplicate object key {k!r} rejected prior to canonicalization",
                )
            out[k] = v
        return out

    def _parse_constant(token: str) -> Any:
        raise JCSValidationError(
            "INVALID_JSON_NON_FINITE",
            f"Non-finite JSON number {token!r} is forbidden",
        )

    def _parse_int(token: str) -> int:
        # Guard length BEFORE int() to avoid Python's integer-string conversion ValueError
        stripped = token.lstrip("-")
        if len(stripped) > 16:
            raise JCSValidationError(
                "INVALID_JSON_UNSAFE_INTEGER",
                f"Raw JSON integer exceeds IEEE-754 safe integer bound +/-{SAFE_INT_MAX}",
            )
        val = int(token)
        if abs(val) > SAFE_INT_MAX:
            raise JCSValidationError(
                "INVALID_JSON_UNSAFE_INTEGER",
                f"Raw JSON integer {token} exceeds IEEE-754 safe integer bound +/-{SAFE_INT_MAX}",
            )
        return val

    def _parse_float(token: str) -> float:
        if len(token) > MAX_JSON_NUMBER_LEN:
            raise JCSValidationError("INVALID_JSON", f"JSON number token exceeds {MAX_JSON_NUMBER_LEN} bytes")
        try:
            val = float(token)
        except ValueError as exc:
            raise JCSValidationError("INVALID_JSON", f"Invalid float literal: {exc}") from exc
        if math.isnan(val) or math.isinf(val):
            raise JCSValidationError(
                "INVALID_JSON_NON_FINITE",
                f"Non-finite JSON float {token!r} is forbidden",
            )
        return val

    try:
        parsed = json.loads(
            raw,
            object_pairs_hook=_object_pairs_hook,
            parse_constant=_parse_constant,
            parse_int=_parse_int,
            parse_float=_parse_float,
        )
    except JCSValidationError:
        raise
    except RecursionError as exc:
        raise JCSValidationError("INVALID_JSON", "JSON recursion limit exceeded") from exc
    except ValueError as exc:
        raise JCSValidationError("INVALID_JSON", f"Malformed JSON: {exc}") from exc

    _check_json_limits(parsed)
    return parsed


def validate_int64_decimal_str(val: Any, *, allow_negative: bool = False, field_name: str = "value") -> int:
    """Validates a canonical decimal string encoding a signed 64-bit integer."""
    if not isinstance(val, str):
        raise JCSValidationError("MISSING_CLAIM", f"{field_name} must be a canonical decimal string")
    if len(val) > MAX_INT_STR_LEN:
        raise JCSValidationError("INVALID_JSON_UNSAFE_INTEGER", f"{field_name} exceeds signed int64 length bound")
    if not _CANONICAL_INT64_RE.fullmatch(val):
        raise JCSValidationError("INVALID_JSON_UNSAFE_INTEGER", f"{field_name}={val!r} is not a canonical decimal integer string")
    try:
        parsed = int(val)
    except ValueError as exc:
        raise JCSValidationError("INVALID_JSON_UNSAFE_INTEGER", f"Failed to parse {field_name}: {exc}") from exc
    if parsed < INT64_MIN or parsed > INT64_MAX:
        raise JCSValidationError("INVALID_JSON_UNSAFE_INTEGER", f"{field_name}={val!r} is outside signed int64 range")
    if not allow_negative and parsed < 0:
        raise JCSValidationError("INVALID_JSON_UNSAFE_INTEGER", f"{field_name}={val!r} cannot be negative")
    return parsed


def _jcs_format_number(val: int | float) -> str:
    """
    Formats numbers per RFC 8785 Sec 3.2.2.3 (ECMAScript Number.toString()).
    Uses Python 3's shortest-roundtrip `float.__repr__()` directly (David Gay dtoa) with
    NO integral-float shortcut (so 1.0000000000000001e18 -> 1000000000000000100,
    matching V8/ECMAScript). Requires exact built-in primitive types.
    """
    t = type(val)
    if t is bool:
        return "true" if val else "false"
    if t is int:
        if abs(val) > SAFE_INT_MAX:
            raise JCSValidationError(
                "INVALID_JSON_UNSAFE_INTEGER",
                f"Integer exceeds +/-{SAFE_INT_MAX}; encode full-range int64 as canonical decimal string",
            )
        return int.__str__(val)
    if t is float:
        if math.isnan(val) or math.isinf(val):
            raise JCSValidationError("INVALID_JSON_NON_FINITE", f"Non-finite float {val!r} rejected by RFC 8785")
        if val == 0.0:
            return "0"
        sign = "-" if val < 0 else ""
        av = abs(val)
        rep = float.__repr__(av)
        if "e" in rep or "E" in rep:
            mant, exp_s = rep.lower().split("e")
            exp = int(exp_s)
            raw_digits = mant.replace(".", "")
            digits = raw_digits.rstrip("0") or "0"
        else:
            int_p, frac_p = rep.split(".") if "." in rep else (rep, "")
            if int_p != "0":
                digits = (int_p + frac_p).rstrip("0") or "0"
                exp = len(int_p) - 1
            else:
                stripped = frac_p.lstrip("0")
                leading_zeros = len(frac_p) - len(stripped)
                digits = stripped.rstrip("0") or "0"
                exp = -(leading_zeros + 1)
        k = len(digits)
        n = exp + 1
        if k <= n <= 21:
            return sign + digits + ("0" * (n - k))
        if 0 < n <= 21:
            return sign + digits[:n] + "." + digits[n:]
        if -6 < n <= 0:
            return sign + "0." + ("0" * (-n)) + digits
        e_val = n - 1
        e_str = f"e+{e_val}" if e_val >= 0 else f"e{e_val}"
        if k == 1:
            return sign + digits + e_str
        return sign + digits[0] + "." + digits[1:] + e_str
    raise TypeError(f"Unsupported numeric type: {type(val).__name__}")


def _jcs_format_string(s: str) -> str:
    """Formats a JSON string per RFC 8785 Sec 3.2.2.2."""
    _check_no_lone_surrogates(s)
    out: List[str] = ['"']
    for ch in s:
        cp = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif cp == 0x08:
            out.append("\\b")
        elif cp == 0x0C:
            out.append("\\f")
        elif cp == 0x0A:
            out.append("\\n")
        elif cp == 0x0D:
            out.append("\\r")
        elif cp == 0x09:
            out.append("\\t")
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _detach_for_jcs(
    value: Any,
    *,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
) -> Any:
    """Single-pass iterative exact-type validator/detacher for JCS (permits exact tuple as JSON array)."""
    scheduled = 1

    def _account() -> None:
        nonlocal scheduled
        scheduled += 1
        if scheduled > max_nodes:
            raise JCSValidationError("INVALID_JSON", f"JSON node budget exceeded ({max_nodes})")

    def _new_node(obj: Any, depth: int) -> Any:
        t = type(obj)
        if t is dict:
            if depth >= max_depth:
                raise JCSValidationError("INVALID_JSON", f"JSON nesting depth exceeds {max_depth}")
            return {}
        if t is list or t is tuple:
            if depth >= max_depth:
                raise JCSValidationError("INVALID_JSON", f"JSON nesting depth exceeds {max_depth}")
            return []
        if obj is None or t is bool or t is int or t is float or t is str:
            return obj
        raise TypeError(f"Unsupported non-JSON value type for RFC 8785 serialization: {t.__name__}")

    root = _new_node(value, 0)
    rt = type(value)
    if rt is not dict and rt is not list and rt is not tuple:
        return root

    stack: List[Tuple[Any, Any, int]] = [(value, root, 0)]
    while stack:
        src, dst, depth = stack.pop()
        if type(src) is dict:
            for k, v in src.items():
                if type(k) is not str:
                    raise TypeError("RFC 8785 object keys must be exact built-in strings")
                _account()
                child = _new_node(v, depth + 1)
                dst[k] = child
                vt = type(v)
                if vt is dict or vt is list or vt is tuple:
                    stack.append((v, child, depth + 1))
        else:
            for item in src:
                _account()
                child = _new_node(item, depth + 1)
                dst.append(child)
                it = type(item)
                if it is dict or it is list or it is tuple:
                    stack.append((item, child, depth + 1))
    return root


def _jcs_dumps_inner(obj: Any, depth: int) -> str:
    t = type(obj)
    if obj is None:
        return "null"
    if t is bool:
        return "true" if obj else "false"
    if t is int or t is float:
        return _jcs_format_number(obj)
    if t is str:
        return _jcs_format_string(obj)
    if t is list:
        if depth >= MAX_JSON_DEPTH:
            raise JCSValidationError("INVALID_JSON", f"JSON nesting depth exceeds {MAX_JSON_DEPTH}")
        return "[" + ",".join(_jcs_dumps_inner(item, depth + 1) for item in obj) + "]"
    if t is dict:
        if depth >= MAX_JSON_DEPTH:
            raise JCSValidationError("INVALID_JSON", f"JSON nesting depth exceeds {MAX_JSON_DEPTH}")
        for k in obj.keys():
            if type(k) is not str:
                raise TypeError(f"RFC 8785 object keys must be exact built-in strings, got {type(k).__name__}")
            _check_no_lone_surrogates(k)
        sorted_items = sorted(obj.items(), key=lambda kv: kv[0].encode("utf-16-be"))
        return "{" + ",".join(_jcs_format_string(k) + ":" + _jcs_dumps_inner(v, depth + 1) for k, v in sorted_items) + "}"
    raise TypeError(f"Unsupported type for RFC 8785 serialization: {t.__name__}")


def jcs_dumps(obj: Any) -> str:
    """Serializes a Python object into RFC 8785 canonical JSON from a single exact-type detached tree."""
    detached = _detach_for_jcs(obj)
    return _jcs_dumps_inner(detached, 0)


def jcs_sha256(obj: Any) -> str:
    """Returns lowercase 64-hex SHA-256 over UTF-8 bytes of RFC 8785 canonical JSON."""
    return hashlib.sha256(jcs_dumps(obj).encode("utf-8")).hexdigest()


def jcs_sha256_raw(raw_json: str) -> str:
    """Strictly parses raw JSON and returns its RFC 8785 SHA-256 digest."""
    return jcs_sha256(parse_json_strict(raw_json))
