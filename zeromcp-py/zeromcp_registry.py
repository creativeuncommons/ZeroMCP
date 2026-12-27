#!/usr/bin/env python3
"""
ZeroMCP Default-Deny Versioned ToolRegistry & 12-Step Decision Ladder
=====================================================================
Pure Python standard library implementation of ZeroStack v2.0 Gate G1 registry rules:
- SemVer 2.0.0 tool identifiers: <connector>.<action>@<semver>.
- Immutable RFC 8785 SHA-256 metadata fingerprinting (ALWAYS recomputed; schemas
  deep-copied/frozen so callers cannot mutate registered entries).
- Thread-safe RLock protecting all compound registry/lockfile operations.
- Rejects conflicting overwrites on register().
- load_lockfile() requires lock_version, mandatory manifest_sha256, complete
  bidirectional membership, and exact comparison of ALL security-relevant fields.
- evaluate() passes runtime actual_* observations unchanged (NEVER compares a pin
  against its own registered entry) and denies unpinned tools once a lockfile is loaded.

Zero external dependencies: 100% Python standard library.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import threading
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple

try:
    from .zeromcp_identity import GroupsState, validate_str_collection
    from .zeromcp_jcs import MAX_JSON_DEPTH, MAX_JSON_NODES, JCSValidationError, clone_strict_json, jcs_dumps, jcs_sha256
except ImportError:
    from zeromcp_identity import GroupsState, validate_str_collection
    from zeromcp_jcs import MAX_JSON_DEPTH, MAX_JSON_NODES, JCSValidationError, clone_strict_json, jcs_dumps, jcs_sha256


_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$", re.ASCII)
_TOOL_PATTERN_RE = re.compile(r"^[A-Za-z0-9_.*@?+-]+$", re.ASCII)
_SHA256_LOWER_RE = re.compile(r"^[0-9a-f]{64}$", re.ASCII)


def _strict_typed_eq(a: Any, b: Any) -> bool:
    """Recursive equality requiring identical runtime types (so 1 != True, 0 != False, 1.0 != 1)."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        if a.keys() != b.keys():
            return False
        return all(_strict_typed_eq(a[k], b[k]) for k in a)
    if isinstance(a, list):
        if len(a) != len(b):
            return False
        return all(_strict_typed_eq(x, y) for x, y in zip(a, b))
    return a == b


def is_valid_sha256_hex_lower(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA256_LOWER_RE.fullmatch(value))


def is_valid_tool_pattern(pat: Any) -> bool:
    return isinstance(pat, str) and bool(_TOOL_PATTERN_RE.fullmatch(pat))


def _tool_glob_match(pattern: str, text: str) -> bool:
    """Exact two-pointer '*', '?', literal matcher (no bracket classes; matches Rust shell::glob_match)."""
    pi = 0
    ti = 0
    star_idx: Optional[int] = None
    match_idx = 0
    plen = len(pattern)
    tlen = len(text)
    while ti < tlen:
        if pi < plen and pattern[pi] == "*":
            star_idx = pi
            match_idx = ti
            pi += 1
        elif pi < plen and (pattern[pi] == "?" or pattern[pi] == text[ti]):
            pi += 1
            ti += 1
        elif star_idx is not None:
            pi = star_idx + 1
            match_idx += 1
            ti = match_idx
        else:
            return False
    while pi < plen and pattern[pi] == "*":
        pi += 1
    return pi == plen


def _normalize_schema_to_plain(
    obj: Any,
    *,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
) -> Any:
    """Iterative exact-type schema validator/cloner (dict/MappingProxyType, list/tuple, exact JSON primitives)."""
    scheduled = 1

    def _account() -> None:
        nonlocal scheduled
        scheduled += 1
        if scheduled > max_nodes:
            raise ValueError(f"JSON node budget exceeded ({max_nodes})")

    def _new_node(val: Any, depth: int) -> Any:
        t = type(val)
        if t is dict or t is MappingProxyType:
            if depth >= max_depth:
                raise JCSValidationError("INVALID_JSON", f"JSON nesting depth exceeds {max_depth}")
            return {}
        if t is list or t is tuple:
            if depth >= max_depth:
                raise JCSValidationError("INVALID_JSON", f"JSON nesting depth exceeds {max_depth}")
            return []
        if val is None or t is bool or t is int or t is float or t is str:
            return val
        raise TypeError(f"Unsupported non-JSON schema value type: {t.__name__}")

    root = _new_node(obj, 0)
    rt = type(obj)
    if rt is not dict and rt is not MappingProxyType and rt is not list and rt is not tuple:
        return root

    stack: List[Tuple[Any, Any, int]] = [(obj, root, 0)]
    while stack:
        src, dst, depth = stack.pop()
        st = type(src)
        if st is dict or st is MappingProxyType:
            for k, v in src.items():
                if type(k) is not str:
                    raise TypeError("Schema object keys must be exact built-in strings")
                _account()
                child = _new_node(v, depth + 1)
                dst[k] = child
                vt = type(v)
                if vt is dict or vt is MappingProxyType or vt is list or vt is tuple:
                    stack.append((v, child, depth + 1))
        else:
            for item in src:
                _account()
                child = _new_node(item, depth + 1)
                dst.append(child)
                it = type(item)
                if it is dict or it is MappingProxyType or it is list or it is tuple:
                    stack.append((item, child, depth + 1))
    return root


def _freeze_plain_json(obj: Any) -> Any:
    """Iterative bottom-up freeze of validated plain dict/list tree into MappingProxyType/tuple."""
    t = type(obj)
    if t is not dict and t is not list:
        return obj
    order: List[Tuple[int, Any]] = []
    stack: List[Any] = [obj]
    while stack:
        cur = stack.pop()
        order.append((id(cur), cur))
        if type(cur) is dict:
            for v in cur.values():
                vt = type(v)
                if vt is dict or vt is list:
                    stack.append(v)
        else:
            for item in cur:
                it = type(item)
                if it is dict or it is list:
                    stack.append(item)
    memo: Dict[int, Any] = {}
    for cid, cur in reversed(order):
        if type(cur) is dict:
            memo[cid] = MappingProxyType({
                k: memo[id(v)] if (type(v) is dict or type(v) is list) else v
                for k, v in cur.items()
            })
        else:
            memo[cid] = tuple(
                memo[id(x)] if (type(x) is dict or type(x) is list) else x
                for x in cur
            )
    return memo[id(obj)]

_SEMVER_RE = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-((?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
    r"(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$"
)


def _is_utf8_str(val: Any) -> bool:
    if not isinstance(val, str):
        return False
    try:
        val.encode("utf-8")
        return True
    except UnicodeEncodeError:
        return False


def _ct_eq_str(a: str, b: str) -> bool:
    try:
        return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
    except UnicodeEncodeError:
        return False


class AccessMode(str, Enum):
    UNCLASSIFIED = "UNCLASSIFIED"
    VERIFIED_READ = "VERIFIED_READ"
    SENSITIVE_READ = "SENSITIVE_READ"
    MUTATING = "MUTATING"
    EXTERNAL_EFFECT = "EXTERNAL_EFFECT"
    PRIVILEGED = "PRIVILEGED"

    @classmethod
    def coerce(cls, value: Optional[str]) -> "AccessMode":
        if not isinstance(value, str) or not value.isascii():
            return cls.UNCLASSIFIED
        norm = value.strip(" ").upper()
        for member in cls:
            if member.value == norm:
                return member
        return cls.UNCLASSIFIED


class ApprovalStatus(str, Enum):
    APPROVED = "approved"
    DEPRECATED = "deprecated"
    REVOKED = "revoked"


class ToolDecision(str, Enum):
    ALLOW_LIVE = "ALLOW_LIVE"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    INTERCEPT_SHADOW = "INTERCEPT_SHADOW"
    DENY = "DENY"


def validate_semver(version: str) -> str:
    if not isinstance(version, str) or not _SEMVER_RE.fullmatch(version):
        raise ValueError(f"Invalid SemVer 2.0.0 version: {version!r}")
    return version


def compute_tool_metadata_sha256(
    name: str,
    version: str,
    description: str,
    input_schema: Mapping[str, Any],
) -> str:
    if not isinstance(name, str) or not _TOOL_NAME_RE.fullmatch(name):
        raise ValueError(f"Invalid tool name (must match [A-Za-z0-9_.-]+, no '@'): {name!r}")
    validate_semver(version)
    if not isinstance(description, str):
        raise ValueError("description must be a string")
    if type(input_schema) is not dict and type(input_schema) is not MappingProxyType:
        raise ValueError("input_schema must be a built-in dict or MappingProxyType")
    payload = {
        "name": name,
        "version": version,
        "description": description,
        "input_schema": _normalize_schema_to_plain(input_schema),
    }
    return jcs_sha256(payload)


@dataclass(frozen=True)
class ToolManifestEntry:
    name: str
    version: str
    description: str
    input_schema: Dict[str, Any]
    admin_access_mode: AccessMode = AccessMode.UNCLASSIFIED
    approval_status: ApprovalStatus = ApprovalStatus.APPROVED
    block_deprecated: bool = False
    owner_team: str = ""
    data_classification: str = "internal"
    required_scopes: FrozenSet[str] = field(default_factory=frozenset)
    required_roles: FrozenSet[str] = field(default_factory=frozenset)
    required_groups: FrozenSet[str] = field(default_factory=frozenset)
    denied_groups: FrozenSet[str] = field(default_factory=frozenset)
    requires_hitl: bool = False
    artifact_sha256: Optional[str] = None
    server_identity: Optional[str] = None
    metadata_sha256: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not _TOOL_NAME_RE.fullmatch(self.name):
            raise ValueError(f"Invalid tool name (must match [A-Za-z0-9_.-]+, no '@'): {self.name!r}")
        validate_semver(self.version)
        if type(self.requires_hitl) is not bool:
            raise ValueError("requires_hitl must be a real boolean")
        if type(self.block_deprecated) is not bool:
            raise ValueError("block_deprecated must be a real boolean")
        if self.artifact_sha256 is not None and not is_valid_sha256_hex_lower(self.artifact_sha256):
            raise ValueError(f"artifact_sha256 must be 64 lowercase hex characters: {self.artifact_sha256!r}")
        if self.server_identity is not None and (not _is_utf8_str(self.server_identity) or not self.server_identity):
            raise ValueError("server_identity must be None or a non-empty valid UTF-8 string")
        if isinstance(self.approval_status, ApprovalStatus):
            norm_status = self.approval_status
        elif isinstance(self.approval_status, str):
            try:
                norm_status = ApprovalStatus(self.approval_status)
            except ValueError as exc:
                raise ValueError(f"Invalid approval_status: {self.approval_status!r}") from exc
        else:
            raise ValueError(f"Invalid approval_status type: {type(self.approval_status).__name__}")
        object.__setattr__(self, "approval_status", norm_status)

        # Thaw MappingProxyType cleanly so dataclasses.replace(entry, ...) works
        if type(self.input_schema) is not dict and type(self.input_schema) is not MappingProxyType:
            raise ValueError("input_schema must be a built-in dict or MappingProxyType")
        plain_schema = _normalize_schema_to_plain(self.input_schema)
        for field_name in ("required_scopes", "required_roles", "required_groups", "denied_groups"):
            raw = getattr(self, field_name)
            object.__setattr__(self, field_name, frozenset(validate_str_collection(raw, field_name, allow_none=False)))
        if not isinstance(self.admin_access_mode, AccessMode):
            object.__setattr__(self, "admin_access_mode", AccessMode.coerce(self.admin_access_mode))
        # ALWAYS recompute metadata_sha256 (never trust a caller-supplied digest)
        computed = compute_tool_metadata_sha256(
            self.name,
            self.version,
            self.description,
            plain_schema,
        )
        if self.metadata_sha256 and not _ct_eq_str(self.metadata_sha256, computed):
            raise ValueError(f"Supplied metadata_sha256 does not match computed digest for {self.name}@{self.version}")
        object.__setattr__(self, "metadata_sha256", computed)
        # Store deeply immutable schema representation so mutations raise TypeError
        object.__setattr__(self, "input_schema", _freeze_plain_json(plain_schema))

    @property
    def qualified_id(self) -> str:
        return f"{self.name}@{self.version}"

    def schema_copy(self) -> Dict[str, Any]:
        return _normalize_schema_to_plain(self.input_schema)

    def to_lock_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "metadata_sha256": self.metadata_sha256,
            "admin_access_mode": self.admin_access_mode.value,
            "approval_status": self.approval_status.value,
            "block_deprecated": self.block_deprecated,
            "owner_team": self.owner_team,
            "data_classification": self.data_classification,
            "required_scopes": sorted(self.required_scopes),
            "required_roles": sorted(self.required_roles),
            "required_groups": sorted(self.required_groups),
            "denied_groups": sorted(self.denied_groups),
            "requires_hitl": self.requires_hitl,
            "artifact_sha256": self.artifact_sha256,
            "server_identity": self.server_identity,
        }


@dataclass(frozen=True)
class ToolEvalResult:
    decision: ToolDecision
    access_mode: AccessMode
    error_code: Optional[str] = None
    reason: str = ""
    resolved_version: Optional[str] = None
    resolved_metadata_sha256: Optional[str] = None


def _matches_any_pattern(tool_name: str, qualified_id: str, patterns: Sequence[str]) -> bool:
    for pat in patterns:
        if _tool_glob_match(pat, tool_name) or _tool_glob_match(pat, qualified_id):
            return True
    return False


def _matches_allow_pattern(tool_name: str, qualified_id: str, patterns: Sequence[str]) -> bool:
    """Matches qualified ID only when pattern explicitly specifies '@', preventing SemVer suffix bypasses."""
    for pat in patterns:
        if "@" in pat:
            if _tool_glob_match(pat, qualified_id):
                return True
        elif _tool_glob_match(pat, tool_name):
            return True
    return False


def evaluate_tool_ladder(
    *,
    tool_name: str,
    registered: bool,
    tool_version: str = "0.0.0",
    admin_access_mode: Optional[str | AccessMode] = None,
    revoked: bool = False,
    blocked_deprecated: bool = False,
    expected_sha256: Optional[str] = None,
    actual_sha256: Optional[str] = None,
    expected_artifact_sha256: Optional[str] = None,
    actual_artifact_sha256: Optional[str] = None,
    expected_server_identity: Optional[str] = None,
    actual_server_identity: Optional[str] = None,
    deny_tools: Sequence[str] = (),
    deny_access_modes: Sequence[str] = (),
    allow_tools: Optional[Sequence[str]] = None,
    required_scopes: Optional[Sequence[str]] = None,
    required_roles: Sequence[str] = (),
    required_groups: Sequence[str] = (),
    denied_groups: Sequence[str] = (),
    caller_scopes: Sequence[str] = (),
    caller_roles: Sequence[str] = (),
    caller_groups: Sequence[str] = (),
    groups_state: GroupsState = GroupsState.UNKNOWN,
    has_data_access_policy: bool = False,
    has_privileged_grant: bool = False,
    requires_hitl: bool = False,
    dry_run: bool = False,
) -> ToolEvalResult:
    """
    Executes the exact 12-step deterministic ToolRegistry decision ladder.
    Missing observations for any configured pin always DENY (TOOL_DRIFT_DENIED).
    """
    mode = AccessMode.coerce(admin_access_mode.value if isinstance(admin_access_mode, AccessMode) else admin_access_mode)
    if (
        type(registered) is not bool
        or type(revoked) is not bool
        or type(blocked_deprecated) is not bool
        or type(dry_run) is not bool
        or type(requires_hitl) is not bool
        or type(has_data_access_policy) is not bool
        or type(has_privileged_grant) is not bool
    ):
        return ToolEvalResult(ToolDecision.DENY, mode, "DEFAULT_DENY", "security flags must be strict booleans", tool_version if type(tool_version) is str else None)
    ver = "0.0.0" if tool_version is None else tool_version
    ver_valid = type(ver) is str and bool(_SEMVER_RE.fullmatch(ver))
    resolved_ver_out: Optional[str] = ver if ver_valid else None

    # Step 1: Revoked / blocked-deprecated
    if revoked or blocked_deprecated:
        return ToolEvalResult(ToolDecision.DENY, mode, "TOOL_REVOKED_DENIED", "Tool is revoked or blocked-deprecated", resolved_ver_out)

    # Step 2: Metadata / artifact / server-identity drift vs lockfile
    if expected_sha256 is not None and (
        not is_valid_sha256_hex_lower(expected_sha256)
        or not is_valid_sha256_hex_lower(actual_sha256)
        or not _ct_eq_str(expected_sha256, actual_sha256)
    ):
        return ToolEvalResult(ToolDecision.DENY, mode, "TOOL_DRIFT_DENIED", "Tool metadata SHA-256 invalid, missing, or mismatched", resolved_ver_out)
    if expected_artifact_sha256 is not None and (
        not is_valid_sha256_hex_lower(expected_artifact_sha256)
        or not is_valid_sha256_hex_lower(actual_artifact_sha256)
        or not _ct_eq_str(expected_artifact_sha256, actual_artifact_sha256)
    ):
        return ToolEvalResult(ToolDecision.DENY, mode, "TOOL_DRIFT_DENIED", "Tool local artifact digest invalid, missing, or mismatched", resolved_ver_out)
    if actual_server_identity is not None and (not _is_utf8_str(actual_server_identity) or not actual_server_identity):
        return ToolEvalResult(ToolDecision.DENY, mode, "TOOL_DRIFT_DENIED", "Observed server identity must be a non-empty valid UTF-8 string", resolved_ver_out)
    if expected_server_identity is not None and (
        not _is_utf8_str(expected_server_identity)
        or not expected_server_identity
        or not _is_utf8_str(actual_server_identity)
        or not actual_server_identity
        or not _ct_eq_str(expected_server_identity, actual_server_identity)
    ):
        return ToolEvalResult(ToolDecision.DENY, mode, "TOOL_DRIFT_DENIED", "Remote server identity invalid, missing, or mismatched", resolved_ver_out)

    # Step 3: Unregistered, malformed tool name/version, or UNCLASSIFIED -> DENY
    if not registered or type(tool_name) is not str or not _TOOL_NAME_RE.fullmatch(tool_name) or not ver_valid or mode == AccessMode.UNCLASSIFIED:
        return ToolEvalResult(ToolDecision.DENY, AccessMode.UNCLASSIFIED, "UNCLASSIFIED_DENY", "Unknown, invalid, or UNCLASSIFIED tool denied", None)
    qid = f"{tool_name}@{ver}"

    # Step 4: Explicit deny_tools / deny_access_modes (fail closed on unsupported pattern or mode)
    try:
        deny_tools_t = validate_str_collection(deny_tools, "deny_tools", allow_none=False)
        deny_modes_t = validate_str_collection(deny_access_modes, "deny_access_modes", allow_none=False)
    except ValueError as exc:
        return ToolEvalResult(ToolDecision.DENY, mode, "ACCESS_MODE_DENIED", str(exc), resolved_ver_out)
    if deny_tools_t:
        if any(not is_valid_tool_pattern(p) for p in deny_tools_t):
            return ToolEvalResult(ToolDecision.DENY, mode, "ACCESS_MODE_DENIED", "Invalid pattern syntax in deny_tools", resolved_ver_out)
        if _matches_any_pattern(tool_name, qid, deny_tools_t):
            return ToolEvalResult(ToolDecision.DENY, mode, "ACCESS_MODE_DENIED", "Tool matched explicit deny_tools rule", resolved_ver_out)
    valid_mode_values = {am.value for am in AccessMode}
    denied_modes_norm = set()
    for m in deny_modes_t:
        if not m.isascii():
            return ToolEvalResult(ToolDecision.DENY, mode, "ACCESS_MODE_DENIED", f"Non-ASCII entry in deny_access_modes: {m!r}", resolved_ver_out)
        norm_m = m.strip(" ").upper()
        if norm_m not in valid_mode_values:
            return ToolEvalResult(ToolDecision.DENY, mode, "ACCESS_MODE_DENIED", f"Unrecognized entry in deny_access_modes: {m!r}", resolved_ver_out)
        denied_modes_norm.add(norm_m)
    if mode.value in denied_modes_norm:
        return ToolEvalResult(ToolDecision.DENY, mode, "ACCESS_MODE_DENIED", f"AccessMode {mode.value} is denied by policy", resolved_ver_out)

    # Step 5: allow_tools present (None = unset; [] = deny ALL; invalid pattern fails closed)
    try:
        allow_tools_t = None if allow_tools is None else validate_str_collection(allow_tools, "allow_tools", allow_none=False)
    except ValueError as exc:
        return ToolEvalResult(ToolDecision.DENY, mode, "ALLOWLIST_DENIED", str(exc), resolved_ver_out)
    if allow_tools_t is not None:
        if any(not is_valid_tool_pattern(p) for p in allow_tools_t):
            return ToolEvalResult(ToolDecision.DENY, mode, "ALLOWLIST_DENIED", "Invalid pattern syntax in allow_tools", resolved_ver_out)
        if not _matches_allow_pattern(tool_name, qid, allow_tools_t):
            return ToolEvalResult(ToolDecision.DENY, mode, "ALLOWLIST_DENIED", "Tool not permitted by explicit allow_tools allowlist", resolved_ver_out)

    # Step 6: Policy references denied_groups or required_groups AND groups_state is not KNOWN
    try:
        req_groups_t = validate_str_collection(required_groups, "required_groups", allow_none=False)
        den_groups_t = validate_str_collection(denied_groups, "denied_groups", allow_none=False)
    except ValueError as exc:
        return ToolEvalResult(ToolDecision.DENY, mode, "DEFAULT_DENY", str(exc), resolved_ver_out)
    if (req_groups_t or den_groups_t) and groups_state is not GroupsState.KNOWN:
        return ToolEvalResult(ToolDecision.DENY, mode, "GROUP_OVERAGE_UNKNOWN", "Group-gated rule denied due to UNKNOWN membership", resolved_ver_out)

    # Step 7: denied_groups match (groups_state == KNOWN)
    try:
        caller_groups_t = validate_str_collection(caller_groups, "caller_groups", allow_none=False)
    except ValueError as exc:
        return ToolEvalResult(ToolDecision.DENY, mode, "DEFAULT_DENY", str(exc), resolved_ver_out)
    c_groups = set(caller_groups_t)
    if den_groups_t and any(g in c_groups for g in den_groups_t):
        return ToolEvalResult(ToolDecision.DENY, mode, "GROUP_DENIED", "Caller belongs to a denied group", resolved_ver_out)

    # Step 8: Missing required_scopes / required_roles / required_groups
    try:
        req_scopes_t = () if required_scopes is None else validate_str_collection(required_scopes, "required_scopes", allow_none=False)
        req_roles_t = validate_str_collection(required_roles, "required_roles", allow_none=False)
        caller_scopes_t = validate_str_collection(caller_scopes, "caller_scopes", allow_none=False)
        caller_roles_t = validate_str_collection(caller_roles, "caller_roles", allow_none=False)
    except ValueError as exc:
        return ToolEvalResult(ToolDecision.DENY, mode, "DEFAULT_DENY", str(exc), resolved_ver_out)
    c_scopes = set(caller_scopes_t)
    c_roles = set(caller_roles_t)
    req_scopes_list = list(req_scopes_t)
    if mode in (AccessMode.MUTATING, AccessMode.EXTERNAL_EFFECT) and not req_scopes_list:
        return ToolEvalResult(
            ToolDecision.DENY,
            mode,
            "SCOPE_DENIED",
            f"{mode.value} tool has no configured required_scopes",
            resolved_ver_out,
        )
    if req_scopes_list and not all(s in c_scopes for s in req_scopes_list):
        return ToolEvalResult(ToolDecision.DENY, mode, "SCOPE_DENIED", "Caller missing required_scopes", resolved_ver_out)
    if req_roles_t and not all(r in c_roles for r in req_roles_t):
        return ToolEvalResult(ToolDecision.DENY, mode, "SCOPE_DENIED", "Caller missing required_roles", resolved_ver_out)
    if req_groups_t and not all(g in c_groups for g in req_groups_t):
        return ToolEvalResult(ToolDecision.DENY, mode, "SCOPE_DENIED", "Caller missing required_groups", resolved_ver_out)

    # Step 9: SENSITIVE_READ requires affirmative data_access_policy grant
    if mode == AccessMode.SENSITIVE_READ and has_data_access_policy is not True:
        return ToolEvalResult(ToolDecision.DENY, mode, "DATA_ACCESS_DENIED", "SENSITIVE_READ requires affirmative data_access_policy", resolved_ver_out)

    # Step 10: PRIVILEGED requires explicit privileged_grant
    if mode == AccessMode.PRIVILEGED and has_privileged_grant is not True:
        return ToolEvalResult(ToolDecision.DENY, mode, "ACCESS_MODE_DENIED", "PRIVILEGED tool requires explicit privileged_grant", resolved_ver_out)

    # Step 11: 6-tier mode disposition (live vs DRY_RUN=true)
    if mode in (AccessMode.VERIFIED_READ, AccessMode.SENSITIVE_READ):
        if requires_hitl:
            if dry_run:
                return ToolEvalResult(
                    ToolDecision.INTERCEPT_SHADOW,
                    mode,
                    reason="HITL read intercepted in DRY_RUN shadow mode",
                    resolved_version=resolved_ver_out,
                )
            return ToolEvalResult(
                ToolDecision.REQUIRE_APPROVAL,
                mode,
                reason="Human approval required before execution",
                resolved_version=resolved_ver_out,
            )
        return ToolEvalResult(ToolDecision.ALLOW_LIVE, mode, resolved_version=resolved_ver_out)
    if mode in (AccessMode.MUTATING, AccessMode.EXTERNAL_EFFECT, AccessMode.PRIVILEGED):
        if dry_run:
            return ToolEvalResult(ToolDecision.INTERCEPT_SHADOW, mode, reason="Intercepted in DRY_RUN shadow mode", resolved_version=resolved_ver_out)
        if requires_hitl:
            return ToolEvalResult(ToolDecision.REQUIRE_APPROVAL, mode, reason="Human approval required before execution", resolved_version=resolved_ver_out)
        return ToolEvalResult(ToolDecision.ALLOW_LIVE, mode, resolved_version=resolved_ver_out)

    return ToolEvalResult(ToolDecision.DENY, mode, "DEFAULT_DENY", "Terminal default deny", resolved_ver_out)


@dataclass(frozen=True)
class ResolvedToolSnapshot:
    """Atomic immutable snapshot of a resolved ToolManifestEntry and its active lockfile pins."""

    entry: ToolManifestEntry
    expected_metadata_sha256: Optional[str]
    expected_artifact_sha256: Optional[str]
    expected_server_identity: Optional[str]
    pin_missing: bool = False


class ToolRegistry:
    """Thread-safe versioned tool registry with deterministic RFC 8785 lockfile pinning."""

    def __init__(self, entries: Optional[Sequence[ToolManifestEntry]] = None):
        self._lock = threading.RLock()
        self._entries: Dict[str, ToolManifestEntry] = {}
        self._lock_pins: Optional[Dict[str, Dict[str, Any]]] = None
        for entry in entries or ():
            self.register(entry)

    def register(self, entry: ToolManifestEntry) -> None:
        with self._lock:
            existing = self._entries.get(entry.qualified_id)
            if existing is not None and existing.to_lock_dict() != entry.to_lock_dict():
                raise ValueError(f"Conflicting registration for existing tool version {entry.qualified_id}")
            self._entries[entry.qualified_id] = entry

    def has_hitl_tools(self) -> bool:
        with self._lock:
            return any(e.requires_hitl for e in self._entries.values())

    def get(self, name: str, version: Optional[str] = None) -> Optional[ToolManifestEntry]:
        with self._lock:
            if not isinstance(name, str) or not _TOOL_NAME_RE.fullmatch(name):
                return None
            if version is not None:
                try:
                    validate_semver(version)
                except ValueError:
                    return None
                return self._entries.get(f"{name}@{version}")
            matches = [e for e in self._entries.values() if e.name == name]
            if len(matches) == 1:
                return matches[0]
            return None

    def export_lockfile(self) -> Dict[str, Any]:
        with self._lock:
            tools = {qid: self._entries[qid].to_lock_dict() for qid in sorted(self._entries)}
            digest = hashlib.sha256(jcs_dumps(tools).encode("utf-8")).hexdigest()
            lockfile = {"lock_version": 1, "tools": tools, "manifest_sha256": digest}
            return clone_strict_json(lockfile, max_nodes=MAX_JSON_NODES)

    def verify_lockfile(self, lock_data: Dict[str, Any]) -> Tuple[bool, List[str]]:
        try:
            snapshot = clone_strict_json(lock_data, max_nodes=MAX_JSON_NODES)
        except (JCSValidationError, TypeError, ValueError) as exc:
            return False, [f"TOOL_DRIFT_DENIED: invalid lockfile structure: {exc}"]
        with self._lock:
            return self._verify_lockfile_unlocked(snapshot)

    def _verify_lockfile_unlocked(self, lock_data: Dict[str, Any]) -> Tuple[bool, List[str]]:
        errors: List[str] = []
        if type(lock_data) is not dict:
            return False, ["TOOL_DRIFT_DENIED: lockfile must be a built-in dict"]
        if type(lock_data.get("lock_version")) is not int or lock_data.get("lock_version") != 1:
            return False, ["TOOL_DRIFT_DENIED: unsupported lock_version"]
        tools = lock_data.get("tools")
        if type(tools) is not dict:
            return False, ["TOOL_DRIFT_DENIED: missing 'tools' built-in dict"]
        expected_manifest = lock_data.get("manifest_sha256")
        if not isinstance(expected_manifest, str) or not expected_manifest:
            return False, ["TOOL_DRIFT_DENIED: missing required manifest_sha256"]
        try:
            computed_manifest = hashlib.sha256(jcs_dumps(tools).encode("utf-8")).hexdigest()
        except (JCSValidationError, TypeError, ValueError) as exc:
            return False, [f"TOOL_DRIFT_DENIED: lockfile tools canonicalization failed: {exc}"]
        if not _ct_eq_str(expected_manifest, computed_manifest):
            errors.append("TOOL_DRIFT_DENIED: manifest_sha256 mismatch")

        # Bidirectional membership check
        lock_keys = set(tools.keys())
        reg_keys = set(self._entries.keys())
        for extra in sorted(reg_keys - lock_keys):
            errors.append(f"TOOL_DRIFT_DENIED: registry tool {extra} is missing from lockfile")
        for qid in sorted(lock_keys):
            entry = self._entries.get(qid)
            if entry is None:
                errors.append(f"TOOL_DRIFT_DENIED: locked tool {qid} missing from registry")
                continue
            pin = tools[qid]
            if type(pin) is not dict:
                errors.append(f"TOOL_DRIFT_DENIED: pin entry for {qid} is malformed")
                continue
            if not isinstance(pin.get("metadata_sha256"), str) or not pin["metadata_sha256"]:
                errors.append(f"TOOL_DRIFT_DENIED: missing metadata_sha256 for {qid}")
                continue
            if not _strict_typed_eq(pin, entry.to_lock_dict()):
                errors.append(f"TOOL_DRIFT_DENIED: lockfile field or type mismatch for {qid}")
        return (len(errors) == 0), errors

    def load_lockfile(self, lock_data: Dict[str, Any]) -> None:
        """Strictly clones, verifies, and stores immutable lockfile pin records atomically."""
        try:
            snapshot = clone_strict_json(lock_data, max_nodes=MAX_JSON_NODES)
        except (JCSValidationError, TypeError, ValueError) as exc:
            raise ValueError(f"TOOL_DRIFT_DENIED: invalid lockfile structure: {exc}") from exc
        with self._lock:
            ok, errors = self._verify_lockfile_unlocked(snapshot)
            if not ok:
                raise ValueError("; ".join(errors))
            self._lock_pins = MappingProxyType({
                qid: MappingProxyType({
                    "metadata_sha256": pin["metadata_sha256"],
                    "artifact_sha256": pin["artifact_sha256"],
                    "server_identity": pin["server_identity"],
                })
                for qid, pin in snapshot["tools"].items()
            })

    def resolve_snapshot(self, tool_name: str, tool_version: Optional[str] = None) -> Optional[ResolvedToolSnapshot]:
        """Atomically resolves an immutable entry and its lockfile pin state under a single lock acquisition."""
        with self._lock:
            entry = self.get(tool_name, tool_version)
            if entry is None:
                return None
            if self._lock_pins is not None:
                pin = self._lock_pins.get(entry.qualified_id)
                if pin is None:
                    return ResolvedToolSnapshot(
                        entry=entry,
                        expected_metadata_sha256=None,
                        expected_artifact_sha256=None,
                        expected_server_identity=None,
                        pin_missing=True,
                    )
                return ResolvedToolSnapshot(
                    entry=entry,
                    expected_metadata_sha256=pin.get("metadata_sha256"),
                    expected_artifact_sha256=pin.get("artifact_sha256"),
                    expected_server_identity=pin.get("server_identity"),
                    pin_missing=False,
                )
            return ResolvedToolSnapshot(
                entry=entry,
                expected_metadata_sha256=entry.metadata_sha256,
                expected_artifact_sha256=entry.artifact_sha256,
                expected_server_identity=entry.server_identity,
                pin_missing=False,
            )

    def evaluate_snapshot(
        self,
        snapshot: ResolvedToolSnapshot,
        *,
        actual_metadata_sha256: Optional[str] = None,
        actual_artifact_sha256: Optional[str] = None,
        actual_server_identity: Optional[str] = None,
        require_runtime_observations: bool = True,
        deny_tools: Sequence[str] = (),
        deny_access_modes: Sequence[str] = (),
        allow_tools: Optional[Sequence[str]] = None,
        caller_scopes: Sequence[str] = (),
        caller_roles: Sequence[str] = (),
        caller_groups: Sequence[str] = (),
        groups_state: GroupsState = GroupsState.UNKNOWN,
        has_data_access_policy: bool = False,
        has_privileged_grant: bool = False,
        dry_run: bool = False,
    ) -> ToolEvalResult:
        """Evaluates a previously resolved immutable snapshot without re-reading registry state."""
        if type(require_runtime_observations) is not bool:
            return ToolEvalResult(
                ToolDecision.DENY,
                AccessMode.UNCLASSIFIED,
                "TOOL_DRIFT_DENIED",
                "require_runtime_observations must be a strict boolean",
            )
        entry = snapshot.entry
        if snapshot.pin_missing:
            return ToolEvalResult(
                ToolDecision.DENY,
                entry.admin_access_mode,
                "TOOL_DRIFT_DENIED",
                f"Tool {entry.qualified_id} is not pinned in active lockfile",
                entry.version,
                entry.metadata_sha256,
            )
        obs_sha = actual_metadata_sha256 if require_runtime_observations else (
            actual_metadata_sha256 if actual_metadata_sha256 is not None else entry.metadata_sha256
        )
        obs_art = actual_artifact_sha256 if require_runtime_observations else (
            actual_artifact_sha256 if actual_artifact_sha256 is not None else entry.artifact_sha256
        )
        obs_srv = actual_server_identity if require_runtime_observations else (
            actual_server_identity if actual_server_identity is not None else entry.server_identity
        )
        res = evaluate_tool_ladder(
            tool_name=entry.name,
            registered=True,
            tool_version=entry.version,
            admin_access_mode=entry.admin_access_mode,
            revoked=(entry.approval_status == ApprovalStatus.REVOKED),
            blocked_deprecated=(entry.approval_status == ApprovalStatus.DEPRECATED and entry.block_deprecated),
            expected_sha256=snapshot.expected_metadata_sha256,
            actual_sha256=obs_sha,
            expected_artifact_sha256=snapshot.expected_artifact_sha256,
            actual_artifact_sha256=obs_art,
            expected_server_identity=snapshot.expected_server_identity,
            actual_server_identity=obs_srv,
            deny_tools=deny_tools,
            deny_access_modes=deny_access_modes,
            allow_tools=allow_tools,
            required_scopes=sorted(entry.required_scopes),
            required_roles=sorted(entry.required_roles),
            required_groups=sorted(entry.required_groups),
            denied_groups=sorted(entry.denied_groups),
            caller_scopes=caller_scopes,
            caller_roles=caller_roles,
            caller_groups=caller_groups,
            groups_state=groups_state,
            has_data_access_policy=has_data_access_policy,
            has_privileged_grant=has_privileged_grant,
            requires_hitl=entry.requires_hitl,
            dry_run=dry_run,
        )
        return ToolEvalResult(
            decision=res.decision,
            access_mode=res.access_mode,
            error_code=res.error_code,
            reason=res.reason,
            resolved_version=entry.version,
            resolved_metadata_sha256=entry.metadata_sha256,
        )

    def evaluate(
        self,
        *,
        tool_name: str,
        tool_version: Optional[str] = None,
        actual_metadata_sha256: Optional[str] = None,
        actual_artifact_sha256: Optional[str] = None,
        actual_server_identity: Optional[str] = None,
        require_runtime_observations: bool = True,
        deny_tools: Sequence[str] = (),
        deny_access_modes: Sequence[str] = (),
        allow_tools: Optional[Sequence[str]] = None,
        caller_scopes: Sequence[str] = (),
        caller_roles: Sequence[str] = (),
        caller_groups: Sequence[str] = (),
        groups_state: GroupsState = GroupsState.UNKNOWN,
        has_data_access_policy: bool = False,
        has_privileged_grant: bool = False,
        dry_run: bool = False,
    ) -> ToolEvalResult:
        if type(require_runtime_observations) is not bool:
            return ToolEvalResult(
                ToolDecision.DENY,
                AccessMode.UNCLASSIFIED,
                "TOOL_DRIFT_DENIED",
                "require_runtime_observations must be a strict boolean",
            )
        with self._lock:
            snap = self.resolve_snapshot(tool_name, tool_version)
            if snap is None:
                return evaluate_tool_ladder(tool_name=tool_name, registered=False, dry_run=dry_run)
            return self.evaluate_snapshot(
                snap,
                actual_metadata_sha256=actual_metadata_sha256,
                actual_artifact_sha256=actual_artifact_sha256,
                actual_server_identity=actual_server_identity,
                require_runtime_observations=require_runtime_observations,
                deny_tools=deny_tools,
                deny_access_modes=deny_access_modes,
                allow_tools=allow_tools,
                caller_scopes=caller_scopes,
                caller_roles=caller_roles,
                caller_groups=caller_groups,
                groups_state=groups_state,
                has_data_access_policy=has_data_access_policy,
                has_privileged_grant=has_privileged_grant,
                dry_run=dry_run,
            )
