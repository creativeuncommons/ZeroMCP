#!/usr/bin/env python3
"""
ZeroMCP Enterprise Identity Context, Token Validation & Claim Policy Engine
===========================================================================
Pure Python standard library implementation of ZeroStack v2.0 Gate G1 identity rules:
- Mutually exclusive trust domains selected strictly from trusted server config:
  * internal_zeromcp: HS256 only, requires iss/aud/exp/token_purpose/sub/tenant_id
    AND mandatory required_token_purpose on IssuerProfile.
  * external_idp: strictly allowlists RS256/ES256 only via injected hook, requires
    non-empty tenant_id.
- Numbered 8-step token validation precedence (CONFORMANCE_SPEC.md Sec 4).
- Rejects alg=none, HS256/HS384/HS512 on external_idp, unknown/empty crit extensions,
  ID/app-only tokens for Entra OBO.
- Classifies external app-only tokens (`idtyp=app` or missing delegated `scp`) as
  PrincipalType.SERVICE with initiating_human=None (never HUMAN!).
- Binds structured `sub` tenant strictly to validated token tenant; uses lossless
  encoding for unstructured subjects.
- Compares UTF-8 encoded bytes inside hmac.compare_digest (never raises TypeError
  on non-ASCII strings).
- ASCII space (' ') delimiter for OAuth `scp`/`scope` per RFC 6749 Sec 3.3.

Zero external dependencies: 100% Python standard library.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import time
import unicodedata
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, FrozenSet, List, Optional, Protocol, Sequence, Set, Tuple
from urllib.parse import quote

try:
    from .zeromcp_jcs import MAX_JSON_BYTES, SAFE_INT_MAX, JCSValidationError, parse_json_strict
except ImportError:
    from zeromcp_jcs import MAX_JSON_BYTES, SAFE_INT_MAX, JCSValidationError, parse_json_strict

_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", re.ASCII)
_ASCII_SCHEME_RE = re.compile(r"^[a-z][a-z0-9_.-]*$", re.ASCII)
_ASCII_TENANT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$", re.ASCII)
_PRINCIPAL_ID_RE = re.compile(r"^(?:[A-Za-z0-9._~@-]|%[0-9A-F]{2})+$", re.ASCII)
_OAUTH_SCOPE_TOK_RE = re.compile(r"^[\x21\x23-\x5b\x5d-\x7e]+$", re.ASCII)
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$", re.ASCII)
_ALLOWED_EXTERNAL_ALGS = frozenset({"RS256", "ES256"})
_ALLOWED_STRUCTURED_SCHEMES = frozenset({"agent", "service", "human"})
_HUMAN_SCHEMES = frozenset({"human", "entra", "user"})


def validate_principal_type_scheme(principal_type: "PrincipalType", scheme: str) -> bool:
    """Enforces exact PrincipalType enum identity <-> scheme mapping."""
    if not isinstance(principal_type, PrincipalType):
        return False
    if principal_type is PrincipalType.HUMAN:
        return scheme in _HUMAN_SCHEMES
    if principal_type is PrincipalType.AGENT:
        return scheme == "agent"
    if principal_type is PrincipalType.SERVICE:
        return scheme == "service"
    return False


_UNRESERVED_PID_BYTES = frozenset(
    list(range(ord("0"), ord("9") + 1))
    + list(range(ord("A"), ord("Z") + 1))
    + list(range(ord("a"), ord("z") + 1))
    + [ord("."), ord("_"), ord("~"), ord("@"), ord("-")]
)


def _has_control_char(s: str) -> bool:
    return any(unicodedata.category(ch) == "Cc" for ch in s)


def _has_unreserved_percent_escape(pid: str) -> bool:
    i = 0
    n = len(pid)
    while i < n:
        if pid[i] == "%":
            if i + 2 >= n:
                return True
            val = int(pid[i + 1 : i + 3], 16)
            if val in _UNRESERVED_PID_BYTES:
                return True
            i += 3
        else:
            i += 1
    return False


def validate_ascii_tenant(tenant_id: str) -> str:
    """Validates strict ASCII tenant grammar and returns ASCII-lowercased value."""
    if not isinstance(tenant_id, str) or _has_control_char(tenant_id):
        raise ValueError("tenant_id must be a control-free ASCII string")
    t = tenant_id.strip(" ")
    if not t or not t.isascii() or not _ASCII_TENANT_RE.fullmatch(t):
        raise ValueError(f"Invalid ASCII tenant_id: {tenant_id!r}")
    return t.lower()


def validate_str_collection(
    val: Any,
    field_name: str,
    *,
    allow_none: bool = True,
) -> Tuple[str, ...]:
    """Rejects bare str/bytes and non-string items before converting to a tuple of str."""
    if val is None:
        if allow_none:
            return ()
        raise ValueError(f"{field_name} must be a collection of strings")
    if not isinstance(val, (list, tuple, set, frozenset)) or not all(isinstance(x, str) for x in val):
        raise ValueError(f"{field_name} must be a collection of strings (bare str/bytes rejected)")
    return tuple(val)


class TrustDomain(str, Enum):
    INTERNAL_ZEROMCP = "internal_zeromcp"
    EXTERNAL_IDP = "external_idp"


class GroupsState(str, Enum):
    KNOWN = "KNOWN"
    UNKNOWN = "UNKNOWN"


class PrincipalType(str, Enum):
    HUMAN = "human"
    AGENT = "agent"
    SERVICE = "service"


def _b64url_decode_strict(segment: str) -> bytes:
    if not isinstance(segment, str) or not _B64URL_RE.fullmatch(segment):
        raise ValueError("Invalid unpadded base64url segment")
    pad = (4 - (len(segment) % 4)) % 4
    if pad == 3:
        raise ValueError("Invalid base64url length")
    raw = base64.urlsafe_b64decode((segment + ("=" * pad)).encode("ascii"))
    if _b64url_encode(raw) != segment:
        raise ValueError("Non-canonical base64url trailing pad bits")
    return raw


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _ct_eq_str(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def canonical_principal_id(scheme: str, tenant_id: str, principal_id: str) -> str:
    """Builds canonical `<scheme>:<tenant_id>:<principal_id>` with strict ASCII/percent-encoded grammar."""
    for label, part in (("scheme", scheme), ("tenant_id", tenant_id), ("principal_id", principal_id)):
        if not isinstance(part, str) or _has_control_char(part):
            raise ValueError(f"Principal {label} must be a control-free string")
        if not part.strip(" "):
            raise ValueError(f"Principal {label} cannot be empty")
        if ":" in part:
            raise ValueError(f"Principal {label} must not contain ':'")
    raw_scheme = scheme.strip(" ")
    if not raw_scheme.isascii():
        raise ValueError(f"Principal scheme must be ASCII: {scheme!r}")
    norm_scheme = raw_scheme.lower()
    if not _ASCII_SCHEME_RE.fullmatch(norm_scheme):
        raise ValueError(f"Invalid principal scheme: {scheme!r}")
    norm_tenant = validate_ascii_tenant(tenant_id)
    norm_pid = principal_id.strip(" ")
    if not _PRINCIPAL_ID_RE.fullmatch(norm_pid) or _has_unreserved_percent_escape(norm_pid):
        raise ValueError(f"Invalid principal_id characters or percent-escape: {principal_id!r}")
    if _UUID_RE.fullmatch(norm_pid):
        norm_pid = norm_pid.lower()
    return f"{norm_scheme}:{norm_tenant}:{norm_pid}"


def canonicalize_existing_principal(raw: str) -> str:
    """Parses and canonicalizes an existing `<scheme>:<tenant_id>:<principal_id>` string."""
    if not isinstance(raw, str) or _has_control_char(raw):
        raise ValueError("Principal must be a control-free string")
    parts = raw.split(":")
    if len(parts) != 3:
        raise ValueError(f"Principal {raw!r} must have exactly 3 ':'-separated segments")
    return canonical_principal_id(parts[0], parts[1], parts[2])


def _encode_sub_segment(sub: str) -> str:
    """Collision-free encoding for unstructured subject identifiers (uppercase %XX, ASCII-space trimmed)."""
    if not isinstance(sub, str) or _has_control_char(sub):
        raise ValueError("Subject must be a control-free string")
    return quote(sub.strip(" "), safe="-._~@")


class ExternalVerifierHook(Protocol):
    """Protocol for externally vetted RS256/ES256 JWKS verification."""

    def verify(
        self,
        header: Dict[str, Any],
        signing_input: bytes,
        signature: bytes,
        issuer: "IssuerProfile",
    ) -> bool:
        ...


@dataclass(frozen=True)
class IssuerProfile:
    """Trusted server-side issuer configuration (never derived from token claims)."""

    trust_domain: TrustDomain
    issuer: str
    audience: str
    tenant_id: str
    pinned_algs: Optional[FrozenSet[str]] = None
    clock_skew_seconds: int = 60
    require_delegated_user: bool = False
    absent_groups_means_empty: bool = False
    require_oid: bool = True
    tenant_claim: str = "tid"
    jwks_url: Optional[str] = None
    supported_crit: FrozenSet[str] = field(default_factory=frozenset)
    required_token_purpose: Optional[str] = None
    hs256_secret: Optional[bytes] = field(default=None, repr=False)
    external_verifier: Optional[ExternalVerifierHook] = None

    def __post_init__(self) -> None:
        if not isinstance(self.trust_domain, TrustDomain):
            raise ValueError("trust_domain must be a TrustDomain enum member")
        if not isinstance(self.issuer, str) or _has_control_char(self.issuer) or not self.issuer.strip(" "):
            raise ValueError("issuer must be a non-blank, control-free string")
        if not isinstance(self.audience, str) or _has_control_char(self.audience) or not self.audience.strip(" "):
            raise ValueError("audience must be a non-blank, control-free string")
        validate_ascii_tenant(self.tenant_id)
        if type(self.require_delegated_user) is not bool:
            raise ValueError("require_delegated_user must be a real boolean")
        if type(self.absent_groups_means_empty) is not bool:
            raise ValueError("absent_groups_means_empty must be a real boolean")
        if type(self.require_oid) is not bool:
            raise ValueError("require_oid must be a real boolean")
        if type(self.clock_skew_seconds) is not int:
            raise ValueError("clock_skew_seconds must be a real integer")
        if self.clock_skew_seconds < 0 or self.clock_skew_seconds > 60:
            raise ValueError("clock_skew_seconds must be within [0, 60]")
        norm_crit = frozenset(validate_str_collection(self.supported_crit, "supported_crit", allow_none=False))
        if len(norm_crit) > 0:
            raise ValueError("Gate G1 implements no JOSE crit extension handlers; supported_crit must be empty")
        object.__setattr__(self, "supported_crit", norm_crit)
        if self.hs256_secret is not None:
            if not isinstance(self.hs256_secret, bytes) or len(self.hs256_secret) < 32:
                raise ValueError("hs256_secret must be bytes of length >= 32 when provided")
        if self.pinned_algs is not None:
            frozen_algs = frozenset(validate_str_collection(self.pinned_algs, "pinned_algs", allow_none=False))
            if len(frozen_algs) == 0:
                raise ValueError("pinned_algs cannot be explicitly empty")
            object.__setattr__(self, "pinned_algs", frozen_algs)
        if self.trust_domain == TrustDomain.INTERNAL_ZEROMCP:
            if self.pinned_algs is None:
                object.__setattr__(self, "pinned_algs", frozenset({"HS256"}))
            if self.pinned_algs != frozenset({"HS256"}):
                raise ValueError("internal_zeromcp profile permits HS256 only")
            if (
                not isinstance(self.required_token_purpose, str)
                or _has_control_char(self.required_token_purpose)
                or not self.required_token_purpose.strip(" ")
            ):
                raise ValueError("internal_zeromcp profile requires non-empty control-free required_token_purpose")
        elif self.trust_domain == TrustDomain.EXTERNAL_IDP:
            if self.pinned_algs is None:
                object.__setattr__(self, "pinned_algs", _ALLOWED_EXTERNAL_ALGS)
            if not set(self.pinned_algs).issubset(_ALLOWED_EXTERNAL_ALGS):
                raise ValueError(f"external_idp profile strictly allowlists {sorted(_ALLOWED_EXTERNAL_ALGS)} only")
        else:
            raise ValueError(f"Unknown trust_domain: {self.trust_domain!r}")


@dataclass(frozen=True)
class IdentityContext:
    """Verified, tenant-bound caller identity propagated across the unified pipeline."""

    trust_domain: TrustDomain
    principal_id: str
    principal_type: PrincipalType
    tenant_id: str
    issuer: str
    audience: str
    subject: str
    scopes: FrozenSet[str] = field(default_factory=frozenset)
    roles: FrozenSet[str] = field(default_factory=frozenset)
    groups: FrozenSet[str] = field(default_factory=frozenset)
    groups_state: GroupsState = GroupsState.UNKNOWN
    initiating_human: Optional[str] = None
    actor_id: Optional[str] = None
    autonomous_owner_principal: Optional[str] = None
    token_purpose: Optional[str] = None
    jti: Optional[str] = None
    exp: Optional[int] = None

    def __post_init__(self) -> None:
        if not isinstance(self.trust_domain, TrustDomain):
            raise ValueError("IdentityContext.trust_domain must be a TrustDomain")
        if not isinstance(self.principal_type, PrincipalType):
            raise ValueError("IdentityContext.principal_type must be a PrincipalType")
        if self.groups_state is not GroupsState.KNOWN and self.groups_state is not GroupsState.UNKNOWN:
            raise ValueError("IdentityContext.groups_state must be a GroupsState member")
        for sfield in ("issuer", "audience", "subject"):
            val = getattr(self, sfield)
            if not isinstance(val, str):
                raise ValueError(f"IdentityContext.{sfield} must be a string")
        if _has_control_char(self.subject):
            raise ValueError("IdentityContext.subject must be control-free")
        norm_tid = validate_ascii_tenant(self.tenant_id)
        norm_pid = canonicalize_existing_principal(self.principal_id)
        p_scheme, p_tenant, p_id = norm_pid.split(":")
        if p_tenant != norm_tid:
            raise ValueError("IdentityContext.principal_id tenant does not match IdentityContext.tenant_id")
        if not validate_principal_type_scheme(self.principal_type, p_scheme):
            raise ValueError("IdentityContext.principal_type contradicts principal_id scheme")
        object.__setattr__(self, "tenant_id", norm_tid)
        object.__setattr__(self, "principal_id", norm_pid)
        if self.initiating_human is not None:
            ih = canonicalize_existing_principal(self.initiating_human)
            ih_scheme, ih_tenant, ih_pid = ih.split(":")
            if ih_scheme not in _HUMAN_SCHEMES or ih_tenant != norm_tid:
                raise ValueError("IdentityContext.initiating_human must be a same-tenant human principal")
            if self.principal_type == PrincipalType.HUMAN and ih_pid != p_id:
                raise ValueError("IdentityContext.initiating_human contradicts HUMAN principal_id")
            object.__setattr__(self, "initiating_human", ih)
        if self.autonomous_owner_principal is not None:
            ow = canonicalize_existing_principal(self.autonomous_owner_principal)
            ow_scheme, ow_tenant, _ow_pid = ow.split(":")
            if ow_scheme not in _HUMAN_SCHEMES or ow_tenant != norm_tid:
                raise ValueError("IdentityContext.autonomous_owner_principal must be a same-tenant human principal")
            object.__setattr__(self, "autonomous_owner_principal", ow)
        for field_name in ("scopes", "roles", "groups"):
            raw = getattr(self, field_name)
            object.__setattr__(self, field_name, frozenset(validate_str_collection(raw, field_name, allow_none=False)))
        if self.exp is not None and type(self.exp) is not int:
            raise ValueError("IdentityContext.exp must be None or a real integer")


@dataclass(frozen=True)
class ValidationOutcome:
    allowed: bool
    decision: str  # "ALLOW" | "DENY"
    error_code: Optional[str] = None
    reason: str = ""
    identity: Optional[IdentityContext] = None
    groups_state: Optional[GroupsState] = None


def _parse_raw_scp_syntax(claims: Dict[str, Any]) -> FrozenSet[str]:
    """Parses top-level `scp` syntax accepting both Entra space-delimited `str` and Okta `list[str]`."""
    scp = claims.get("scp")
    if isinstance(scp, str) and scp:
        parts = scp.split(" ")
    elif isinstance(scp, list) and scp and all(isinstance(t, str) and t for t in scp):
        parts = scp
    else:
        return frozenset()
    if not all(_OAUTH_SCOPE_TOK_RE.fullmatch(tok) for tok in parts):
        return frozenset()
    return frozenset(parts)


def parse_delegated_scp(claims: Dict[str, Any]) -> FrozenSet[str]:
    """
    Extracts Entra/OAuth delegated user scopes STRICTLY from top-level string `scp`,
    validating single ASCII space delimiters and RFC 6749 Sec 3.3 nqchar grammar.
    Returns empty frozenset if missing, non-string, malformed, empty, or explicit non-'user' `idtyp`.
    """
    idtyp = claims.get("idtyp")
    if idtyp is not None and idtyp != "user":
        return frozenset()
    return _parse_raw_scp_syntax(claims)


def parse_exact_scopes(
    claims: Dict[str, Any],
    *,
    trust_domain: TrustDomain = TrustDomain.EXTERNAL_IDP,
) -> FrozenSet[str]:
    """
    Extracts exact RFC 6749 Sec 3.3 scope tokens from TOP-LEVEL claims only
    using strict single ASCII space (' ') delimiter.
    - Explicit app-only tokens (`idtyp == "app"`) ALWAYS yield empty delegated scopes.
    - `EXTERNAL_IDP` derives delegated scopes EXCLUSIVELY from string-valued `scp`.
    - `INTERNAL_ZEROMCP` also permits string `scope` and list-of-string `scopes`.
    Never reads `act.scp`, `act.roles`, or nested `act.act`.
    """
    if not isinstance(trust_domain, TrustDomain):
        raise ValueError("trust_domain must be a TrustDomain")
    idtyp = claims.get("idtyp")
    if idtyp is not None and idtyp != "user":
        return frozenset()
    if trust_domain == TrustDomain.EXTERNAL_IDP:
        return parse_delegated_scp(claims)

    tokens: Set[str] = set(parse_delegated_scp(claims))

    scope_str = claims.get("scope")
    if isinstance(scope_str, str) and scope_str:
        parts = scope_str.split(" ")
        if all(_OAUTH_SCOPE_TOK_RE.fullmatch(tok) for tok in parts):
            tokens.update(parts)

    internal_scopes = claims.get("scopes")
    if isinstance(internal_scopes, list):
        if internal_scopes and all(isinstance(x, str) and bool(_OAUTH_SCOPE_TOK_RE.fullmatch(x)) for x in internal_scopes):
            tokens.update(internal_scopes)

    return frozenset(tokens)


def parse_exact_roles(claims: Dict[str, Any]) -> FrozenSet[str]:
    roles = claims.get("roles")
    if isinstance(roles, list) and all(isinstance(x, str) for x in roles):
        return frozenset(r for r in roles if r)
    return frozenset()


def resolve_groups_state(
    claims: Dict[str, Any],
    *,
    absent_groups_means_empty: bool = False,
) -> Tuple[GroupsState, FrozenSet[str]]:
    """
    Determines group membership state (`KNOWN` | `UNKNOWN`) per CONFORMANCE_SPEC.md Sec 4.4.
    Never follows URLs in `_claim_sources`.
    """
    if "hasgroups" in claims:
        hg = claims["hasgroups"]
        if type(hg) is not bool or hg is True:
            return GroupsState.UNKNOWN, frozenset()

    if "_claim_names" in claims:
        cn = claims["_claim_names"]
        if not isinstance(cn, dict) or "groups" in cn:
            return GroupsState.UNKNOWN, frozenset()

    if "groups" not in claims:
        if absent_groups_means_empty is True:
            return GroupsState.KNOWN, frozenset()
        return GroupsState.UNKNOWN, frozenset()

    raw_groups = claims["groups"]
    if not isinstance(raw_groups, list) or not all(isinstance(g, str) for g in raw_groups):
        return GroupsState.UNKNOWN, frozenset()

    return GroupsState.KNOWN, frozenset(g for g in raw_groups if g)


def _audience_matches(claim_aud: Any, expected_aud: str) -> bool:
    if isinstance(claim_aud, str):
        return not _has_control_char(claim_aud) and _ct_eq_str(claim_aud, expected_aud)
    if isinstance(claim_aud, list) and all(isinstance(x, str) and not _has_control_char(x) for x in claim_aud):
        return any(_ct_eq_str(x, expected_aud) for x in claim_aud)
    return False


def _extract_actor_id(claims: Dict[str, Any]) -> Optional[str]:
    """Extracts immediate `act.sub` for attribution ONLY (never grants privileges)."""
    act = claims.get("act")
    if isinstance(act, dict):
        raw = act.get("sub")
        if isinstance(raw, str) and not _has_control_char(raw) and raw.strip(" "):
            return raw.strip(" ")
    return None


def _is_id_token(claims: Dict[str, Any], delegated_scp: FrozenSet[str]) -> bool:
    """Identifies OIDC ID tokens regardless of roles or require_delegated_user."""
    idtyp = claims.get("idtyp")
    if idtyp == "id":
        return True
    if "nonce" in claims and not delegated_scp:
        return True
    return False


def _is_delegated_user_access_token(claims: Dict[str, Any], delegated_scp: FrozenSet[str]) -> bool:
    """Entra OBO predicate: rejects ID tokens and app-only tokens; requires valid top-level `scp`."""
    idtyp = claims.get("idtyp")
    if idtyp is not None and idtyp != "user":
        return False
    if "nonce" in claims and not delegated_scp:
        return False
    if not delegated_scp:
        return False
    oid = claims.get("oid")
    sub = claims.get("sub")
    return (isinstance(oid, str) and bool(oid.strip(" "))) or (isinstance(sub, str) and bool(sub.strip(" ")))


def evaluate_token_header_and_claims(
    header: Dict[str, Any],
    claims: Dict[str, Any],
    issuer_profile: IssuerProfile,
    *,
    signature_valid: bool,
    now_seconds: Optional[float] = None,
) -> ValidationOutcome:
    """
    Runs the exact 8-step token validation precedence (CONFORMANCE_SPEC.md Sec 4.1)
    assuming cryptographic signature verification was already computed by the caller.
    """
    try:
        if not isinstance(header, dict) or not isinstance(claims, dict):
            return ValidationOutcome(False, "DENY", "MISSING_CLAIM", "JWT header and claims must be dicts")
        now = int(time.time() if now_seconds is None else now_seconds)
        skew = int(issuer_profile.clock_skew_seconds)

        # Step 1: Trusted-config domain & algorithm check
        alg = header.get("alg")
        if not isinstance(alg, str) or alg.lower() == "none":
            return ValidationOutcome(False, "DENY", "ALG_CONFUSION_DENIED", "alg=none or missing algorithm rejected")
        if issuer_profile.trust_domain == TrustDomain.INTERNAL_ZEROMCP and alg != "HS256":
            return ValidationOutcome(False, "DENY", "ALG_CONFUSION_DENIED", "internal_zeromcp permits HS256 only")
        if issuer_profile.trust_domain == TrustDomain.EXTERNAL_IDP and alg not in _ALLOWED_EXTERNAL_ALGS:
            return ValidationOutcome(False, "DENY", "ALG_CONFUSION_DENIED", "Non-asymmetric alg forbidden on external_idp")
        if alg not in issuer_profile.pinned_algs:
            return ValidationOutcome(False, "DENY", "ALG_CONFUSION_DENIED", f"Algorithm {alg!r} not pinned for issuer")

        # Step 2: Reject unencoded JWT payload (`b64`) and all `crit` extensions (no handlers in Gate G1)
        if "b64" in header and header["b64"] is not True:
            return ValidationOutcome(False, "DENY", "UNKNOWN_CRIT", "RFC 7797 unencoded JWT payload ('b64') is forbidden")
        if len(issuer_profile.supported_crit) > 0:
            return ValidationOutcome(False, "DENY", "UNKNOWN_CRIT", "Non-empty supported_crit is unsupported in Gate G1")
        if "crit" in header:
            return ValidationOutcome(False, "DENY", "UNKNOWN_CRIT", "JOSE crit header extensions are unsupported in Gate G1")

        # Step 3: Cryptographic signature verification (strict bool)
        if signature_valid is not True:
            return ValidationOutcome(False, "DENY", "INVALID_SIGNATURE", "Token signature verification failed")

        # Step 4: Required claims presence & strict types (ASCII-space-only trimming)
        if issuer_profile.trust_domain == TrustDomain.INTERNAL_ZEROMCP:
            required_keys = ("iss", "aud", "exp", "token_purpose", "sub", "tenant_id")
        else:
            required_keys = ("iss", "aud", "exp", "sub")
        for rk in required_keys:
            val = claims.get(rk)
            if val is None or (isinstance(val, str) and not val.strip(" ")):
                return ValidationOutcome(False, "DENY", "MISSING_CLAIM", f"Missing required claim {rk!r}")
        if not isinstance(claims["sub"], str) or _has_control_char(claims["sub"]):
            return ValidationOutcome(False, "DENY", "MISSING_CLAIM", "Claim 'sub' must be a control-free string")
        if not isinstance(claims["iss"], str) or _has_control_char(claims["iss"]):
            return ValidationOutcome(False, "DENY", "MISSING_CLAIM", "Claim 'iss' must be a control-free string")
        if issuer_profile.trust_domain == TrustDomain.INTERNAL_ZEROMCP and (
            not isinstance(claims["token_purpose"], str) or _has_control_char(claims["token_purpose"])
        ):
            return ValidationOutcome(False, "DENY", "MISSING_CLAIM", "Claim 'token_purpose' must be a control-free string")
        if type(claims["exp"]) is not int or abs(claims["exp"]) > SAFE_INT_MAX:
            return ValidationOutcome(False, "DENY", "MISSING_CLAIM", "Claim 'exp' must be a safe-range integer NumericDate")
        if "nbf" in claims and (type(claims["nbf"]) is not int or abs(claims["nbf"]) > SAFE_INT_MAX):
            return ValidationOutcome(False, "DENY", "MISSING_CLAIM", "Claim 'nbf' must be a safe-range integer NumericDate")

        # Step 5: Exact iss and tenant binding
        iss = claims["iss"]
        if not _ct_eq_str(iss, issuer_profile.issuer):
            return ValidationOutcome(False, "DENY", "TOKEN_ISS_TENANT_MISMATCH", "Issuer mismatch")
        if issuer_profile.trust_domain == TrustDomain.EXTERNAL_IDP:
            claim_tid = claims.get(issuer_profile.tenant_claim)
            if claim_tid is None and not issuer_profile.require_oid:
                # Okta / standard OIDC issuers without per-token tenant claim bind to issuer profile tenant
                claim_tid = issuer_profile.tenant_id
        else:
            claim_tid = claims.get("tenant_id")
        if not isinstance(claim_tid, str) or not claim_tid.strip(" "):
            return ValidationOutcome(False, "DENY", "TOKEN_ISS_TENANT_MISMATCH", "Missing tenant identifier claim")
        try:
            norm_claim_tid = validate_ascii_tenant(claim_tid)
            norm_prof_tid = validate_ascii_tenant(issuer_profile.tenant_id)
        except ValueError:
            return ValidationOutcome(False, "DENY", "TOKEN_ISS_TENANT_MISMATCH", "Non-ASCII or malformed tenant identifier")
        if not _ct_eq_str(norm_claim_tid, norm_prof_tid):
            return ValidationOutcome(False, "DENY", "TOKEN_ISS_TENANT_MISMATCH", "Tenant ID mismatch for issuer")

        # Step 6: Audience match
        if not _audience_matches(claims.get("aud"), issuer_profile.audience):
            return ValidationOutcome(False, "DENY", "TOKEN_AUD_INVALID", "Audience mismatch")

        # Step 7: Temporal validity (integer arithmetic; bounded skew <= 60s)
        if now >= claims["exp"] + skew:
            return ValidationOutcome(False, "DENY", "TOKEN_EXPIRED", "Token expired")
        if "nbf" in claims and now < claims["nbf"] - skew:
            return ValidationOutcome(False, "DENY", "TOKEN_NOT_YET_VALID", "Token not yet valid (nbf)")

        # Step 8: Common token-type consistency checks, then domain-specific predicates
        scopes = parse_exact_scopes(claims, trust_domain=issuer_profile.trust_domain)
        delegated_scp = parse_delegated_scp(claims)
        roles = parse_exact_roles(claims)
        if "nonce" in claims:
            nonce_val = claims["nonce"]
            if not isinstance(nonce_val, str) or _has_control_char(nonce_val):
                return ValidationOutcome(
                    False,
                    "DENY",
                    "MISSING_CLAIM",
                    "Claim 'nonce' must be a control-free string when present",
                )
        if "act" in claims and claims["act"] is not None:
            act_obj = claims["act"]
            if not isinstance(act_obj, dict):
                return ValidationOutcome(False, "DENY", "MISSING_CLAIM", "Claim 'act' must be a JSON object when present")
            if "sub" in act_obj and act_obj["sub"] is not None:
                act_sub = act_obj["sub"]
                if not isinstance(act_sub, str) or _has_control_char(act_sub) or not act_sub.strip(" "):
                    return ValidationOutcome(False, "DENY", "MISSING_CLAIM", "Claim 'act.sub' must be a non-blank control-free string")
        if "token_purpose" in claims and claims["token_purpose"] is not None:
            tp_val = claims["token_purpose"]
            if not isinstance(tp_val, str) or _has_control_char(tp_val):
                return ValidationOutcome(False, "DENY", "MISSING_CLAIM", "Claim 'token_purpose' must be a control-free string when present")
        if "jti" in claims and claims["jti"] is not None:
            jti_val = claims["jti"]
            if not isinstance(jti_val, str) or _has_control_char(jti_val):
                return ValidationOutcome(False, "DENY", "MISSING_CLAIM", "Claim 'jti' must be a control-free string when present")
        if "oid" in claims:
            if not isinstance(claims["oid"], str) or _has_control_char(claims["oid"]):
                return ValidationOutcome(
                    False,
                    "DENY",
                    "MISSING_CLAIM",
                    "Claim 'oid' must be a control-free string when present",
                )
        idtyp = claims.get("idtyp")
        if idtyp is not None:
            if not isinstance(idtyp, str) or _has_control_char(idtyp):
                return ValidationOutcome(False, "DENY", "MISSING_CLAIM", "Claim 'idtyp' must be a control-free string when present")
            if idtyp == "id":
                return ValidationOutcome(
                    False,
                    "DENY",
                    "INVALID_TOKEN_TYPE",
                    "ID tokens are never accepted as API access tokens",
                )
            if idtyp == "app":
                has_explicit_app_type = True
            elif idtyp == "user":
                has_explicit_app_type = False
            else:
                return ValidationOutcome(
                    False,
                    "DENY",
                    "INVALID_TOKEN_TYPE",
                    "Unsupported 'idtyp' claim value",
                )
        else:
            has_explicit_app_type = False
        if _is_id_token(claims, delegated_scp):
            return ValidationOutcome(
                False,
                "DENY",
                "INVALID_TOKEN_TYPE",
                "ID tokens are never accepted as API access tokens",
            )
        if has_explicit_app_type and "scp" in claims:
            return ValidationOutcome(
                False,
                "DENY",
                "INVALID_TOKEN_TYPE",
                "Contradictory app-only idtyp=app token carrying delegated scp claim",
            )
        if issuer_profile.trust_domain == TrustDomain.INTERNAL_ZEROMCP:
            if not isinstance(claims.get("token_purpose"), str) or not _ct_eq_str(
                claims["token_purpose"], issuer_profile.required_token_purpose or ""
            ):
                return ValidationOutcome(False, "DENY", "INVALID_TOKEN_TYPE", "Unexpected internal token_purpose")
        else:
            if issuer_profile.require_delegated_user:
                if not _is_delegated_user_access_token(claims, delegated_scp):
                    return ValidationOutcome(
                        False,
                        "DENY",
                        "INVALID_TOKEN_TYPE",
                        "Entra OBO requires a delegated user access token with valid top-level scp",
                    )
            else:
                if not has_explicit_app_type and not _is_delegated_user_access_token(claims, delegated_scp):
                    return ValidationOutcome(
                        False,
                        "DENY",
                        "INVALID_TOKEN_TYPE",
                        "Ambiguous external token rejected (requires valid top-level scp or explicit idtyp=app)",
                    )

        groups_state, groups = resolve_groups_state(
            claims,
            absent_groups_means_empty=issuer_profile.absent_groups_means_empty,
        )

        sub = claims["sub"].strip(" ")
        tid_out = validate_ascii_tenant(issuer_profile.tenant_id)
        init_human: Optional[str] = None
        out_scopes = scopes

        if issuer_profile.trust_domain == TrustDomain.EXTERNAL_IDP:
            is_app_only = has_explicit_app_type
            oid_trimmed: Optional[str] = None
            if "oid" in claims:
                oid_trimmed = claims["oid"].strip(" ")
                if not oid_trimmed:
                    return ValidationOutcome(
                        False,
                        "DENY",
                        "MISSING_CLAIM",
                        "Claim 'oid' cannot be blank when present",
                    )
                # Enforce canonical principal grammar for BOTH delegated and app-only tokens
                canonical_principal_id("entra", tid_out, oid_trimmed)
            if is_app_only:
                if oid_trimmed is not None:
                    pid = canonical_principal_id("service", tid_out, oid_trimmed)
                else:
                    pid = canonical_principal_id("service", tid_out, _encode_sub_segment(sub))
                ptype = PrincipalType.SERVICE
                init_human = None
                out_scopes = frozenset()  # App-only SERVICE identities never inherit delegated scopes
            elif oid_trimmed is not None:
                pid = canonical_principal_id("entra", tid_out, oid_trimmed)
                ptype = PrincipalType.HUMAN
                init_human = pid
            elif issuer_profile.require_oid:
                return ValidationOutcome(
                    False,
                    "DENY",
                    "MISSING_CLAIM",
                    "Delegated external token requires 'oid' claim",
                )
            else:
                pid = canonical_principal_id("user", tid_out, _encode_sub_segment(sub))
                ptype = PrincipalType.HUMAN
                init_human = pid
        else:
            # Structured `scheme:tenant:id` subjects accepted ONLY from internal domain
            # with allowlisted scheme and tenant matching validated tid_out.
            parts = sub.split(":")
            if len(parts) == 3 and parts[0].strip(" ").isascii() and parts[0].strip(" ").lower() in _ALLOWED_STRUCTURED_SCHEMES:
                s0 = parts[0].strip(" ").lower()
                try:
                    s1 = validate_ascii_tenant(parts[1])
                except ValueError:
                    return ValidationOutcome(
                        False,
                        "DENY",
                        "TOKEN_ISS_TENANT_MISMATCH",
                        "Structured subject tenant is non-ASCII or malformed",
                    )
                s2 = parts[2].strip(" ")
                if s1 != tid_out:
                    return ValidationOutcome(
                        False,
                        "DENY",
                        "TOKEN_ISS_TENANT_MISMATCH",
                        "Structured subject tenant does not match validated token tenant",
                    )
                pid = canonical_principal_id(s0, tid_out, s2)
                ptype = (
                    PrincipalType.AGENT
                    if s0 == "agent"
                    else (PrincipalType.SERVICE if s0 == "service" else PrincipalType.HUMAN)
                )
            else:
                pid = canonical_principal_id("agent", tid_out, _encode_sub_segment(sub))
                ptype = PrincipalType.AGENT

            if has_explicit_app_type and ptype == PrincipalType.HUMAN:
                return ValidationOutcome(
                    False,
                    "DENY",
                    "INVALID_TOKEN_TYPE",
                    "Contradictory app-only idtyp=app token with human subject",
                )
            if ptype == PrincipalType.HUMAN:
                init_human = pid
                if "initiating_human" in claims and claims["initiating_human"] is not None:
                    raw_ih = claims["initiating_human"]
                    if not isinstance(raw_ih, str) or _has_control_char(raw_ih) or not raw_ih.strip(" "):
                        return ValidationOutcome(False, "DENY", "MISSING_CLAIM", "Invalid initiating_human claim")
                    ih_canon = canonicalize_existing_principal(raw_ih)
                    ih_scheme, ih_tenant, ih_pid = ih_canon.split(":")
                    if ih_scheme not in _HUMAN_SCHEMES:
                        return ValidationOutcome(
                            False,
                            "DENY",
                            "MISSING_CLAIM",
                            f"initiating_human must use a human scheme, got {ih_scheme!r}",
                        )
                    if ih_tenant != tid_out or ih_pid != pid.split(":")[2]:
                        return ValidationOutcome(
                            False,
                            "DENY",
                            "TOKEN_ISS_TENANT_MISMATCH",
                            "initiating_human contradicts authenticated human subject",
                        )
            else:
                raw_ih = claims.get("initiating_human")
                if raw_ih is not None:
                    if not isinstance(raw_ih, str) or _has_control_char(raw_ih) or not raw_ih.strip(" "):
                        return ValidationOutcome(False, "DENY", "MISSING_CLAIM", "Invalid initiating_human claim")
                    init_human = canonicalize_existing_principal(raw_ih)
                    ih_scheme, ih_tenant, _ih_pid = init_human.split(":")
                    if ih_scheme not in _HUMAN_SCHEMES:
                        return ValidationOutcome(
                            False,
                            "DENY",
                            "MISSING_CLAIM",
                            f"initiating_human must use a human scheme, got {ih_scheme!r}",
                        )
                    if ih_tenant != tid_out:
                        return ValidationOutcome(
                            False,
                            "DENY",
                            "TOKEN_ISS_TENANT_MISMATCH",
                            "initiating_human tenant does not match validated token tenant",
                        )

        identity = IdentityContext(
            trust_domain=issuer_profile.trust_domain,
            principal_id=pid,
            principal_type=ptype,
            tenant_id=tid_out,
            issuer=iss,
            audience=issuer_profile.audience,
            subject=sub,
            scopes=out_scopes,
            roles=roles,
            groups=groups,
            groups_state=groups_state,
            initiating_human=init_human,
            actor_id=_extract_actor_id(claims),
            token_purpose=claims.get("token_purpose") if isinstance(claims.get("token_purpose"), str) else None,
            jti=claims.get("jti") if isinstance(claims.get("jti"), str) else None,
            exp=int(claims["exp"]),
        )
        return ValidationOutcome(True, "ALLOW", identity=identity, groups_state=groups_state)
    except (ValueError, TypeError, KeyError, OverflowError, JCSValidationError) as exc:
        return ValidationOutcome(False, "DENY", "MISSING_CLAIM", f"Token validation error: {exc}")


class TokenValidator:
    """Validates compact JWTs against a trusted IssuerProfile."""

    def __init__(self, issuer_profile: IssuerProfile):
        self.profile = issuer_profile

    def validate(self, token: str, *, now_seconds: Optional[float] = None) -> ValidationOutcome:
        if not isinstance(token, str) or len(token) > MAX_JSON_BYTES or token.count(".") != 2:
            return ValidationOutcome(False, "DENY", "MISSING_CLAIM", "Malformed or oversized compact JWT structure")
        h_b64, p_b64, s_b64 = token.split(".")
        try:
            header = parse_json_strict(_b64url_decode_strict(h_b64).decode("utf-8"))
        except (ValueError, UnicodeDecodeError, JCSValidationError) as exc:
            return ValidationOutcome(False, "DENY", "MISSING_CLAIM", f"Malformed JWT header encoding: {exc}")

        if not isinstance(header, dict):
            return ValidationOutcome(False, "DENY", "MISSING_CLAIM", "JWT header must be a JSON object")

        alg = header.get("alg")
        if not isinstance(alg, str) or alg.lower() == "none":
            return ValidationOutcome(False, "DENY", "ALG_CONFUSION_DENIED", "alg=none rejected")
        if self.profile.trust_domain == TrustDomain.INTERNAL_ZEROMCP and alg != "HS256":
            return ValidationOutcome(False, "DENY", "ALG_CONFUSION_DENIED", "internal_zeromcp permits HS256 only")
        if self.profile.trust_domain == TrustDomain.EXTERNAL_IDP and alg not in _ALLOWED_EXTERNAL_ALGS:
            return ValidationOutcome(False, "DENY", "ALG_CONFUSION_DENIED", "Non-asymmetric alg forbidden on external_idp")
        if alg not in self.profile.pinned_algs:
            return ValidationOutcome(False, "DENY", "ALG_CONFUSION_DENIED", f"Algorithm {alg!r} not pinned")
        if "b64" in header and header["b64"] is not True:
            return ValidationOutcome(False, "DENY", "UNKNOWN_CRIT", "RFC 7797 unencoded JWT payload ('b64') is forbidden")
        if len(self.profile.supported_crit) > 0:
            return ValidationOutcome(False, "DENY", "UNKNOWN_CRIT", "Non-empty supported_crit is unsupported in Gate G1")
        if "crit" in header:
            return ValidationOutcome(False, "DENY", "UNKNOWN_CRIT", "JOSE crit header extensions are unsupported in Gate G1")

        try:
            claims = parse_json_strict(_b64url_decode_strict(p_b64).decode("utf-8"))
            sig_bytes = _b64url_decode_strict(s_b64)
        except (ValueError, UnicodeDecodeError, JCSValidationError) as exc:
            return ValidationOutcome(False, "DENY", "MISSING_CLAIM", f"Malformed JWT encoding: {exc}")

        if not isinstance(claims, dict):
            return ValidationOutcome(False, "DENY", "MISSING_CLAIM", "JWT payload must be a JSON object")

        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        if self.profile.trust_domain == TrustDomain.INTERNAL_ZEROMCP:
            if not self.profile.hs256_secret or len(self.profile.hs256_secret) < 32:
                return ValidationOutcome(False, "DENY", "INVALID_SIGNATURE", "Internal HS256 secret missing or < 32 bytes")
            expected_sig = hmac.new(self.profile.hs256_secret, signing_input, hashlib.sha256).digest()
            sig_ok = hmac.compare_digest(expected_sig, sig_bytes)
        else:
            if self.profile.external_verifier is None:
                return ValidationOutcome(False, "DENY", "INVALID_SIGNATURE", "No external asymmetric verifier hook configured")
            try:
                sig_ok = self.profile.external_verifier.verify(header, signing_input, sig_bytes, self.profile) is True
            except Exception:
                sig_ok = False

        return evaluate_token_header_and_claims(
            header,
            claims,
            self.profile,
            signature_valid=sig_ok,
            now_seconds=now_seconds,
        )


def evaluate_claim_policy(
    claims: Dict[str, Any],
    *,
    trust_domain: TrustDomain = TrustDomain.EXTERNAL_IDP,
    required_scopes: Optional[Sequence[str]] = None,
    required_roles: Optional[Sequence[str]] = None,
    required_groups: Optional[Sequence[str]] = None,
    denied_groups: Optional[Sequence[str]] = None,
    absent_groups_means_empty: bool = False,
) -> ValidationOutcome:
    """
    Isolated claim-policy evaluator run AFTER token signature/iss/aud/exp/nbf validation.
    """
    if not isinstance(trust_domain, TrustDomain):
        raise ValueError("trust_domain must be a TrustDomain")
    groups_state, groups = resolve_groups_state(claims, absent_groups_means_empty=absent_groups_means_empty)
    scopes = parse_exact_scopes(claims, trust_domain=trust_domain)
    roles = parse_exact_roles(claims)

    req_groups = list(validate_str_collection(required_groups, "required_groups"))
    den_groups = list(validate_str_collection(denied_groups, "denied_groups"))
    if (req_groups or den_groups) and groups_state == GroupsState.UNKNOWN:
        return ValidationOutcome(
            False,
            "DENY",
            "GROUP_OVERAGE_UNKNOWN",
            "Policy depends on group membership which is UNKNOWN",
            groups_state=groups_state,
        )

    if den_groups and any(g in groups for g in den_groups):
        return ValidationOutcome(
            False,
            "DENY",
            "GROUP_DENIED",
            "Known group membership matched denied_groups",
            groups_state=groups_state,
        )

    if req_groups and not all(g in groups for g in req_groups):
        return ValidationOutcome(
            False,
            "DENY",
            "SCOPE_DENIED",
            "Missing required group membership",
            groups_state=groups_state,
        )

    req_roles = list(validate_str_collection(required_roles, "required_roles"))
    if req_roles and not all(r in roles for r in req_roles):
        return ValidationOutcome(
            False,
            "DENY",
            "SCOPE_DENIED",
            "Missing required role",
            groups_state=groups_state,
        )

    req_scopes = list(validate_str_collection(required_scopes, "required_scopes"))
    if req_scopes and not all(s in scopes for s in req_scopes):
        return ValidationOutcome(
            False,
            "DENY",
            "SCOPE_DENIED",
            "Missing required exact scope token",
            groups_state=groups_state,
        )

    return ValidationOutcome(True, "ALLOW", groups_state=groups_state)
