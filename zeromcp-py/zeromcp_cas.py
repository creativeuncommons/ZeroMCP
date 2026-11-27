#!/usr/bin/env python3
"""
ZeroMCP Content-Addressed Storage (CAS) Engine.

Pure standard library, zero-dependency content-addressed offloader for large tool outputs.
When enabled (`ZEROMCP_CAS_ENABLED=1`) and tool results exceed a byte threshold, the payload is
offloaded to a local CAS directory and a concise token pointer + preview is returned.
"""

from collections import deque
import hashlib
import json
import os
import re
import sys
import tempfile
from typing import Any, Dict, List, Optional, Tuple
import time

# Default configuration: opt-in by default to prevent undisclosed home-dir disk persistence
DEFAULT_CAS_THRESHOLD = int(os.environ.get("ZEROMCP_CAS_THRESHOLD", "4096"))  # 4 KB
CAS_ENABLED_DEFAULT = os.environ.get("ZEROMCP_CAS_ENABLED", "0").lower() in ("1", "true", "yes", "on")

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_CAS_BLOB_FILE_RE = re.compile(r"^([0-9a-f]{64})\.txt$")
MAX_RETRIEVE_BYTES = 262_144
MAX_SEARCH_RESPONSE_BYTES = 65_536
MAX_SEARCH_SCAN_LINES = 1_000_000
MAX_SCAN_LINE_BYTES = 65_536


def _read_bounded_raw_line(stream: Any, max_bytes: int) -> Tuple[Optional[bytes], bool]:
    """Reads one physical line bounded in memory, draining any oversized suffix without retaining it."""
    raw = stream.readline(max_bytes)
    if not raw:
        return None, False
    line_truncated = False
    if len(raw) >= max_bytes and not raw.endswith(b"\n"):
        line_truncated = True
        while True:
            discard = stream.readline(MAX_SCAN_LINE_BYTES)
            if not discard or discard.endswith(b"\n"):
                break
    return raw, line_truncated


def _truncate_utf8_bytes(data: bytes, max_bytes: int) -> bytes:
    if len(data) <= max_bytes:
        return data
    clipped = data[:max_bytes]
    # Walk back at most 3 continuation bytes to keep valid UTF-8 codepoint boundaries
    return clipped.decode("utf-8", errors="ignore").encode("utf-8")


def _resolve_default_storage_dir() -> str:
    """Resolves storage directory defensively, falling back if home dir is sandboxed/unwritable."""
    custom = os.environ.get("ZEROMCP_CAS_DIR")
    if custom:
        return os.path.abspath(os.path.expanduser(custom))

    preferred = os.path.expanduser("~/.zeromcp/cas")
    try:
        os.makedirs(preferred, mode=0o700, exist_ok=True)
        with tempfile.TemporaryFile(dir=preferred) as f:
            f.write(b"ok")
        return os.path.abspath(preferred)
    except (OSError, PermissionError):
        pass

    workspace_local = os.path.abspath(".zeromcp_cas")
    try:
        os.makedirs(workspace_local, mode=0o700, exist_ok=True)
        return workspace_local
    except (OSError, PermissionError):
        pass

    return tempfile.mkdtemp(prefix="zeromcp_cas_")


class ZeroMCPCAS:
    """Deterministic, atomic, bounded-I/O Content-Addressed Storage engine."""

    def __init__(
        self,
        storage_dir: Optional[str] = None,
        threshold_bytes: int = DEFAULT_CAS_THRESHOLD,
        enabled: bool = CAS_ENABLED_DEFAULT,
    ):
        if storage_dir:
            self._storage_dir: Optional[str] = os.path.abspath(os.path.expanduser(storage_dir))
        else:
            self._storage_dir = None
        self.threshold_bytes = max(0, threshold_bytes)
        self.enabled = bool(enabled)
        if self.enabled:
            try:
                os.makedirs(self.storage_dir, mode=0o700, exist_ok=True)
            except (OSError, PermissionError):
                try:
                    self._storage_dir = tempfile.mkdtemp(prefix="zeromcp_cas_")
                except (OSError, PermissionError):
                    self.enabled = False

    @property
    def storage_dir(self) -> str:
        if self._storage_dir is None:
            self._storage_dir = _resolve_default_storage_dir()
        return self._storage_dir

    @storage_dir.setter
    def storage_dir(self, value: str) -> None:
        self._storage_dir = os.path.abspath(os.path.expanduser(value))

    def _clean_hex(self, sha256_or_uri: str) -> Optional[str]:
        clean = str(sha256_or_uri).lower().replace("cas://sha256/", "").strip()
        if not _HEX64_RE.fullmatch(clean):
            return None
        return clean

    def _path_for_hash(self, sha256_hex: str, *, create_shard: bool = True) -> str:
        """Computes sharded storage path: <storage_dir>/<first_2_hex>/<sha256>.txt"""
        clean_hex = self._clean_hex(sha256_hex)
        if not clean_hex:
            raise ValueError(f"Invalid SHA-256 hex digest: {sha256_hex!r}")
        shard = clean_hex[:2]
        shard_dir = os.path.join(self.storage_dir, shard)
        if create_shard:
            os.makedirs(shard_dir, mode=0o700, exist_ok=True)
        return os.path.join(shard_dir, f"{clean_hex}.txt")

    def _acl_path_for_hash(self, sha256_hex: str) -> str:
        clean_hex = self._clean_hex(sha256_hex)
        if not clean_hex:
            raise ValueError(f"Invalid SHA-256 hex digest: {sha256_hex!r}")
        shard_dir = os.path.join(self.storage_dir, clean_hex[:2])
        return os.path.join(shard_dir, f"{clean_hex}.acl.json")

    def get_acl(self, sha256_or_uri: str) -> Optional[Dict[str, Any]]:
        clean_hex = self._clean_hex(sha256_or_uri)
        if not clean_hex:
            return None
        acl_path = self._acl_path_for_hash(clean_hex)
        if not os.path.isfile(acl_path) or os.path.islink(acl_path):
            return None
        try:
            with open(acl_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                return None
            tenant_id = data.get("tenant_id")
            if tenant_id is not None and not isinstance(tenant_id, str):
                return None
            tool_name = data.get("tool_name")
            if tool_name is not None and not isinstance(tool_name, str):
                return None
            req_scopes = data.get("required_scopes", [])
            if not isinstance(req_scopes, list) or not all(isinstance(s, str) for s in req_scopes):
                return None
            return {
                "tenant_id": tenant_id,
                "tool_name": tool_name,
                "required_scopes": list(req_scopes),
            }
        except Exception:
            return None

    def _atomic_write_bytes(self, target_path: str, payload: bytes) -> None:
        shard_dir = os.path.dirname(target_path)
        os.makedirs(shard_dir, mode=0o700, exist_ok=True)
        temp_path: Optional[str] = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=shard_dir,
                prefix=f".{os.path.basename(target_path)}.",
                suffix=".tmp",
                delete=False,
            ) as tmp:
                temp_path = tmp.name
                tmp.write(payload)
            try:
                os.chmod(temp_path, 0o600)
            except OSError:
                pass
            os.replace(temp_path, target_path)
            temp_path = None
        finally:
            if temp_path and os.path.exists(temp_path):
                try:
                    os.unlink(temp_path)
                except OSError:
                    pass

    def store(
        self,
        content: str,
        *,
        tenant_id: Optional[str] = None,
        required_scopes: Optional[List[str]] = None,
        tool_name: Optional[str] = None,
        require_acl: bool = False,
    ) -> Tuple[str, str, int, bool]:
        """
        Stores content into CAS if enabled and exceeds threshold.
        Domain-separates hashes by (tenant_id, tool_name, required_scopes) and persists
        ACL metadata before publishing the blob so access control fails closed.
        Returns: (sha256_hex, file_path, byte_count, was_stored)
        """
        raw_bytes = content.encode("utf-8")
        byte_count = len(raw_bytes)
        clean_scopes = [str(s) for s in (required_scopes or [])]
        has_acl_policy = bool(require_acl or (tenant_id is not None and tenant_id != "") or tool_name or clean_scopes)
        if has_acl_policy:
            policy_tag = json.dumps(
                {
                    "tenant_id": tenant_id,
                    "tool_name": tool_name,
                    "required_scopes": sorted(clean_scopes),
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            hash_input = f"acl:{policy_tag}\x00".encode("utf-8") + raw_bytes
        else:
            hash_input = raw_bytes
        sha256_hex = hashlib.sha256(hash_input).hexdigest()

        if not self.enabled or byte_count < self.threshold_bytes:
            return sha256_hex, "", byte_count, False

        file_path = self._path_for_hash(sha256_hex, create_shard=True)

        # Fail-closed ordering: persist and verify ACL policy BEFORE publishing blob.
        wrote_new_acl = False
        if has_acl_policy or tenant_id is not None:
            acl_path = self._acl_path_for_hash(sha256_hex)
            if self.get_acl(sha256_hex) is None:
                acl_payload = json.dumps(
                    {
                        "tenant_id": tenant_id,
                        "tool_name": tool_name,
                        "required_scopes": clean_scopes,
                    },
                    separators=(",", ":"),
                ).encode("utf-8")
                try:
                    self._atomic_write_bytes(acl_path, acl_payload)
                    if self.get_acl(sha256_hex) is None:
                        raise IOError("Written CAS ACL failed validation")
                    wrote_new_acl = True
                except Exception as e:
                    sys.stderr.write(f"[ZeroMCP-CAS] Warning: Failed to write CAS ACL metadata ({type(e).__name__})\n")
                    return sha256_hex, file_path, byte_count, False

        if not os.path.exists(file_path):
            try:
                self._atomic_write_bytes(file_path, raw_bytes)
            except Exception as e:
                sys.stderr.write(f"[ZeroMCP-CAS] Warning: Failed to store CAS blob ({type(e).__name__})\n")
                if wrote_new_acl:
                    try:
                        os.unlink(self._acl_path_for_hash(sha256_hex))
                    except OSError:
                        pass
                return sha256_hex, file_path, byte_count, False

        return sha256_hex, file_path, byte_count, True

    def retrieve(self, sha256_or_uri: str, offset: int = 0, limit: int = 4096, mode: str = "bytes") -> Dict[str, Any]:
        """
        Surgically retrieves a bounded slice of an offloaded CAS payload without reading
        the whole file or unbounded physical lines into memory. `mode` can be 'bytes' or 'lines'.
        """
        clean_hex = self._clean_hex(sha256_or_uri)
        if not clean_hex:
            return {"error": f"Invalid SHA-256 hash: '{sha256_or_uri}'", "found": False}

        file_path = self._path_for_hash(clean_hex, create_shard=False)
        if not os.path.isfile(file_path) or os.path.islink(file_path):
            return {"error": f"CAS blob not found for hash: {clean_hex}", "found": False}

        try:
            if mode == "lines":
                start_line = max(0, int(offset))
                req_lines = max(1, int(limit))
                collected: List[str] = []
                collected_bytes = 0
                truncated = False
                has_more = False
                scan_incomplete = False
                with open(file_path, "rb") as f:
                    total_bytes = os.fstat(f.fileno()).st_size
                    for _ in range(start_line):
                        skipped_raw, _ = _read_bounded_raw_line(f, MAX_SCAN_LINE_BYTES)
                        if skipped_raw is None:
                            break
                    while True:
                        raw_line, line_trunc = _read_bounded_raw_line(f, MAX_RETRIEVE_BYTES + 1)
                        if raw_line is None:
                            break
                        if line_trunc:
                            scan_incomplete = True
                        if len(collected) >= req_lines:
                            has_more = True
                            break
                        rem_budget = MAX_RETRIEVE_BYTES - collected_bytes
                        if line_trunc or len(raw_line) > rem_budget:
                            if not collected:
                                clipped = _truncate_utf8_bytes(raw_line, MAX_RETRIEVE_BYTES)
                                collected.append(clipped.decode("utf-8", errors="replace"))
                                collected_bytes += len(clipped)
                            truncated = True
                            has_more = True
                            break
                        collected.append(raw_line.decode("utf-8", errors="replace"))
                        collected_bytes += len(raw_line)

                returned_text = "".join(collected)
                return {
                    "hash": clean_hex,
                    "uri": f"cas://sha256/{clean_hex}",
                    "found": True,
                    "mode": "lines",
                    "offset": start_line,
                    "limit": req_lines,
                    "total_bytes": total_bytes,
                    "returned_lines": len(collected),
                    "has_more": has_more,
                    "truncated": truncated,
                    "scan_incomplete": scan_incomplete,
                    "content": returned_text,
                }

            # Bounded bytes mode: seek directly to start_byte and read only requested slice
            start_byte = max(0, int(offset))
            bounded_limit = min(MAX_RETRIEVE_BYTES, max(1, int(limit)))
            with open(file_path, "rb") as f:
                total_bytes = os.fstat(f.fileno()).st_size
                if start_byte < total_bytes:
                    f.seek(start_byte)
                    sliced_bytes = f.read(bounded_limit)
                else:
                    sliced_bytes = b""
            returned_text = sliced_bytes.decode("utf-8", errors="replace")
            return {
                "hash": clean_hex,
                "uri": f"cas://sha256/{clean_hex}",
                "found": True,
                "mode": "bytes",
                "offset": start_byte,
                "limit": bounded_limit,
                "total_bytes": total_bytes,
                "returned_bytes": len(sliced_bytes),
                "has_more": (start_byte + len(sliced_bytes)) < total_bytes,
                "truncated": int(limit) > MAX_RETRIEVE_BYTES and (start_byte + len(sliced_bytes)) < total_bytes,
                "content": returned_text,
            }
        except Exception as e:
            sys.stderr.write(f"[ZeroMCP-CAS] Read failed for {clean_hex}: {type(e).__name__}\n")
            return {"error": "CAS blob unavailable", "found": False}

    def search(self, sha256_or_uri: str, query: str, max_matches: int = 10, context_lines: int = 2) -> Dict[str, Any]:
        """Streams through a CAS blob with bounded physical line scans and exact serialized byte budget."""
        clean_hex = self._clean_hex(sha256_or_uri)
        if not clean_hex:
            return {"error": f"Invalid SHA-256 hash: '{sha256_or_uri}'", "found": False}

        file_path = self._path_for_hash(clean_hex, create_shard=False)
        if not os.path.isfile(file_path) or os.path.islink(file_path):
            return {"error": f"CAS blob not found for hash: {clean_hex}", "found": False}

        max_m = min(100, max(1, int(max_matches)))
        ctx_n = min(20, max(0, int(context_lines)))
        pattern = re.compile(re.escape(str(query)), re.IGNORECASE)

        matches: List[Dict[str, Any]] = []
        prior_buf: deque = deque(maxlen=ctx_n)
        pending_after: List[Tuple[Dict[str, Any], int]] = []
        base_envelope_bytes = len(
            json.dumps(
                {
                    "hash": clean_hex,
                    "uri": f"cas://sha256/{clean_hex}",
                    "found": True,
                    "query": query,
                    "total_matches_found": 0,
                    "matches": [],
                    "truncated": True,
                    "scan_incomplete": True,
                },
                indent=2,
            ).encode("utf-8")
        )
        serialized_bytes = base_envelope_bytes + 64
        scan_incomplete = False
        truncated = False
        collecting_new_matches = True

        try:
            with open(file_path, "rb") as f:
                idx = -1
                while True:
                    idx += 1
                    if idx >= MAX_SEARCH_SCAN_LINES:
                        scan_incomplete = True
                        break
                    raw_line, line_trunc = _read_bounded_raw_line(f, MAX_SCAN_LINE_BYTES)
                    if raw_line is None:
                        break
                    if line_trunc:
                        scan_incomplete = True
                        truncated = True
                    line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                    display_line = line if len(line) <= 1024 else (line[:1024] + "…")
                    if line_trunc and not display_line.endswith("…"):
                        display_line = display_line + "…"

                    # Feed trailing context into open match windows while enforcing response budget
                    still_pending: List[Tuple[Dict[str, Any], int]] = []
                    for match_obj, rem in pending_after:
                        if rem > 0:
                            ctx_entry = {"line_number": idx + 1, "text": display_line, "is_match": False}
                            ctx_bytes = len(json.dumps(ctx_entry, indent=2).encode("utf-8")) + 16
                            if serialized_bytes + ctx_bytes <= MAX_SEARCH_RESPONSE_BYTES:
                                match_obj["context"].append(ctx_entry)
                                serialized_bytes += ctx_bytes
                                rem -= 1
                            else:
                                truncated = True
                                scan_incomplete = True
                                collecting_new_matches = False
                                rem = 0
                        if rem > 0:
                            still_pending.append((match_obj, rem))
                    pending_after = still_pending

                    if collecting_new_matches and pattern.search(line):
                        ctx_items = [
                            {"line_number": p_no, "text": p_txt, "is_match": False}
                            for p_no, p_txt in prior_buf
                        ]
                        ctx_items.append({"line_number": idx + 1, "text": display_line, "is_match": True})
                        candidate = {
                            "match_line": idx + 1,
                            "matched_text": display_line,
                            "context": ctx_items,
                        }
                        cand_bytes = len(json.dumps(candidate, indent=2).encode("utf-8")) + 16
                        if serialized_bytes + cand_bytes > MAX_SEARCH_RESPONSE_BYTES:
                            if not matches:
                                # Trim leading context first, then matched_text if needed so first match obeys cap
                                while len(candidate["context"]) > 1 and serialized_bytes + cand_bytes > MAX_SEARCH_RESPONSE_BYTES:
                                    candidate["context"].pop(0)
                                    cand_bytes = len(json.dumps(candidate, indent=2).encode("utf-8")) + 16
                                if serialized_bytes + cand_bytes > MAX_SEARCH_RESPONSE_BYTES:
                                    avail = max(32, (MAX_SEARCH_RESPONSE_BYTES - serialized_bytes - 256) // 2)
                                    trimmed = display_line[:avail] + "…"
                                    candidate["matched_text"] = trimmed
                                    candidate["context"][-1]["text"] = trimmed
                                    cand_bytes = len(json.dumps(candidate, indent=2).encode("utf-8")) + 16
                                if serialized_bytes + cand_bytes <= MAX_SEARCH_RESPONSE_BYTES:
                                    matches.append(candidate)
                                    serialized_bytes += cand_bytes
                            truncated = True
                            scan_incomplete = True
                            collecting_new_matches = False
                        else:
                            matches.append(candidate)
                            serialized_bytes += cand_bytes
                            if ctx_n > 0:
                                pending_after.append((candidate, ctx_n))
                            if len(matches) >= max_m:
                                truncated = True
                                scan_incomplete = True
                                collecting_new_matches = False

                    if not collecting_new_matches and not pending_after:
                        break
                    if ctx_n > 0:
                        prior_buf.append((idx + 1, display_line))
        except Exception as e:
            sys.stderr.write(f"[ZeroMCP-CAS] Search failed for {clean_hex}: {type(e).__name__}\n")
            return {"error": "CAS search failed", "found": False}

        return {
            "hash": clean_hex,
            "uri": f"cas://sha256/{clean_hex}",
            "found": True,
            "query": query,
            "total_matches_found": len(matches),
            "matches": matches,
            "truncated": truncated,
            "scan_incomplete": scan_incomplete,
        }

    def format_pointer_summary(self, sha256_hex: str, file_path: str, raw_content: str) -> str:
        """Renders an LLM-friendly, compact token pointer and preview without leaking host paths."""
        byte_count = len(raw_content.encode("utf-8"))
        approx_tokens = byte_count // 4
        preview_head = raw_content[:280].strip()
        preview_tail = raw_content[-120:].strip() if len(raw_content) > 350 else ""

        summary_lines = [
            f"[ZeroMCP-CAS: Payload Offloaded to Content-Addressed Store]",
            f"• Reference: cas://sha256/{sha256_hex}",
            f"• Size: {byte_count:,} bytes (~{approx_tokens:,} tokens saved)",
            f"• Preview (Head):",
            f"  {preview_head}",
        ]
        if preview_tail:
            summary_lines.extend([
                f"• Preview (Tail):",
                f"  ... {preview_tail}",
            ])
        summary_lines.extend([
            f"",
            f"💡 Content was offloaded to prevent context bloat. To inspect sections:",
            f"   - Tool 'cas_fetch': params {{'hash': '{sha256_hex}', 'offset': 0, 'limit': 1000}}",
            f"   - Tool 'cas_search': params {{'hash': '{sha256_hex}', 'query': 'keyword'}}",
        ])
        return "\n".join(summary_lines)

    def _iter_validated_blobs(self):
        """Yields (file_path, sha256_hex) strictly for valid shard-matched regular CAS blobs."""
        if not os.path.isdir(self.storage_dir):
            return
        for entry in os.scandir(self.storage_dir):
            if not entry.is_dir(follow_symlinks=False):
                continue
            shard_name = entry.name
            if len(shard_name) != 2:
                continue
            try:
                for sub in os.scandir(entry.path):
                    if not sub.is_file(follow_symlinks=False):
                        continue
                    m = _CAS_BLOB_FILE_RE.fullmatch(sub.name)
                    if not m:
                        continue
                    digest = m.group(1)
                    if digest[:2] != shard_name:
                        continue
                    yield sub.path, digest
            except OSError:
                continue

    def stats(self, include_local_path: bool = False) -> Dict[str, Any]:
        """Returns metrics on validated CAS blobs (local directory path omitted on wire by default)."""
        total_files = 0
        total_size = 0
        try:
            for fp, _ in self._iter_validated_blobs():
                total_files += 1
                total_size += os.path.getsize(fp)
        except Exception:
            pass

        out: Dict[str, Any] = {
            "enabled": self.enabled,
            "threshold_bytes": self.threshold_bytes,
            "total_blobs": total_files,
            "total_bytes": total_size,
        }
        if include_local_path:
            out["storage_dir"] = self.storage_dir
        return out

    def gc(self, max_age_days: int = 7, dry_run: bool = False) -> Dict[str, Any]:
        """Garbage collects validated CAS shard blobs older than max_age_days."""
        now = time.time()
        cutoff = now - (max(0, int(max_age_days)) * 86400)
        reclaimed_bytes = 0
        removed_count = 0
        would_reclaim_bytes = 0
        would_remove_count = 0

        for fp, digest in self._iter_validated_blobs():
            try:
                st = os.lstat(fp)
                if st.st_mtime < cutoff:
                    if dry_run:
                        would_remove_count += 1
                        would_reclaim_bytes += st.st_size
                    else:
                        os.unlink(fp)
                        removed_count += 1
                        reclaimed_bytes += st.st_size
                        acl_path = self._acl_path_for_hash(digest)
                        if os.path.isfile(acl_path) and not os.path.islink(acl_path):
                            try:
                                os.unlink(acl_path)
                            except OSError:
                                pass
            except OSError:
                continue

        res: Dict[str, Any] = {
            "dry_run": bool(dry_run),
            "max_age_days": max_age_days,
            "removed_count": removed_count,
            "reclaimed_bytes": reclaimed_bytes,
        }
        if dry_run:
            res["would_remove_count"] = would_remove_count
            res["would_reclaim_bytes"] = would_reclaim_bytes
        return res


# Global singleton instance for zero-config import
global_cas = ZeroMCPCAS()
