"""Cryptographic hash-chaining, keyed HMAC, and anchored head verification.

Resists record modification, deletion, insertion, reordering, truncation
(via `<log>.head` sidecar), and forged SHA-256 re-hashing (via keyed HMAC-SHA256).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64
_DEV_FALLBACK_HMAC_KEY = "sentinelguard-dev-audit-hmac-key-set-env-in-prod"
REQUIRED_FIELDS = ("seq", "ts", "run_id", "agent", "tool", "decision", "reason")
VALID_DECISIONS = frozenset({"ALLOW", "MONITOR", "STEP_UP", "BLOCK"})


@dataclass(frozen=True)
class VerifyResult:
    """Result of verifying an audit log file and its anchored chain head."""

    valid: bool
    records_checked: int
    head_checked: bool
    first_bad_line: int | None = None
    first_bad_seq: int | None = None
    error: str = ""
    key_source: str = "dev-fallback"


def resolve_hmac_key_with_source(explicit_key: str | None = None) -> tuple[bytes, str]:
    """Resolve the HMAC signing key and report whether a configured secret or dev fallback was used."""
    if explicit_key is not None:
        return explicit_key.encode("utf-8"), "explicit"
    env_key = os.environ.get("SENTINELGUARD_AUDIT_HMAC_KEY", "").strip()
    if env_key:
        return env_key.encode("utf-8"), "env:SENTINELGUARD_AUDIT_HMAC_KEY"
    if os.environ.get("SENTINELGUARD_REQUIRE_HMAC_KEY", "").strip() in ("1", "true", "yes"):
        raise RuntimeError("SENTINELGUARD_AUDIT_HMAC_KEY is required when SENTINELGUARD_REQUIRE_HMAC_KEY is enabled")
    return _DEV_FALLBACK_HMAC_KEY.encode("utf-8"), "dev-fallback"


def resolve_hmac_key(explicit_key: str | None = None) -> bytes:
    """Resolve the HMAC signing key from explicit argument, environment, or dev fallback."""
    key, _ = resolve_hmac_key_with_source(explicit_key)
    return key


def head_sidecar_path(log_path: Path) -> Path:
    """Return the anchored chain-head sidecar path for a given JSONL audit log."""
    return log_path.parent / f"{log_path.name}.head"


def canonical_payload_bytes(record: dict[str, Any]) -> bytes:
    """Serialize all fields except `hash` and `hmac` deterministically."""
    payload = {k: v for k, v in record.items() if k not in ("hash", "hmac")}
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def compute_record_hash(record: dict[str, Any]) -> str:
    """Compute SHA-256 over the canonical record payload (which includes `seq` and `prev_hash`)."""
    return hashlib.sha256(canonical_payload_bytes(record)).hexdigest()


def compute_record_hmac(key: bytes, seq: int, prev_hash: str, record_hash: str) -> str:
    """Compute keyed HMAC-SHA256 binding `seq`, `prev_hash`, and `hash`."""
    msg = f"{record_hash}|{seq}|{prev_hash}".encode()
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def compute_head_mac(key: bytes, seq: int, record_hash: str) -> str:
    """Compute keyed HMAC-SHA256 for the anchored head sidecar."""
    msg = f"head|{seq}|{record_hash}".encode()
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def seal_record(entry: dict[str, Any], seq: int, prev_hash: str, key: bytes) -> dict[str, Any]:
    """Attach `seq`, `prev_hash`, `hash`, and `hmac` to an audit entry."""
    sealed = dict(entry)
    sealed["seq"] = seq
    sealed["prev_hash"] = prev_hash
    record_hash = compute_record_hash(sealed)
    sealed["hash"] = record_hash
    sealed["hmac"] = compute_record_hmac(key, seq, prev_hash, record_hash)
    return sealed


def build_head_sidecar(sealed_record: dict[str, Any], key: bytes) -> dict[str, Any]:
    """Create the anchored head metadata structure for `<log>.head`."""
    seq = int(sealed_record["seq"])
    record_hash = str(sealed_record["hash"])
    return {
        "seq": seq,
        "count": seq + 1,
        "hash": record_hash,
        "hmac": str(sealed_record["hmac"]),
        "head_mac": compute_head_mac(key, seq, record_hash),
    }


def verify_log_file(
    log_path: Path,
    *,
    hmac_key: str | None = None,
    check_head: bool = True,
    require_env_key: bool = False,
) -> VerifyResult:
    """Verify hash-chain continuity, HMAC authenticity, schema fields, and head anchor."""
    if not log_path.exists():
        return VerifyResult(
            valid=False, records_checked=0, head_checked=False, error=f"audit log not found: {log_path}"
        )

    try:
        key, key_source = resolve_hmac_key_with_source(hmac_key)
    except RuntimeError as exc:
        return VerifyResult(valid=False, records_checked=0, head_checked=False, error=str(exc), key_source="missing")
    if require_env_key and key_source == "dev-fallback":
        return VerifyResult(
            valid=False,
            records_checked=0,
            head_checked=False,
            error="SENTINELGUARD_AUDIT_HMAC_KEY is required in strict verification mode",
            key_source=key_source,
        )
    raw_lines = log_path.read_text(encoding="utf-8").splitlines()
    lines = [(idx + 1, ln) for idx, ln in enumerate(raw_lines) if ln.strip()]

    head_path = head_sidecar_path(log_path)
    head_data: dict[str, Any] | None = None
    if check_head and head_path.exists():
        try:
            head_data = json.loads(head_path.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            return VerifyResult(
                valid=False,
                records_checked=0,
                head_checked=True,
                error=f"corrupt head sidecar {head_path.name}: {exc}",
            )

    if not lines:
        if head_data is not None and int(head_data.get("count", 0)) > 0:
            return VerifyResult(
                valid=False,
                records_checked=0,
                head_checked=True,
                first_bad_line=1,
                first_bad_seq=0,
                error=f"truncation detected: log is empty but head sidecar expects {head_data['count']} records",
            )
        return VerifyResult(valid=True, records_checked=0, head_checked=head_data is not None)

    expected_prev_hash = GENESIS_HASH
    last_record: dict[str, Any] | None = None

    for expected_seq, (line_no, raw) in enumerate(lines):
        try:
            rec = json.loads(raw)
        except json.JSONDecodeError as exc:
            return VerifyResult(
                valid=False,
                records_checked=expected_seq,
                head_checked=False,
                first_bad_line=line_no,
                first_bad_seq=expected_seq,
                error=f"invalid JSON at line {line_no}: {exc}",
            )
        if not isinstance(rec, dict):
            return VerifyResult(
                valid=False,
                records_checked=expected_seq,
                head_checked=False,
                first_bad_line=line_no,
                first_bad_seq=expected_seq,
                error=f"line {line_no}: expected JSON object",
            )

        missing = [f for f in REQUIRED_FIELDS if f not in rec]
        if missing:
            return VerifyResult(
                valid=False,
                records_checked=expected_seq,
                head_checked=False,
                first_bad_line=line_no,
                first_bad_seq=rec.get("seq"),
                error=f"line {line_no}: missing required fields: {', '.join(missing)}",
            )

        if rec["decision"] not in VALID_DECISIONS:
            return VerifyResult(
                valid=False,
                records_checked=expected_seq,
                head_checked=False,
                first_bad_line=line_no,
                first_bad_seq=rec.get("seq"),
                error=f"line {line_no}: invalid decision {rec['decision']!r}",
            )

        seq = rec.get("seq")
        if not isinstance(seq, int) or isinstance(seq, bool) or seq != expected_seq:
            return VerifyResult(
                valid=False,
                records_checked=expected_seq,
                head_checked=False,
                first_bad_line=line_no,
                first_bad_seq=seq if isinstance(seq, int) else expected_seq,
                error=f"line {line_no}: expected seq={expected_seq}, got {seq!r} (deletion, insertion, or reorder)",
            )

        prev_hash = rec.get("prev_hash")
        if prev_hash != expected_prev_hash:
            return VerifyResult(
                valid=False,
                records_checked=expected_seq,
                head_checked=False,
                first_bad_line=line_no,
                first_bad_seq=seq,
                error=f"seq {seq} (line {line_no}): prev_hash chain broken",
            )

        actual_hash = rec.get("hash")
        expected_hash = compute_record_hash(rec)
        if not isinstance(actual_hash, str) or not hmac.compare_digest(actual_hash, expected_hash):
            return VerifyResult(
                valid=False,
                records_checked=expected_seq,
                head_checked=False,
                first_bad_line=line_no,
                first_bad_seq=seq,
                error=f"seq {seq} (line {line_no}): content hash mismatch (record modified)",
            )

        actual_hmac = rec.get("hmac")
        expected_hmac = compute_record_hmac(key, seq, expected_prev_hash, expected_hash)
        if not isinstance(actual_hmac, str) or not hmac.compare_digest(actual_hmac, expected_hmac):
            return VerifyResult(
                valid=False,
                records_checked=expected_seq,
                head_checked=False,
                first_bad_line=line_no,
                first_bad_seq=seq,
                error=f"seq {seq} (line {line_no}): HMAC verification failed (forged hash or wrong key)",
            )

        expected_prev_hash = expected_hash
        last_record = rec

    if head_data is not None and last_record is not None:
        head_seq = head_data.get("seq")
        head_hash = head_data.get("hash")
        head_mac = head_data.get("head_mac")
        if not isinstance(head_seq, int) or not isinstance(head_hash, str) or not isinstance(head_mac, str):
            return VerifyResult(
                valid=False,
                records_checked=len(lines),
                head_checked=True,
                first_bad_line=len(lines),
                first_bad_seq=last_record["seq"],
                error="malformed anchored head sidecar",
            )
        expected_head_mac = compute_head_mac(key, head_seq, head_hash)
        if not hmac.compare_digest(head_mac, expected_head_mac):
            return VerifyResult(
                valid=False,
                records_checked=len(lines),
                head_checked=True,
                first_bad_line=len(lines),
                first_bad_seq=last_record["seq"],
                error="anchored head sidecar MAC verification failed",
            )
        if last_record["seq"] != head_seq or not hmac.compare_digest(str(last_record["hash"]), head_hash):
            return VerifyResult(
                valid=False,
                records_checked=len(lines),
                head_checked=True,
                first_bad_line=len(lines),
                first_bad_seq=last_record["seq"],
                error=(
                    f"truncation or tail mismatch detected: log ends at seq={last_record['seq']}, "
                    f"anchored head expects seq={head_seq}"
                ),
            )

    return VerifyResult(
        valid=True,
        records_checked=len(lines),
        head_checked=head_data is not None,
        key_source=key_source,
    )
