"""Thread-safe append-only JSONL audit logger with SHA-256 + HMAC chaining and secret scrubbing."""

from __future__ import annotations

import contextlib
import json
import os
import re
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sentinel_sandbox.catalog import load as load_catalog
from sentinelguard.audit.hash_chain import (
    GENESIS_HASH,
    build_head_sidecar,
    head_sidecar_path,
    resolve_hmac_key,
    seal_record,
)

_SENSITIVE_KEY_NAMES = frozenset({"token", "secret", "authorization", "password", "api_key", "hmac_key"})
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{6,}")
_DEV_TOKEN_RE = re.compile(r"\bdev-token-[a-z0-9_-]+\b")
_REDACTED = "[REDACTED_SECRET]"

_lock = threading.Lock()
_chain_state_by_path: dict[Path, tuple[int, str]] = {}


def resolve_audit_log_path() -> Path:
    """Return the configured audit JSONL path."""
    return Path(os.environ.get("SENTINELGUARD_AUDIT_LOG", "audit.jsonl")).resolve()


def _known_runtime_secrets() -> list[str]:
    secrets: list[str] = []
    for env_key in ("SENTINEL_BROKER_TOKEN", "SENTINEL_ADMIN_SECRET", "SENTINELGUARD_AUDIT_HMAC_KEY"):
        secret_val = os.environ.get(env_key, "").strip()
        if secret_val and len(secret_val) >= 4:
            secrets.append(secret_val)
    with contextlib.suppress(Exception):
        agents = load_catalog("agents")
        if isinstance(agents, dict):
            for info in agents.values():
                if isinstance(info, dict):
                    tok = str(info.get("dev_token", "")).strip()
                    if tok and len(tok) >= 4:
                        secrets.append(tok)
    return secrets


def scrub_value(value: Any, *, key_name: str = "") -> Any:
    """Recursively scrub secrets and credentials before writing to the audit log."""
    if key_name.lower() in _SENSITIVE_KEY_NAMES:
        return _REDACTED

    if isinstance(value, dict):
        return {str(k): scrub_value(v, key_name=str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub_value(item) for item in value]
    if isinstance(value, str):
        text = value
        for secret_val in _known_runtime_secrets():
            if secret_val in text:
                text = text.replace(secret_val, _REDACTED)
        text = _BEARER_RE.sub(f"Bearer {_REDACTED}", text)
        text = _DEV_TOKEN_RE.sub(_REDACTED, text)
        return text
    return value


def _load_tail_state(log_path: Path) -> tuple[int, str]:
    """Resume `(next_seq, prev_hash)` from an existing JSONL file if present."""
    if not log_path.exists():
        return 0, GENESIS_HASH
    try:
        lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    except OSError:
        return 0, GENESIS_HASH
    if not lines:
        return 0, GENESIS_HASH
    try:
        last = json.loads(lines[-1])
    except (json.JSONDecodeError, ValueError):
        return len(lines), GENESIS_HASH
    if isinstance(last, dict) and isinstance(last.get("seq"), int) and isinstance(last.get("hash"), str):
        return int(last["seq"]) + 1, str(last["hash"])
    return len(lines), GENESIS_HASH


def append_audit_record(entry: dict[str, Any], log_path: Path | None = None) -> dict[str, Any]:
    """Scrub, hash-chain, HMAC-sign, and atomically append a record and update `<log>.head`."""
    target = (log_path or resolve_audit_log_path()).resolve()
    clean_entry = scrub_value(dict(entry))
    key = resolve_hmac_key()

    with _lock:
        if target not in _chain_state_by_path:
            _chain_state_by_path[target] = _load_tail_state(target)
        seq, prev_hash = _chain_state_by_path[target]
        sealed = seal_record(clean_entry, seq=seq, prev_hash=prev_hash, key=key)

        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(sealed, sort_keys=True, ensure_ascii=False) + "\n")
        _chain_state_by_path[target] = (seq + 1, str(sealed["hash"]))

        _write_head_sidecar(head_sidecar_path(target), build_head_sidecar(sealed, key))
        return sealed


def _write_head_sidecar(head_path: Path, payload: dict[str, Any]) -> None:
    """Write `<log>.head` atomically, retrying transient Windows/OneDrive file-watcher locks."""
    content = json.dumps(payload, sort_keys=True) + "\n"
    tmp_head = head_path.with_name(f".{head_path.name}.tmp.{os.getpid()}")
    try:
        tmp_head.write_text(content, encoding="utf-8")
        for attempt in range(5):
            try:
                os.replace(tmp_head, head_path)
                return
            except PermissionError:
                time.sleep(0.01 * (attempt + 1))
        head_path.write_text(content, encoding="utf-8")
    finally:
        with contextlib.suppress(OSError):
            if tmp_head.exists():
                tmp_head.unlink()


def log_policy_reload(
    *,
    event: str,
    detail: str,
    policy_version: str = "unknown",
    success: bool = True,
    log_path: Path | None = None,
) -> dict[str, Any]:
    """Write a policy/catalog reload event into the same tamper-evident audit chain."""
    return append_audit_record(
        {
            "ts": datetime.now(UTC).isoformat(),
            "run_id": "",
            "agent": "system",
            "tool": "policy_reload",
            "action": "admin",
            "resource": "policy.config",
            "classification": "Internal",
            "decision": "MONITOR" if success else "BLOCK",
            "reason": detail,
            "event_type": event,
            "executed": success,
            "is_error": not success,
            "signals": ["policy_reload_success" if success else "policy_reload_rejected"],
            "policy_ids": ["policy.runtime-reload"],
            "risk_score": 20 if success else 80,
            "trust_score": 100,
            "remediation": ""
            if success
            else "Fix YAML schema or semantic validation errors; previous policy retained.",
            "policy_version": policy_version,
        },
        log_path=log_path,
    )
