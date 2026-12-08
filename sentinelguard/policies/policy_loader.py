"""Safe YAML policy loading and digest calculation for SentinelGuard AI."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from sentinelguard.policies.policy_validator import PolicyValidationError, validate_policy

DEFAULT_POLICY_PATH = Path(__file__).resolve().parent / "default_policy.yaml"


@dataclass(frozen=True)
class PolicySnapshot:
    """Immutable snapshot of a validated policy file and its content hash."""

    path: Path
    mtime_ns: int
    sha256: str
    data: dict[str, Any]


def load_policy_snapshot(path: Path | None = None) -> PolicySnapshot:
    """Read, parse, and validate a YAML policy file into an immutable snapshot."""
    target = (path or DEFAULT_POLICY_PATH).resolve()
    raw_bytes = target.read_bytes()
    digest = hashlib.sha256(raw_bytes).hexdigest()
    mtime_ns = target.stat().st_mtime_ns
    try:
        parsed = yaml.safe_load(raw_bytes.decode("utf-8"))
    except yaml.YAMLError as exc:
        raise PolicyValidationError(f"YAML parse error in {target.name}: {exc}") from exc
    validated = validate_policy(parsed)
    return PolicySnapshot(path=target, mtime_ns=mtime_ns, sha256=digest, data=validated)
