"""Thread-safe runtime policy & catalog reload manager with rollback and audit logging."""

from __future__ import annotations

import os
import threading
from pathlib import Path
from typing import Any

from sentinel_sandbox.catalog import CATALOG_DIR
from sentinelguard.audit.audit_logger import log_policy_reload
from sentinelguard.policies.policy_loader import DEFAULT_POLICY_PATH, PolicySnapshot, load_policy_snapshot
from sentinelguard.policies.policy_validator import PolicyValidationError


def _resolve_policy_path(path: Path | None = None) -> Path:
    if path is not None:
        return path.resolve()
    env_path = os.environ.get("SENTINELGUARD_POLICY_PATH", "").strip()
    if env_path:
        return Path(env_path).resolve()
    return DEFAULT_POLICY_PATH.resolve()


def _catalog_mtimes() -> dict[str, int]:
    cat_dir = Path(os.environ.get("SENTINEL_CATALOG_DIR", str(CATALOG_DIR)))
    mtimes: dict[str, int] = {}
    for name in ("agents.yaml", "resources.yaml", "tools.yaml"):
        p = cat_dir / name
        try:
            mtimes[name] = p.stat().st_mtime_ns
        except OSError:
            mtimes[name] = -1
    return mtimes


class PolicyManager:
    """Caches validated policy snapshots, hot-reloads on mtime change, and rolls back on errors."""

    def __init__(self, audit_on_reload: bool = True) -> None:
        self._lock = threading.RLock()
        self._snapshots: dict[Path, PolicySnapshot] = {}
        self._rejected_mtime: dict[Path, int] = {}
        self._catalog_mtimes: dict[str, int] | None = None
        self._audit_on_reload = audit_on_reload

    def get_policy(self, path: Path | None = None) -> dict[str, Any]:
        """Return the active validated policy dict, reloading safely if the file changed."""
        target = _resolve_policy_path(path)
        with self._lock:
            self._check_catalog_reload()

            current_mtime = target.stat().st_mtime_ns
            cached = self._snapshots.get(target)

            if cached is not None and cached.mtime_ns == current_mtime:
                return cached.data

            if cached is not None and self._rejected_mtime.get(target) == current_mtime:
                return cached.data

            try:
                snap = load_policy_snapshot(target)
            except (PolicyValidationError, OSError, UnicodeDecodeError) as exc:
                if cached is not None:
                    self._rejected_mtime[target] = current_mtime
                    if self._audit_on_reload:
                        log_policy_reload(
                            event="policy_reload_rejected",
                            detail=f"rejected invalid policy update in {target.name} (retained v{cached.data.get('version')}): {exc}",
                            policy_version=str(cached.data.get("version", "unknown")),
                            success=False,
                        )
                    return cached.data
                raise

            is_reload = cached is not None
            self._snapshots[target] = snap
            self._rejected_mtime.pop(target, None)
            if is_reload and self._audit_on_reload:
                log_policy_reload(
                    event="policy_reloaded",
                    detail=f"reloaded {target.name} v{snap.data.get('version')} (sha256={snap.sha256[:12]})",
                    policy_version=str(snap.data.get("version", "unknown")),
                    success=True,
                )
            return snap.data

    def _check_catalog_reload(self) -> None:
        current = _catalog_mtimes()
        if self._catalog_mtimes is None:
            self._catalog_mtimes = current
            return
        changed = [name for name, mt in current.items() if self._catalog_mtimes.get(name) != mt]
        if changed:
            self._catalog_mtimes = current
            if self._audit_on_reload:
                log_policy_reload(
                    event="catalog_reloaded",
                    detail=f"detected runtime catalog update in {', '.join(sorted(changed))}",
                    policy_version="catalog",
                    success=True,
                )


_default_manager = PolicyManager(audit_on_reload=True)


def get_active_policy(path: Path | None = None) -> dict[str, Any]:
    """Module-level convenience accessor using the shared `PolicyManager`."""
    return _default_manager.get_policy(path)
