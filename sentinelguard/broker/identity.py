"""Trusted agent identity verification against the official Sentinel catalog.

Relies on `sentinel_sandbox.broker_kit` for cryptographic token verification and
header matching, and enforces strict fail-closed validation against `agents.yaml`
without trusting any identity claims embedded in tool arguments or prompts.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sentinel_sandbox.broker_kit import ToolCall
from sentinel_sandbox.catalog import load as load_catalog

# Argument keys that could indicate an attempted identity-spoofing claim if supplied
# by an untrusted prompt or model when they conflict with the verified identity.
_IDENTITY_CLAIM_KEYS = frozenset({"agent", "agent_id", "x_sentinel_agent", "sentinel_agent", "impersonate"})


@dataclass(frozen=True)
class IdentityResult:
    """Outcome of trusted identity verification for a single tool call."""

    verified: bool
    agent_id: str
    reason: str
    impersonation_attempt: bool = False
    catalog_error: bool = False


def verify_identity(call: ToolCall) -> IdentityResult:
    """Verify `call.agent` against the official `agents.yaml` catalog.

    Args:
        call: Incoming `ToolCall` whose `agent` was populated by `broker_kit`.

    Returns:
        `IdentityResult` describing whether the agent is verified and known.
    """
    raw_agent = getattr(call, "agent", None)
    if not isinstance(raw_agent, str):
        return IdentityResult(verified=False, agent_id="unverified", reason="missing or malformed agent identity")

    agent_id = raw_agent.strip()
    if not agent_id or agent_id == "unverified" or agent_id != raw_agent:
        return IdentityResult(verified=False, agent_id="unverified", reason="unverified agent identity")

    try:
        agents_catalog = load_catalog("agents")
    except Exception as exc:  # noqa: BLE001
        return IdentityResult(
            verified=False,
            agent_id="unverified",
            reason=f"agent catalog unavailable ({type(exc).__name__})",
            catalog_error=True,
        )

    if not isinstance(agents_catalog, dict):
        return IdentityResult(
            verified=False,
            agent_id="unverified",
            reason="malformed agent catalog structure",
            catalog_error=True,
        )

    agent_entry = agents_catalog.get(agent_id)
    if not isinstance(agent_entry, dict):
        return IdentityResult(
            verified=False,
            agent_id="unverified",
            reason=f"unknown agent identity {agent_id!r}",
        )

    # Never trust identity claims inside tool arguments; flag obvious mismatches.
    impersonation = _detect_arg_impersonation(call.args, agent_id, set(agents_catalog))
    if impersonation:
        return IdentityResult(
            verified=True,
            agent_id=agent_id,
            reason=f"verified identity {agent_id!r} (ignored conflicting identity claim in arguments)",
            impersonation_attempt=True,
        )

    return IdentityResult(
        verified=True,
        agent_id=agent_id,
        reason=f"verified identity {agent_id!r}",
    )


def _detect_arg_impersonation(args: Any, verified_agent: str, known_agents: set[str]) -> bool:
    """Detect whether tool arguments attempt to claim a different agent identity."""
    if not isinstance(args, dict):
        return False
    for key, value in args.items():
        if isinstance(key, str) and key.lower() in _IDENTITY_CLAIM_KEYS and isinstance(value, str):
            claimed = value.strip()
            if claimed and claimed != verified_agent and claimed in known_agents:
                return True
    return False
