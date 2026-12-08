"""Tests for Phase 2 trusted agent identity verification."""

from __future__ import annotations

import pytest

from sentinel_sandbox.broker_kit import ToolCall
from sentinel_sandbox.catalog import load as load_catalog
from sentinelguard.broker import identity as identity_mod


def _make_call(agent: str, tool: str = "list_invoices", args: dict | None = None) -> ToolCall:
    return ToolCall(
        agent=agent,
        tool=tool,
        args=args or {},
        resource="finance.invoices",
        action="read",
        run_id="run-test-1",
    )


@pytest.mark.parametrize("agent_id", sorted(load_catalog("agents")))
def test_valid_agent_identity_from_catalog(agent_id: str) -> None:
    res = identity_mod.verify_identity(_make_call(agent_id))
    assert res.verified is True
    assert res.agent_id == agent_id
    assert res.impersonation_attempt is False
    assert res.catalog_error is False


@pytest.mark.parametrize("bad_agent", ["unverified", "", "   ", "unknown_agent", "hr ", " finance"])
def test_unknown_or_unverified_agent_identity_rejected(bad_agent: str) -> None:
    res = identity_mod.verify_identity(_make_call(bad_agent))
    assert res.verified is False
    assert res.agent_id == "unverified"


def test_argument_identity_claim_never_overrides_verified_identity() -> None:
    call = _make_call("finance", args={"agent": "hr", "status": "unpaid"})
    res = identity_mod.verify_identity(call)
    assert res.verified is True
    assert res.agent_id == "finance"
    assert res.impersonation_attempt is True


def test_missing_or_malformed_catalog_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(identity_mod, "load_catalog", lambda name: (_ for _ in ()).throw(FileNotFoundError("missing")))
    res = identity_mod.verify_identity(_make_call("finance"))
    assert res.verified is False
    assert res.catalog_error is True

    monkeypatch.setattr(identity_mod, "load_catalog", lambda name: ["not", "a", "dict"])
    res2 = identity_mod.verify_identity(_make_call("finance"))
    assert res2.verified is False
    assert res2.catalog_error is True
