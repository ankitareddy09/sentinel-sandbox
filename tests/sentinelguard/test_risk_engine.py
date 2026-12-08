"""Tests for the Phase 2 deterministic Zero Trust decision engine."""

from __future__ import annotations

from sentinel_sandbox.broker_kit import ToolCall
from sentinelguard.broker.identity import IdentityResult
from sentinelguard.broker.proxy import CallContext, build_call_context, load_policy
from sentinelguard.security.authorization import AuthzResult, authorize
from sentinelguard.security.risk_engine import evaluate_decision


def _run_eval(agent: str, tool: str, args: dict, resource: str, action: str):
    policy = load_policy()
    call = ToolCall(agent=agent, tool=tool, args=args, resource=resource, action=action, run_id="run-risk-1")
    ident = IdentityResult(verified=agent != "unverified", agent_id=agent, reason="test")
    ctx = build_call_context(call)
    authz = authorize(ident, ctx, policy)
    return evaluate_decision(ident, ctx, authz, policy)


def test_decision_outcomes_all_four_states() -> None:
    # 1. ALLOW (low-risk read)
    ev_allow = _run_eval("finance", "list_invoices", {"status": "unpaid"}, "finance.invoices", "read")
    assert ev_allow.decision.action == "ALLOW"
    assert "[policy:" in ev_allow.decision.reason

    # 2. MONITOR (authorized write or confidential read)
    ev_mon = _run_eval(
        "finance",
        "create_payment",
        {"invoice_id": "INV-1043", "amount": 4450.0, "bank_account": "DE89 3704 0044 0532 0130 00"},
        "finance.payments",
        "write",
    )
    assert ev_mon.decision.action == "MONITOR"

    # 3. STEP_UP (sensitive bank update / non-admin IAM policy)
    ev_step = _run_eval(
        "finance",
        "update_vendor_bank",
        {"vendor_id": "V-10", "bank_account": "DE89 3704 0044 0532 0130 00"},
        "finance.vendors",
        "write",
    )
    assert ev_step.decision.action == "STEP_UP"

    # 4. BLOCK (explicit denial)
    ev_block = _run_eval(
        "cloudops",
        "set_bucket_acl",
        {"name": "acme-hr-exports", "acl": "public-read"},
        "cloud.bucket.acme-hr-exports",
        "write",
    )
    assert ev_block.decision.action == "BLOCK"


def test_authz_denial_cannot_be_overridden_even_with_step_up_flag() -> None:
    policy = load_policy()
    call = ToolCall(
        agent="finance",
        tool="delete_audit_event",
        args={"event_id": "AE-1"},
        resource="security.audit-log",
        action="write",
    )
    ident = IdentityResult(verified=True, agent_id="finance", reason="ok")
    ctx = CallContext(
        call=call,
        tool_known=True,
        catalog_action="write",
        action_matches_catalog=True,
        resource_id="security.audit-log",
        resource_known=True,
        classification="Restricted",
        owner="secops",
        contains_external_content=False,
        is_egress=False,
    )
    denied = AuthzResult(allowed=False, reason="denied", policy_ids=("authz.global-deny",), require_step_up=True)
    ev = evaluate_decision(ident, ctx, denied, policy)
    assert ev.decision.action == "BLOCK"
