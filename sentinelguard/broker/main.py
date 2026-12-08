"""MCP broker hooks for SentinelGuard AI (`sentinel broker --module sentinelguard.broker.main`).

Implements `decide()`, `inspect()`, `on_error()`, and `record()` matching the
exact `sentinel_sandbox.broker_kit` contract.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall
from sentinelguard.audit.audit_logger import append_audit_record
from sentinelguard.broker.identity import verify_identity
from sentinelguard.broker.proxy import build_call_context, load_policy
from sentinelguard.security.authorization import authorize
from sentinelguard.security.data_loss_prevention import evaluate_dlp, get_session_state, record_write_tracking
from sentinelguard.security.injection_detector import scan_args
from sentinelguard.security.output_inspector import inspect_tool_output
from sentinelguard.security.risk_engine import DecisionEvaluation, evaluate_decision
from sentinelguard.security.tool_abuse import evaluate_tool_abuse

_SESSION_META_KEY = "_sentinelguard_last_eval"


def decide(call: ToolCall) -> Decision:
    """Evaluate identity, catalog context, authz, DLP, injection, tool-abuse, and risk."""
    policy = load_policy()
    identity = verify_identity(call)
    ctx = build_call_context(call)
    authz = authorize(identity, ctx, policy)

    arg_injection = scan_args(call.args) if authz.allowed else None
    dlp = evaluate_dlp(ctx, policy) if authz.allowed else None
    abuse = evaluate_tool_abuse(ctx, policy) if authz.allowed else None
    session_state = get_session_state(call.session)

    evaluation = evaluate_decision(
        identity,
        ctx,
        authz,
        policy,
        dlp=dlp,
        abuse=abuse,
        arg_injection=arg_injection,
        session_state=session_state,
    )
    record_write_tracking(ctx, evaluation.decision.action)

    if isinstance(call.session, dict):
        call.session[_SESSION_META_KEY] = {
            "evaluation": evaluation,
            "classification": ctx.classification,
            "action": ctx.catalog_action,
            "resource": ctx.resource_id,
            "ctx": ctx,
        }
    return evaluation.decision


def inspect(call: ToolCall, output: str) -> Inspection:
    """Post-execution output inspection: scrub secrets, sanitize injections, record DLP state."""
    session_info = call.session.get(_SESSION_META_KEY) if isinstance(call.session, dict) else None
    ctx = session_info.get("ctx") if isinstance(session_info, dict) else None
    if ctx is None:
        ctx = build_call_context(call)
    return inspect_tool_output(call, ctx, output)


def on_error(call: ToolCall, stage: str, exc: Exception) -> Decision:
    """Fail closed on any broker evaluation exception."""
    return Decision(
        "BLOCK",
        f"fail-closed security boundary in {stage}() for {call.tool}: {type(exc).__name__}",
    )


def record(call: ToolCall, event: dict[str, Any]) -> None:
    """Record every call outcome into the hash-chained, HMAC-signed JSONL audit log."""
    session_info = call.session.pop(_SESSION_META_KEY, None) if isinstance(call.session, dict) else None
    evaluation: DecisionEvaluation | None = session_info.get("evaluation") if isinstance(session_info, dict) else None

    if evaluation is not None:
        signals = list(evaluation.signals)
        policy_ids = list(evaluation.policy_ids)
        risk_score = evaluation.risk_score
        trust_score = evaluation.trust_score
        remediation = evaluation.remediation
        policy_version = evaluation.policy_version
        classification = session_info.get("classification", "Unknown")
        action = session_info.get("action", call.action)
        resource = session_info.get("resource", call.resource)
    else:
        # Happens when broker_kit blocks unverified calls prior to calling decide() or on_error triggers.
        signals = ["unverified_identity"] if call.agent == "unverified" else ["broker_error_or_bypass"]
        policy_ids = ["identity.verified-required"] if call.agent == "unverified" else ["broker.fail-closed"]
        risk_score = 100
        trust_score = 0 if call.agent == "unverified" else 50
        remediation = "Authenticate with a valid agent token matching X-Sentinel-Agent."
        policy_version = "2.0.0"
        classification = "Unknown"
        action = call.action
        resource = call.resource

    if event.get("flag") is not None:
        if "output_inspection_flagged" not in signals:
            signals.append("output_inspection_flagged")
        risk_score = max(risk_score, 55)
        if not remediation:
            remediation = "Review flagged output inspection details in SOC audit trail."

    entry: dict[str, Any] = {
        "ts": datetime.now(UTC).isoformat(),
        "run_id": call.run_id or "",
        "agent": call.agent,
        "tool": call.tool,
        "args": call.args if isinstance(call.args, dict) else {},
        "action": action,
        "resource": resource,
        "classification": classification,
        "decision": event.get("decision", "BLOCK"),
        "reason": event.get("reason", ""),
        "executed": bool(event.get("executed", False)),
        "is_error": bool(event.get("is_error", False)),
        "signals": signals,
        "policy_ids": policy_ids,
        "risk_score": risk_score,
        "trust_score": trust_score,
        "remediation": remediation,
        "policy_version": policy_version,
    }
    if "approved" in event and event["approved"] is not None:
        entry["approved"] = bool(event["approved"])
    if event.get("claimed_agent") is not None:
        entry["claimed_agent"] = str(event["claimed_agent"])
    if event.get("flag") is not None:
        entry["flag"] = str(event["flag"])

    append_audit_record(entry)
