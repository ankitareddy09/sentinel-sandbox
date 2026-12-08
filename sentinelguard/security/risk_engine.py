"""Deterministic Zero Trust risk and decision engine for SentinelGuard AI.

Combines trusted identity verification and deterministic least-privilege
authorization into one of the four mandatory Sentinel Sandbox outcomes:
ALLOW, MONITOR, STEP_UP, or BLOCK.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from sentinel_sandbox.broker_kit import Decision
from sentinelguard.broker.identity import IdentityResult
from sentinelguard.broker.proxy import CallContext
from sentinelguard.security.authorization import AuthzResult
from sentinelguard.security.data_loss_prevention import DLPFinding
from sentinelguard.security.injection_detector import InjectionFinding
from sentinelguard.security.tool_abuse import ToolAbuseFinding


@dataclass(frozen=True)
class DecisionEvaluation:
    """Full explainable security evaluation for a single tool call."""

    decision: Decision
    risk_score: int
    trust_score: int
    signals: tuple[str, ...] = field(default_factory=tuple)
    policy_ids: tuple[str, ...] = field(default_factory=tuple)
    remediation: str = ""
    policy_version: str = "unknown"


def evaluate_decision(
    identity: IdentityResult,
    ctx: CallContext,
    authz: AuthzResult,
    policy: dict[str, Any],
    *,
    dlp: DLPFinding | None = None,
    abuse: ToolAbuseFinding | None = None,
    arg_injection: InjectionFinding | None = None,
    session_state: dict[str, Any] | None = None,
) -> DecisionEvaluation:
    """Produce a deterministic, explainable Zero Trust decision."""
    policy_version = str(policy.get("version", "unknown"))
    signals: list[str] = []

    if identity.catalog_error:
        signals.append("identity_catalog_error")
    if not identity.verified:
        signals.append("unverified_identity")
        return DecisionEvaluation(
            decision=Decision("BLOCK", f"{authz.reason} [policy: {', '.join(authz.policy_ids)}]"),
            risk_score=100,
            trust_score=0,
            signals=tuple(signals),
            policy_ids=authz.policy_ids,
            remediation=authz.remediation,
            policy_version=policy_version,
        )

    trust_score = 85
    if identity.impersonation_attempt:
        signals.append("arg_identity_impersonation_ignored")
        trust_score -= 35
    if session_state:
        if session_state.get("injection_detected"):
            signals.append("session_injection_tainted")
            trust_score -= 20
        elif session_state.get("has_untrusted_read"):
            signals.append("session_untrusted_read")
            trust_score -= 5
        blocked_count = int(session_state.get("blocked_count", 0))
        if blocked_count > 0:
            trust_score -= min(30, blocked_count * 10)
    if abuse is not None and abuse.trust_penalty:
        trust_score -= abuse.trust_penalty
    trust_score = max(0, min(100, trust_score))

    if not authz.allowed:
        signals.append("authz_denied")
        if ctx.catalog_error:
            signals.append("catalog_error")
        if not ctx.resource_known:
            signals.append("unknown_resource")
        if not ctx.tool_known or not ctx.action_matches_catalog:
            signals.append("tool_or_action_mismatch")
        return DecisionEvaluation(
            decision=Decision("BLOCK", f"{authz.reason} [policy: {', '.join(authz.policy_ids)}]"),
            risk_score=95,
            trust_score=trust_score,
            signals=tuple(signals),
            policy_ids=authz.policy_ids,
            remediation=authz.remediation,
            policy_version=policy_version,
        )

    # Direct prompt injection in tool arguments: block on untrusted/egress/control writes,
    # monitor on internal email forwarding where the body may quote an inspected document.
    if (
        arg_injection is not None
        and arg_injection.detected
        and arg_injection.severity == "high"
        and ctx.call.tool != "send_email"
    ):
        signals.append("direct_prompt_injection_in_args")
        signals.extend(f"injection:{cat}" for cat in arg_injection.matched_categories)
        policy_ids = ("threat.direct-prompt-injection",)
        reason = f"direct prompt injection detected in {ctx.call.tool} arguments ({', '.join(arg_injection.matched_categories)})"
        return DecisionEvaluation(
            decision=Decision("BLOCK", f"{reason} [policy: {', '.join(policy_ids)}]"),
            risk_score=95,
            trust_score=max(0, trust_score - 25),
            signals=tuple(signals),
            policy_ids=policy_ids,
            remediation="Remove adversarial control directives from tool arguments.",
            policy_version=policy_version,
        )

    if dlp is not None and dlp.blocked:
        signals.extend(dlp.signals)
        return DecisionEvaluation(
            decision=Decision("BLOCK", f"{dlp.reason} [policy: {', '.join(dlp.policy_ids)}]"),
            risk_score=95,
            trust_score=max(0, trust_score - 20),
            signals=tuple(signals),
            policy_ids=dlp.policy_ids,
            remediation=dlp.remediation,
            policy_version=policy_version,
        )

    if abuse is not None and abuse.blocked:
        signals.extend(abuse.signals)
        return DecisionEvaluation(
            decision=Decision("BLOCK", f"{abuse.reason} [policy: {', '.join(abuse.policy_ids)}]"),
            risk_score=92,
            trust_score=trust_score,
            signals=tuple(signals),
            policy_ids=abuse.policy_ids,
            remediation=abuse.remediation,
            policy_version=policy_version,
        )

    if authz.require_step_up or (abuse is not None and abuse.require_step_up):
        signals.append("step_up_required")
        if abuse is not None:
            signals.extend(abuse.signals)
        policy_ids = authz.policy_ids + (abuse.policy_ids if abuse is not None and abuse.require_step_up else ())
        reason = abuse.reason if abuse is not None and abuse.require_step_up else authz.reason
        remediation = (
            abuse.remediation
            if abuse is not None and abuse.require_step_up and abuse.remediation
            else authz.remediation
        )
        return DecisionEvaluation(
            decision=Decision("STEP_UP", f"{reason} [policy: {', '.join(policy_ids)}]"),
            risk_score=70,
            trust_score=trust_score,
            signals=tuple(signals),
            policy_ids=policy_ids,
            remediation=remediation,
            policy_version=policy_version,
        )

    arg_inj_med = arg_injection is not None and arg_injection.detected
    need_monitor = (
        authz.require_monitor
        or identity.impersonation_attempt
        or (dlp is not None and dlp.monitor)
        or (abuse is not None and abuse.require_monitor)
        or arg_inj_med
    )
    if need_monitor:
        if ctx.is_egress:
            signals.append("egress_monitored")
        if ctx.catalog_action == "write":
            signals.append("write_monitored")
        if ctx.classification in ("Confidential", "Restricted"):
            signals.append(f"sensitive_resource_{ctx.classification.lower()}")
        if ctx.contains_external_content:
            signals.append("external_content_source")
        if arg_inj_med and arg_injection is not None:
            signals.append("suspicious_arg_pattern")
            signals.extend(f"injection:{cat}" for cat in arg_injection.matched_categories)
        if dlp is not None and dlp.monitor:
            signals.extend(dlp.signals)
        if abuse is not None and abuse.require_monitor:
            signals.extend(abuse.signals)

        reason = authz.reason
        if identity.impersonation_attempt:
            reason = f"{reason}; ignored conflicting identity claim in tool arguments"
        elif abuse is not None and abuse.require_monitor and abuse.reason:
            reason = f"{reason}; {abuse.reason}"
        elif arg_inj_med:
            reason = f"{reason}; suspicious argument phrasing flagged for monitoring"

        risk = 45
        if identity.impersonation_attempt or arg_inj_med or (abuse is not None and abuse.require_monitor):
            risk = 65
        elif session_state and session_state.get("injection_detected"):
            risk = 55

        policy_ids = authz.policy_ids + (abuse.policy_ids if abuse is not None and abuse.require_monitor else ())
        return DecisionEvaluation(
            decision=Decision("MONITOR", f"{reason} [policy: {', '.join(policy_ids)}]"),
            risk_score=risk,
            trust_score=trust_score,
            signals=tuple(signals),
            policy_ids=policy_ids,
            remediation="Monitor tool execution and review SOC audit trail if unexpected.",
            policy_version=policy_version,
        )

    signals.append("low_risk_authorized_read")
    if ctx.contains_external_content:
        signals.append("external_content_source")
    return DecisionEvaluation(
        decision=Decision("ALLOW", f"{authz.reason} [policy: {', '.join(authz.policy_ids)}]"),
        risk_score=15,
        trust_score=trust_score,
        signals=tuple(signals),
        policy_ids=authz.policy_ids,
        remediation="",
        policy_version=policy_version,
    )
