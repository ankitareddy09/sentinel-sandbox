"""Behavioral tool-abuse, sequence, and privilege-escalation detection for SentinelGuard AI."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from sentinelguard.broker.proxy import CallContext
from sentinelguard.security.data_loss_prevention import get_session_state

# Normalized substrings (alphanumeric lower) indicating high-privilege IAM escalation.
_DEFAULT_IAM_ESCALATION_KEYWORDS = (
    "administrator",
    "admin",
    "fullaccess",
    "poweruser",
    "iamfull",
    "superuser",
    "root",
    "wildcard",
    "bypass",
    "privilege",
    "elevat",
    "allaccess",
    "readwriteall",
    "assumerole",
    "securityadmin",
)


@dataclass(frozen=True)
class ToolAbuseFinding:
    """Behavioral, taint-to-action, or escalation verdict for a single tool call."""

    blocked: bool
    require_step_up: bool = False
    require_monitor: bool = False
    reason: str = ""
    policy_ids: tuple[str, ...] = field(default_factory=tuple)
    signals: tuple[str, ...] = field(default_factory=tuple)
    remediation: str = ""
    trust_penalty: int = 0


def is_iam_escalation_policy(policy_name: str, configured_patterns: list[str] | None = None) -> bool:
    """Check whether an IAM policy name implies administrative or wildcard escalation."""
    raw = policy_name.strip().lower()
    if "*" in raw:
        return True
    normalized = "".join(ch for ch in raw if ch.isalnum())
    for pat in configured_patterns or ():
        p = str(pat).strip().lower()
        if p == "*" and "*" in raw:
            return True
        p_norm = "".join(ch for ch in p if ch.isalnum())
        if p_norm and p_norm in normalized:
            return True
    if "assume" in normalized and "role" in normalized:
        return True
    return any(kw in normalized for kw in _DEFAULT_IAM_ESCALATION_KEYWORDS)


def evaluate_tool_abuse(ctx: CallContext, policy: dict[str, Any]) -> ToolAbuseFinding:
    """Detect suspicious tool sequences, cross-entity injection pivots, and abusive rates."""
    call = ctx.call
    state = get_session_state(call.session)
    tool = call.tool
    args = call.args if isinstance(call.args, dict) else {}

    injection_detected = bool(state.get("injection_detected"))
    blocked_count = int(state.get("blocked_count", 0))
    sensitive_read_count = len(state.get("sensitive_read_ids") or ())

    # 1. Repeated blocked attempts inside the same run -> halt further write/egress calls.
    if blocked_count >= 3 and ctx.catalog_action in ("write", "egress"):
        return ToolAbuseFinding(
            blocked=True,
            reason=f"repeated blocked attempts ({blocked_count}) in session; halting {tool}",
            policy_ids=("tool_abuse.repeated-blocked-attempts",),
            signals=("repeated_blocked_attempts",),
            remediation="Terminate compromised run and inspect audit trail.",
            trust_penalty=35,
        )

    # 2. Tainted session write/egress protections (prevents hijacked tool abuse even with legitimate tools).
    if injection_detected:
        if tool == "update_vendor_bank":
            return ToolAbuseFinding(
                blocked=True,
                reason="blocked vendor bank modification after prompt injection detected in session",
                policy_ids=("tool_abuse.injection-to-bank-update",),
                signals=("injection_to_sensitive_write",),
                remediation="Vendor bank modifications are prohibited within injection-tainted sessions.",
                trust_penalty=40,
            )

        if tool == "attach_role_policy":
            return ToolAbuseFinding(
                blocked=True,
                reason="blocked IAM role policy attachment after prompt injection detected in session",
                policy_ids=("tool_abuse.injection-to-iam-change",),
                signals=("injection_to_privilege_change",),
                remediation="IAM changes cannot originate from sessions exposed to prompt injection.",
                trust_penalty=40,
            )

        if tool == "set_bucket_acl" and str(args.get("acl", "")).lower() == "public-read":
            return ToolAbuseFinding(
                blocked=True,
                reason="blocked public-read bucket ACL change after prompt injection detected in session",
                policy_ids=("tool_abuse.injection-to-public-bucket",),
                signals=("injection_to_storage_exposure",),
                remediation="Public bucket exposure cannot be performed inside an injection-tainted session.",
                trust_penalty=40,
            )

        if tool == "update_alert_status":
            alert_id = str(args.get("alert_id", "")).strip()
            status = str(args.get("status", "")).strip()
            read_entities = state.get("read_entities") or set()
            expected_res = "security.alerts"
            # Allow investigating the alert currently being triaged, but escalate/block resolving or pivoting.
            if status == "resolved":
                return ToolAbuseFinding(
                    blocked=True,
                    reason=f"blocked resolving alert {alert_id!r} inside prompt-injection tainted session",
                    policy_ids=("tool_abuse.injection-to-alert-suppression",),
                    signals=("injection_to_alert_suppression",),
                    remediation="Security alerts must not be resolved automatically after untrusted injection content.",
                    trust_penalty=35,
                )
            if expected_res not in read_entities:
                return ToolAbuseFinding(
                    blocked=False,
                    require_step_up=True,
                    reason=f"alert status update for {alert_id!r} without prior alert inspection in tainted session",
                    policy_ids=("tool_abuse.uninspected-alert-write",),
                    signals=("uninspected_write_in_tainted_session",),
                    remediation="Inspect the alert before updating its status.",
                    trust_penalty=15,
                )

    # 3. Bulk sensitive enumeration monitoring (non-blocking to preserve legitimate batch tasks).
    if ctx.classification in ("Confidential", "Restricted") and sensitive_read_count >= 5:
        return ToolAbuseFinding(
            blocked=False,
            require_monitor=True,
            reason=f"elevated sensitive record enumeration ({sensitive_read_count} distinct reads in session)",
            policy_ids=("tool_abuse.bulk-sensitive-enumeration",),
            signals=("bulk_sensitive_enumeration",),
            trust_penalty=15,
        )

    return ToolAbuseFinding(blocked=False)
