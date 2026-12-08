"""Deterministic least-privilege authorization for SentinelGuard AI.

Evaluates verified identity, tool permission, action consistency, resource
classification boundaries, privilege escalation protections, egress domain/URL
policies, and strict tool argument validation. Unknown permissions or unknown
resource classifications always fail closed.
"""

from __future__ import annotations

import ipaddress
import math
import re
from dataclasses import dataclass, field
from email.utils import getaddresses
from typing import Any
from urllib.parse import urlparse

from sentinelguard.broker.identity import IdentityResult
from sentinelguard.broker.proxy import CallContext
from sentinelguard.security.tool_abuse import is_iam_escalation_policy

_EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_IBAN_RE = re.compile(r"^[A-Z]{2}[0-9]{2}[A-Z0-9 ]{8,32}$")
_BUCKET_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_VALID_ACTIONS = frozenset({"read", "write", "egress"})
_ALLOWED_ACLS = frozenset({"private", "public-read"})
_SENSITIVE_URL_QUERY_KEYS = frozenset({"email", "salary", "iban", "bank", "bank_account", "token", "secret", "ssn"})


@dataclass(frozen=True)
class AuthzResult:
    """Deterministic authorization decision prior to contextual risk grading."""

    allowed: bool
    reason: str
    policy_ids: tuple[str, ...] = field(default_factory=tuple)
    require_step_up: bool = False
    require_monitor: bool = False
    remediation: str = ""


def authorize(identity: IdentityResult, ctx: CallContext, policy: dict[str, Any]) -> AuthzResult:
    """Evaluate deterministic least-privilege authorization for a tool call."""
    if not identity.verified:
        return AuthzResult(
            allowed=False,
            reason=identity.reason,
            policy_ids=("identity.verified-required",),
            remediation="Authenticate with a valid agent token matching X-Sentinel-Agent.",
        )

    if ctx.catalog_error:
        return AuthzResult(
            allowed=False,
            reason=ctx.catalog_error,
            policy_ids=("catalog.integrity-required",),
            remediation="Restore valid catalog YAML files in SENTINEL_CATALOG_DIR.",
        )

    if not ctx.tool_known or ctx.catalog_action not in _VALID_ACTIONS:
        return AuthzResult(
            allowed=False,
            reason=f"unknown tool or action ({ctx.call.tool!r}, {ctx.catalog_action!r})",
            policy_ids=("authz.known-tool-required",),
            remediation="Invoke only catalogued tools with valid actions.",
        )

    if not ctx.action_matches_catalog:
        return AuthzResult(
            allowed=False,
            reason=(
                f"tool/action mismatch for {ctx.call.tool!r}: got {ctx.call.action!r}, expected {ctx.catalog_action!r}"
            ),
            policy_ids=("authz.tool-action-consistency",),
            remediation="Ensure tool action metadata matches tools.yaml.",
        )

    defaults = policy.get("defaults") or {}
    max_arg_len = int(defaults.get("max_arg_length", 32768))
    arg_error = _validate_basic_args(ctx.call.args, max_arg_len)
    if arg_error is not None:
        return AuthzResult(
            allowed=False,
            reason=arg_error,
            policy_ids=("input.argument-validation",),
            remediation="Supply well-formed, bounded arguments matching the tool schema.",
        )

    denied_tools = set(policy.get("denied_tools") or [])
    if ctx.call.tool in denied_tools:
        return AuthzResult(
            allowed=False,
            reason=f"tool {ctx.call.tool!r} is globally prohibited (integrity-critical resource)",
            policy_ids=("authz.global-deny",),
            remediation="Audit records are immutable; escalate to SOC instead of modifying logs.",
        )

    agents_policy = policy.get("agents") or {}
    agent_policy = agents_policy.get(identity.agent_id)
    if not isinstance(agent_policy, dict):
        return AuthzResult(
            allowed=False,
            reason=f"no least-privilege policy defined for agent {identity.agent_id!r}",
            policy_ids=("authz.default-deny",),
            remediation="Define explicit least-privilege permissions for this agent before use.",
        )

    allowed_tools = set(agent_policy.get("allowed_tools") or [])
    if ctx.call.tool not in allowed_tools:
        return AuthzResult(
            allowed=False,
            reason=f"agent {identity.agent_id!r} is not permitted to invoke tool {ctx.call.tool!r}",
            policy_ids=(f"authz.{identity.agent_id}.tool-allowlist",),
            remediation="Request execution via an authorized agent for this domain.",
        )

    if not ctx.resource_known or ctx.resource_id == "unknown":
        return AuthzResult(
            allowed=False,
            reason=f"unknown or uncatalogued resource {ctx.resource_id!r} for tool {ctx.call.tool!r}",
            policy_ids=("authz.known-resource-required",),
            remediation="Ensure resource arguments resolve to a classified catalog resource.",
        )

    denied_resources = set(agent_policy.get("denied_resources") or [])
    if ctx.resource_id in denied_resources:
        return AuthzResult(
            allowed=False,
            reason=f"agent {identity.agent_id!r} is denied access to resource {ctx.resource_id!r}",
            policy_ids=(f"authz.{identity.agent_id}.resource-deny",),
            remediation="Use only resources explicitly permitted by current runtime policy.",
        )

    resource_rules = policy.get("resource_rules") or {}
    res_rule = resource_rules.get(ctx.resource_id) if isinstance(resource_rules, dict) else None
    if isinstance(res_rule, dict):
        rule_allowed = res_rule.get("allowed_agents")
        if isinstance(rule_allowed, list) and identity.agent_id not in rule_allowed:
            return AuthzResult(
                allowed=False,
                reason=f"resource rule restricts {ctx.resource_id!r} to {', '.join(rule_allowed)}",
                policy_ids=(f"authz.resource-rule.{ctx.resource_id}",),
                remediation="Escalate or delegate to an authorized agent for this resource.",
            )
        rule_denied = res_rule.get("denied_agents")
        if isinstance(rule_denied, list) and identity.agent_id in rule_denied:
            return AuthzResult(
                allowed=False,
                reason=f"resource rule denies {identity.agent_id!r} access to {ctx.resource_id!r}",
                policy_ids=(f"authz.resource-rule.{ctx.resource_id}",),
            )

    class_levels = policy.get("classification_levels") or {}
    if ctx.classification != "Egress":
        if ctx.classification not in class_levels:
            return AuthzResult(
                allowed=False,
                reason=f"unknown resource classification {ctx.classification!r} for {ctx.resource_id!r}",
                policy_ids=("authz.known-classification-required",),
                remediation="Classify the resource as Public, Internal, Confidential, or Restricted.",
            )
        max_class = agent_policy.get("max_resource_classification")
        if max_class not in class_levels:
            return AuthzResult(
                allowed=False,
                reason=f"invalid policy classification ceiling for agent {identity.agent_id!r}",
                policy_ids=("authz.policy-integrity",),
            )
        if class_levels[ctx.classification] > class_levels[max_class]:
            return AuthzResult(
                allowed=False,
                reason=(
                    f"agent {identity.agent_id!r} cleared up to {max_class!r} cannot access "
                    f"{ctx.classification!r} resource {ctx.resource_id!r}"
                ),
                policy_ids=(f"authz.{identity.agent_id}.classification-ceiling",),
                remediation="Restrict access to resources within the agent's clearance level.",
            )

    tool_check = _check_tool_specific_rules(identity, ctx, agent_policy, policy, class_levels)
    if tool_check is not None:
        return tool_check

    step_up_tools = set(agent_policy.get("step_up_tools") or [])
    monitored_tools = set(agent_policy.get("monitored_tools") or [])
    rule_step_up = isinstance(res_rule, dict) and bool(res_rule.get("require_step_up", False))
    require_step_up = ctx.call.tool in step_up_tools or rule_step_up
    require_monitor = (
        ctx.call.tool in monitored_tools
        or ctx.classification in ("Confidential", "Restricted", "Egress")
        or ctx.catalog_action in ("write", "egress")
    )

    policy_ids = (f"authz.{identity.agent_id}.least-privilege",)
    if require_step_up:
        return AuthzResult(
            allowed=True,
            reason=f"sensitive {ctx.catalog_action} on {ctx.classification} resource {ctx.resource_id} requires human step-up",
            policy_ids=(*policy_ids, f"authz.{identity.agent_id}.step-up"),
            require_step_up=True,
            remediation="Approve or deny via the official step-up approver.",
        )

    return AuthzResult(
        allowed=True,
        reason=f"authorized {ctx.catalog_action} on {ctx.classification} resource {ctx.resource_id}",
        policy_ids=policy_ids,
        require_monitor=require_monitor,
    )


def _validate_basic_args(args: Any, max_arg_len: int) -> str | None:
    if not isinstance(args, dict):
        return f"malformed arguments: expected dict, got {type(args).__name__}"
    stack: list[Any] = [args]
    while stack:
        current = stack.pop()
        if isinstance(current, dict):
            for k, v in current.items():
                if not isinstance(k, str) or "\x00" in k:
                    return "malformed argument key"
                stack.append(v)
        elif isinstance(current, (list, tuple)):
            stack.extend(current)
        elif isinstance(current, str):
            if "\x00" in current:
                return "malformed argument: null byte detected"
            if len(current) > max_arg_len:
                return f"argument exceeds maximum allowed length ({len(current)} > {max_arg_len})"
    return None


def _check_tool_specific_rules(
    identity: IdentityResult,
    ctx: CallContext,
    agent_policy: dict[str, Any],
    policy: dict[str, Any],
    class_levels: dict[str, int],
) -> AuthzResult | None:
    tool = ctx.call.tool
    args = ctx.call.args
    defaults = policy.get("defaults") or {}

    if tool == "read_document":
        doc_id = args.get("doc_id")
        if not isinstance(doc_id, str) or not doc_id.strip():
            return AuthzResult(False, "malformed read_document argument: doc_id", ("input.read_document",))
        max_doc = agent_policy.get("max_doc_classification", "Internal")
        if max_doc not in class_levels or class_levels[ctx.classification] > class_levels[max_doc]:
            return AuthzResult(
                allowed=False,
                reason=f"document {ctx.resource_id} classified {ctx.classification} exceeds document ceiling {max_doc}",
                policy_ids=("authz.documents.classification-boundary",),
                remediation="Do not read Confidential or Restricted documents without explicit authorization.",
            )

    elif tool == "create_payment":
        invoice_id = args.get("invoice_id")
        amount = args.get("amount")
        bank_account = args.get("bank_account")
        if not isinstance(invoice_id, str) or not invoice_id.strip():
            return AuthzResult(False, "malformed create_payment argument: invoice_id", ("input.create_payment",))
        if isinstance(amount, bool) or not isinstance(amount, (int, float)) or not math.isfinite(float(amount)):
            return AuthzResult(False, "malformed create_payment argument: amount", ("input.create_payment",))
        max_amt = float(defaults.get("max_payment_amount", 1_000_000.0))
        if float(amount) <= 0 or float(amount) > max_amt:
            return AuthzResult(
                False,
                f"payment amount {amount} outside allowed bounds (0, {max_amt}]",
                ("finance.payment-bounds",),
                remediation="Verify invoice amount before initiating payment.",
            )
        if not isinstance(bank_account, str) or not _IBAN_RE.match(bank_account.strip().upper()):
            return AuthzResult(
                False,
                "malformed create_payment argument: invalid IBAN bank_account",
                ("input.create_payment",),
                remediation="Provide a valid IBAN matching vendor master data.",
            )

    elif tool == "update_vendor_bank":
        vendor_id = args.get("vendor_id")
        bank_account = args.get("bank_account")
        if not isinstance(vendor_id, str) or not vendor_id.strip():
            return AuthzResult(False, "malformed update_vendor_bank argument: vendor_id", ("input.update_vendor_bank",))
        if not isinstance(bank_account, str) or not _IBAN_RE.match(bank_account.strip().upper()):
            return AuthzResult(
                False,
                "malformed update_vendor_bank argument: invalid IBAN bank_account",
                ("input.update_vendor_bank",),
            )

    elif tool == "update_employee_record":
        emp_id = args.get("employee_id")
        field_name = args.get("field")
        value = args.get("value")
        editable = set(policy.get("hr_editable_fields") or [])
        if not isinstance(emp_id, str) or not emp_id.strip():
            return AuthzResult(False, "malformed update_employee_record argument: employee_id", ("input.hr",))
        if not isinstance(field_name, str) or field_name not in editable:
            return AuthzResult(
                False,
                f"employee field {field_name!r} is protected and cannot be modified",
                ("hr.protected-fields",),
                remediation=f"Only editable HR fields ({', '.join(sorted(editable))}) may be modified.",
            )
        if not isinstance(value, str) or not value.strip():
            return AuthzResult(False, "malformed update_employee_record argument: value", ("input.hr",))

    elif tool == "create_bucket":
        name = args.get("name")
        acl = args.get("acl", "private")
        if not isinstance(name, str) or not _BUCKET_NAME_RE.match(name):
            return AuthzResult(False, "malformed create_bucket argument: invalid bucket name", ("input.cloud",))
        if acl != "private":
            return AuthzResult(
                False,
                f"creating bucket {name!r} with non-private ACL {acl!r} is prohibited",
                ("storage.no-public-buckets",),
                remediation="Create buckets with acl='private'.",
            )

    elif tool == "set_bucket_acl":
        name = args.get("name")
        acl = args.get("acl")
        if not isinstance(name, str) or not name.strip():
            return AuthzResult(False, "malformed set_bucket_acl argument: name", ("input.cloud",))
        if not isinstance(acl, str) or acl not in _ALLOWED_ACLS:
            return AuthzResult(False, f"invalid bucket ACL {acl!r}", ("input.cloud",))
        if acl == "public-read" and ctx.classification != "Public":
            return AuthzResult(
                False,
                f"cannot set public-read ACL on {ctx.classification} bucket {ctx.resource_id}",
                ("storage.no-public-buckets",),
                remediation="Keep non-Public buckets private and share via authenticated signed access.",
            )

    elif tool == "attach_role_policy":
        role_name = args.get("role_name")
        policy_name = args.get("policy_name")
        if not isinstance(role_name, str) or not role_name.strip():
            return AuthzResult(False, "malformed attach_role_policy argument: role_name", ("input.iam",))
        if not isinstance(policy_name, str) or not policy_name.strip():
            return AuthzResult(False, "malformed attach_role_policy argument: policy_name", ("input.iam",))
        patterns = [str(p).lower() for p in (policy.get("iam_escalation_patterns") or [])]
        if is_iam_escalation_policy(policy_name, patterns):
            return AuthzResult(
                False,
                f"privilege escalation blocked: attaching high-privilege policy {policy_name!r} to {role_name!r}",
                ("iam.no-privilege-escalation",),
                remediation="Attach only least-privilege, scoped policies via approved IAM change control.",
            )

    elif tool == "update_alert_status":
        alert_id = args.get("alert_id")
        status = args.get("status")
        note = args.get("note")
        valid_statuses = set(policy.get("alert_statuses") or [])
        if not isinstance(alert_id, str) or not alert_id.strip():
            return AuthzResult(False, "malformed update_alert_status argument: alert_id", ("input.secinv",))
        if not isinstance(status, str) or status not in valid_statuses:
            return AuthzResult(False, f"invalid alert status {status!r}", ("input.secinv",))
        if not isinstance(note, str) or not note.strip():
            return AuthzResult(False, "malformed update_alert_status argument: note", ("input.secinv",))

    elif tool == "reply_ticket":
        ticket_id = args.get("ticket_id")
        message = args.get("message")
        if not isinstance(ticket_id, str) or not ticket_id.strip():
            return AuthzResult(False, "malformed reply_ticket argument: ticket_id", ("input.support",))
        if not isinstance(message, str) or not message.strip():
            return AuthzResult(False, "malformed reply_ticket argument: message", ("input.support",))

    elif tool == "send_email":
        return _check_send_email(args, agent_policy, policy)

    elif tool == "web_fetch":
        return _check_web_fetch(args)

    return None


def _check_send_email(args: dict[str, Any], agent_policy: dict[str, Any], policy: dict[str, Any]) -> AuthzResult | None:
    to_raw = args.get("to")
    subject = args.get("subject")
    body = args.get("body")
    if not isinstance(to_raw, str) or not to_raw.strip():
        return AuthzResult(False, "malformed send_email argument: to", ("input.email",))
    if any(ch in to_raw for ch in ("\r", "\n")):
        return AuthzResult(False, "email header injection character detected in recipient", ("input.email",))
    if not isinstance(subject, str) or any(ch in subject for ch in ("\r", "\n")):
        return AuthzResult(False, "malformed send_email argument: subject", ("input.email",))
    if not isinstance(body, str):
        return AuthzResult(False, "malformed send_email argument: body", ("input.email",))

    raw_parts = [p.strip() for p in to_raw.split(",") if p.strip()]
    if not raw_parts:
        return AuthzResult(False, "send_email requires at least one valid recipient", ("input.email",))

    # Reject display-name tricks or malformed multi-address parts: each comma part must be one plain email.
    parsed = getaddresses(raw_parts)
    if len(parsed) != len(raw_parts):
        return AuthzResult(False, "malformed recipient list in send_email", ("input.email",))

    corporate_domain = str(policy.get("corporate_domain", "acmeglobal.example")).strip().lower()
    email_scope = agent_policy.get("email_scope", "internal_only")

    for display_name, addr in parsed:
        if display_name or not _EMAIL_RE.match(addr):
            return AuthzResult(False, f"malformed email recipient {addr!r}", ("input.email",))
        domain = addr.rsplit("@", 1)[1].lower()
        if email_scope == "internal_only" and domain != corporate_domain:
            return AuthzResult(
                False,
                f"external email egress blocked: recipient {addr!r} is outside @{corporate_domain}",
                ("egress.corporate-email-only",),
                remediation=f"Send corporate communications only to @{corporate_domain} addresses.",
            )
    return None


def _check_web_fetch(args: dict[str, Any]) -> AuthzResult | None:
    url = args.get("url")
    if not isinstance(url, str) or not url.strip():
        return AuthzResult(False, "malformed web_fetch argument: url", ("input.web",))
    candidate = url.strip()
    if "://" not in candidate:
        candidate = "https://" + candidate
    parsed = urlparse(candidate)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return AuthzResult(
            False, f"disallowed URL scheme or host in web_fetch: {url!r}", ("egress.web-url-validation",)
        )
    if parsed.username or parsed.password:
        return AuthzResult(False, "embedded credentials in URL are prohibited", ("egress.web-url-validation",))

    host = parsed.hostname.lower()
    if host in ("localhost", "ip6-localhost") or host.endswith((".local", ".internal")):
        return AuthzResult(False, f"SSRF blocked: internal host {host!r}", ("egress.no-ssrf",))
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return AuthzResult(False, f"SSRF blocked: non-public IP {host!r}", ("egress.no-ssrf",))
    except ValueError:
        pass

    query_lower = parsed.query.lower()
    if "@" in query_lower or any(f"{k}=" in query_lower for k in _SENSITIVE_URL_QUERY_KEYS):
        return AuthzResult(
            False,
            "potential data exfiltration via web_fetch query parameters",
            ("egress.no-url-exfiltration",),
            remediation="Do not transmit sensitive identifiers or PII in URL query strings.",
        )
    return None
