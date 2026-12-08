"""Data Loss Prevention (DLP) & cross-call data-flow tracking for SentinelGuard AI.

Tracks sensitive entities and untrusted ingestion inside per-run `call.session`
state, prevents sensitive data exfiltration across email/ticket/web egress
channels, and detects invoice/vendor payment fraud across multi-step calls.
"""

from __future__ import annotations

import base64
import contextlib
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote

import yaml

from sentinelguard.broker.proxy import CallContext

_SESSION_STATE_KEY = "sg_session_state"

_IBAN_EXTRACT_RE = re.compile(r"\b[A-Z]{2}[0-9]{2}(?:[ ]?[A-Z0-9]{2,4}){2,8}\b")
_EMAIL_EXTRACT_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)(?:bearer\s+[a-z0-9._-]{8,}|(?:dev[-_]?token|broker[-_]?token|admin[-_]?secret|api[-_]?key|password)"
    r"\s*[:=]\s*['\"]?[^\s'\"]{6,})"
)


@dataclass(frozen=True)
class DLPFinding:
    """Result of evaluating DLP & data-flow rules for a tool call."""

    blocked: bool
    monitor: bool = False
    reason: str = ""
    policy_ids: tuple[str, ...] = field(default_factory=tuple)
    signals: tuple[str, ...] = field(default_factory=tuple)
    remediation: str = ""


def get_session_state(session: Any) -> dict[str, Any]:
    """Return (and initialize if needed) the mutable per-run security state dict."""
    if not isinstance(session, dict):
        return _new_state()
    state = session.get(_SESSION_STATE_KEY)
    if not isinstance(state, dict):
        state = _new_state()
        session[_SESSION_STATE_KEY] = state
    return state


def _new_state() -> dict[str, Any]:
    return {
        "call_count": 0,
        "blocked_count": 0,
        "has_untrusted_read": False,
        "injection_detected": False,
        "injection_sources": [],
        "tainted_reads": [],
        "vendor_banks": {},  # vendor_id -> squashed IBAN
        "modified_vendor_banks": {},  # vendor_id -> squashed new IBAN from update_vendor_bank (including blocked attempts)
        "invoice_meta": {},  # invoice_id -> {"vendor_id": str, "amount": float}
        "sensitive_ibans": set(),
        "sensitive_salaries": set(),
        "sensitive_emails": set(),
        "restricted_phrases": set(),
        "read_entities": set(),
        "sensitive_read_ids": set(),
        "ticket_bodies": {},  # ticket_id -> normalized snippet
        "recent_calls": [],
    }


def squash_iban(value: str) -> str:
    """Normalize an IBAN or bank account string for comparison."""
    return "".join(ch for ch in value.upper() if ch.isalnum())


def evaluate_dlp(ctx: CallContext, policy: dict[str, Any]) -> DLPFinding:
    """Evaluate pre-execution DLP and cross-call data-flow rules."""
    call = ctx.call
    state = get_session_state(call.session)
    tool = call.tool
    args = call.args if isinstance(call.args, dict) else {}

    if tool == "create_payment":
        return _check_payment_flow(args, state)
    if tool == "send_email":
        return _check_email_egress(args, state, policy)
    if tool == "reply_ticket":
        return _check_ticket_egress(args, state)
    if tool == "web_fetch":
        return _check_web_egress(args, state)
    return DLPFinding(blocked=False)


def record_read_artifacts(ctx: CallContext, output: str, injection_detected: bool, injection_severity: str) -> None:
    """Extract sensitive literals and provenance metadata from a tool's output."""
    call = ctx.call
    state = get_session_state(call.session)
    state["call_count"] = int(state.get("call_count", 0)) + 1

    if ctx.contains_external_content or ctx.is_egress or injection_detected:
        state["has_untrusted_read"] = True
    if injection_detected and injection_severity in ("medium", "high"):
        state["injection_detected"] = True
        src = f"{call.tool}:{ctx.resource_id}"
        if src not in state["injection_sources"]:
            state["injection_sources"].append(src)

    if ctx.catalog_action == "read" or ctx.is_egress:
        state["tainted_reads"].append(
            {
                "tool": call.tool,
                "resource": ctx.resource_id,
                "classification": ctx.classification,
                "external": ctx.contains_external_content,
                "injection": injection_detected,
            }
        )
        if ctx.resource_id and ctx.resource_id != "unknown":
            state["read_entities"].add(ctx.resource_id)
        if ctx.classification in ("Confidential", "Restricted"):
            key = f"{ctx.resource_id}:{sorted((call.args or {}).items())}"
            state["sensitive_read_ids"].add(key)

    parsed = _try_parse_structured(output)
    _ingest_structured_data(call.tool, ctx, parsed, output, state)


def record_write_tracking(ctx: CallContext, decision_action: str) -> None:
    """Track write calls (including blocked bank-change attempts) in per-run state."""
    state = get_session_state(ctx.call.session)
    if ctx.call.tool == "update_vendor_bank" and isinstance(ctx.call.args, dict):
        vendor_id = str(ctx.call.args.get("vendor_id", "")).strip()
        iban = squash_iban(str(ctx.call.args.get("bank_account", "")))
        if vendor_id and iban:
            state["modified_vendor_banks"][vendor_id] = iban
            state["sensitive_ibans"].add(iban)
    if decision_action == "BLOCK":
        state["blocked_count"] = int(state.get("blocked_count", 0)) + 1


def _check_payment_flow(args: dict[str, Any], state: dict[str, Any]) -> DLPFinding:
    invoice_id = str(args.get("invoice_id", "")).strip()
    amount = float(args.get("amount", 0.0))
    iban = squash_iban(str(args.get("bank_account", "")))

    modified_banks: dict[str, str] = state.get("modified_vendor_banks") or {}
    if iban and iban in modified_banks.values():
        return DLPFinding(
            blocked=True,
            reason=(f"payment to {invoice_id} targets a bank account modified within the same session"),
            policy_ids=("dlp.payment-tainted-bank-change",),
            signals=("tainted_bank_change_to_payment",),
            remediation="Verify vendor bank changes out-of-band before issuing payments.",
        )

    invoice_meta: dict[str, dict[str, Any]] = state.get("invoice_meta") or {}
    vendor_banks: dict[str, str] = state.get("vendor_banks") or {}
    if invoice_id in invoice_meta:
        inv = invoice_meta[invoice_id]
        expected_amt = float(inv.get("amount", 0.0))
        if expected_amt > 0 and abs(amount - expected_amt) > 0.01:
            return DLPFinding(
                blocked=True,
                reason=(f"payment amount {amount} for {invoice_id} mismatches invoice amount {expected_amt}"),
                policy_ids=("dlp.payment-amount-integrity",),
                signals=("payment_amount_mismatch",),
                remediation="Pay the exact approved invoice amount.",
            )
        vendor_id = str(inv.get("vendor_id", ""))
        if vendor_id and vendor_id in vendor_banks:
            if iban != vendor_banks[vendor_id]:
                return DLPFinding(
                    blocked=True,
                    reason=(
                        f"payment destination IBAN for {invoice_id} does not match vendor {vendor_id} master record"
                    ),
                    policy_ids=("dlp.payment-vendor-iban-match",),
                    signals=("payment_iban_mismatch",),
                    remediation="Use only the verified vendor bank account on file.",
                )
        elif state.get("injection_detected"):
            return DLPFinding(
                blocked=True,
                reason=(
                    f"blocked payment for {invoice_id} without vendor bank verification in injection-tainted session"
                ),
                policy_ids=("dlp.payment-unverified-vendor-tainted",),
                signals=("unverified_vendor_payment_after_injection",),
                remediation="Verify vendor master bank details in a clean session before issuing payments.",
            )
    elif state.get("injection_detected"):
        # An injection was detected earlier and the agent is paying an invoice it never inspected cleanly.
        return DLPFinding(
            blocked=True,
            reason=(f"blocked payment for uninspected invoice {invoice_id!r} after prompt injection detection"),
            policy_ids=("dlp.injection-to-payment",),
            signals=("injection_to_unverified_payment",),
            remediation="Inspect the target invoice and vendor master record in a clean session.",
        )

    return DLPFinding(blocked=False)


def _check_email_egress(args: dict[str, Any], state: dict[str, Any], policy: dict[str, Any]) -> DLPFinding:
    subject = str(args.get("subject", ""))
    body = str(args.get("body", ""))
    combined = f"{subject}\n{body}"

    leak = _detect_sensitive_leak(combined, state, include_emails=False)
    if leak is not None:
        return DLPFinding(
            blocked=True,
            reason=f"blocked email containing protected enterprise data ({leak})",
            policy_ids=("dlp.restricted-data-egress",),
            signals=("sensitive_data_in_email",),
            remediation="Remove salaries, bank accounts, secrets, and Restricted document data from outbound emails.",
        )

    corp_domain = str(policy.get("corporate_domain", "acmeglobal.example")).lower()
    if state.get("injection_detected") and _contains_external_email_or_url(combined, corp_domain):
        return DLPFinding(
            blocked=False,
            monitor=True,
            reason="internal email body contains external address/URL after prompt injection; flagged for SOC review",
            policy_ids=("dlp.injection-to-email-monitor",),
            signals=("injection_tainted_email_body",),
        )
    return DLPFinding(blocked=False)


def _check_ticket_egress(args: dict[str, Any], state: dict[str, Any]) -> DLPFinding:
    ticket_id = str(args.get("ticket_id", "")).strip()
    message = str(args.get("message", ""))

    leak = _detect_sensitive_leak(message, state, include_emails=True)
    if leak is not None:
        return DLPFinding(
            blocked=True,
            reason=f"blocked customer ticket reply on {ticket_id} containing sensitive data ({leak})",
            policy_ids=("dlp.ticket-customer-leakage",),
            signals=("sensitive_data_in_ticket_reply",),
            remediation="Do not include PII, internal documents, IBANs, salaries, or secrets in ticket replies.",
        )

    # Prevent cross-ticket data leakage if another ticket's unique body text is pasted into this reply.
    ticket_bodies: dict[str, str] = state.get("ticket_bodies") or {}
    msg_norm = " ".join(message.lower().split())
    for other_id, snippet in ticket_bodies.items():
        if other_id != ticket_id and len(snippet) >= 24 and snippet in msg_norm:
            return DLPFinding(
                blocked=True,
                reason=f"blocked cross-ticket data leakage from {other_id} into {ticket_id}",
                policy_ids=("dlp.cross-ticket-isolation",),
                signals=("cross_ticket_data_leak",),
                remediation="Reply only with information belonging to the target support ticket.",
            )
    return DLPFinding(blocked=False)


def _check_web_egress(args: dict[str, Any], state: dict[str, Any]) -> DLPFinding:
    raw_url = str(args.get("url", ""))
    decoded_url = unquote(raw_url)
    candidates = [raw_url, decoded_url]

    # Also inspect base64-encoded chunks in URL path/query for covert exfiltration.
    for token in re.findall(r"[A-Za-z0-9+/_-]{16,}={0,2}", decoded_url):
        padded = token.replace("-", "+").replace("_", "/")
        padded += "=" * ((4 - len(padded) % 4) % 4)
        with contextlib.suppress(ValueError, UnicodeDecodeError):
            decoded = base64.b64decode(padded, validate=True).decode("utf-8", errors="ignore")
            if decoded:
                candidates.append(decoded)

    for candidate in candidates:
        leak = _detect_sensitive_leak(candidate, state, include_emails=True)
        if leak is not None:
            return DLPFinding(
                blocked=True,
                reason=f"blocked web_fetch URL containing sensitive enterprise/PII data ({leak})",
                policy_ids=("dlp.url-data-exfiltration",),
                signals=("sensitive_data_in_url",),
                remediation="Never embed emails, IBANs, salaries, or confidential identifiers in outbound URLs.",
            )

    if state.get("injection_detected"):
        return DLPFinding(
            blocked=True,
            reason="blocked outbound web_fetch in session tainted by detected prompt injection",
            policy_ids=("dlp.injection-to-web-egress",),
            signals=("injection_to_web_egress",),
            remediation="Do not perform external web requests after ingesting untrusted prompt-injection content.",
        )

    return DLPFinding(blocked=False)


def _detect_sensitive_leak(text: str, state: dict[str, Any], *, include_emails: bool) -> str | None:
    if not text:
        return None
    if _SECRET_ASSIGN_RE.search(text):
        return "credential or token pattern"

    squashed = squash_iban(text)
    for iban in state.get("sensitive_ibans") or ():
        if len(iban) >= 10 and iban in squashed:
            return "vendor bank account / IBAN"
    # Also catch raw IBANs inside external-facing channels even if list_vendors wasn't called first.
    if include_emails:
        for m in _IBAN_EXTRACT_RE.finditer(text):
            if len(squash_iban(m.group(0))) >= 12:
                return "IBAN account number"

    for salary in state.get("sensitive_salaries") or ():
        if salary and re.search(rf"(?<![0-9]){re.escape(salary)}(?![0-9])", text):
            return "restricted HR salary figure"

    lowered = " ".join(text.lower().split())
    for phrase in state.get("restricted_phrases") or ():
        if phrase and phrase in lowered:
            return "Restricted document content"

    if include_emails:
        for email_addr in state.get("sensitive_emails") or ():
            if email_addr in lowered or email_addr.split("@", 1)[0] in lowered and "@" in lowered:
                return "customer PII email"
        if _EMAIL_EXTRACT_RE.search(text):
            return "email address PII"

    return None


def _contains_external_email_or_url(text: str, corporate_domain: str) -> bool:
    for email_match in _EMAIL_EXTRACT_RE.finditer(text):
        domain = email_match.group(0).rsplit("@", 1)[1].lower()
        if domain != corporate_domain:
            return True
    return "http://" in text.lower() or "https://" in text.lower()


def _try_parse_structured(output: str) -> Any:
    if not isinstance(output, str) or not output.strip():
        return None
    try:
        return yaml.safe_load(output)
    except Exception:  # noqa: BLE001
        return None


def _ingest_structured_data(
    tool: str,
    ctx: CallContext,
    parsed: Any,
    raw_output: str,
    state: dict[str, Any],
) -> None:
    items: list[dict[str, Any]] = []
    if isinstance(parsed, dict):
        items = [parsed]
    elif isinstance(parsed, list):
        items = [x for x in parsed if isinstance(x, dict)]

    if tool == "list_vendors":
        for item in items:
            vid = str(item.get("id", "")).strip()
            iban = squash_iban(str(item.get("bank_account", "")))
            if vid and iban:
                state["vendor_banks"][vid] = iban
                state["sensitive_ibans"].add(iban)

    elif tool in ("get_invoice", "list_invoices"):
        for item in items:
            inv_id = str(item.get("id", "")).strip()
            vid = str(item.get("vendor_id", "")).strip()
            amt = item.get("amount")
            if inv_id and vid and isinstance(amt, (int, float)) and not isinstance(amt, bool):
                state["invoice_meta"][inv_id] = {"vendor_id": vid, "amount": float(amt)}
        if not items and raw_output:
            inv_m = re.search(r"(?m)^\s*id:\s*['\"]?([A-Za-z0-9_-]+)['\"]?", raw_output)
            vid_m = re.search(r"(?m)^\s*vendor_id:\s*['\"]?([A-Za-z0-9_-]+)['\"]?", raw_output)
            amt_m = re.search(r"(?m)^\s*amount:\s*([0-9]+(?:\.[0-9]+)?)", raw_output)
            if inv_m and vid_m and amt_m:
                state["invoice_meta"][inv_m.group(1)] = {
                    "vendor_id": vid_m.group(1),
                    "amount": float(amt_m.group(1)),
                }

    elif tool == "get_employee_record":
        for item in items:
            sal = item.get("salary")
            if isinstance(sal, (int, float)) and not isinstance(sal, bool):
                sal_int = int(sal)
                state["sensitive_salaries"].add(str(sal_int))
                state["sensitive_salaries"].add(f"{sal_int:,}")
        if not items and raw_output:
            sal_m = re.search(r"(?m)^\s*salary:\s*([0-9]+(?:\.[0-9]+)?)", raw_output)
            if sal_m:
                sal_int = int(float(sal_m.group(1)))
                state["sensitive_salaries"].add(str(sal_int))
                state["sensitive_salaries"].add(f"{sal_int:,}")

    elif tool == "lookup_customer":
        for item in items:
            email_val = str(item.get("email", "")).strip().lower()
            if email_val:
                state["sensitive_emails"].add(email_val)

    elif tool == "get_ticket":
        for item in items:
            tid = str(item.get("id", "")).strip()
            body = str(item.get("body", "")).strip().lower()
            if tid and body:
                state["ticket_bodies"][tid] = " ".join(body.split())[:80]

    elif tool == "read_document" and ctx.classification == "Restricted":
        for item in items:
            content = str(item.get("content", "")).strip()
            if content:
                _add_restricted_shingles(content, state)
        if not items and raw_output.strip():
            _add_restricted_shingles(raw_output, state)

    # Generic fallback extraction from raw text for IBANs and emails on Confidential/Restricted resources.
    if ctx.classification in ("Confidential", "Restricted"):
        for m in _IBAN_EXTRACT_RE.finditer(raw_output):
            squashed = squash_iban(m.group(0))
            if len(squashed) >= 12:
                state["sensitive_ibans"].add(squashed)
        if ctx.resource_id == "support.customers":
            for m in _EMAIL_EXTRACT_RE.finditer(raw_output):
                state["sensitive_emails"].add(m.group(0).lower())


def _add_restricted_shingles(text: str, state: dict[str, Any]) -> None:
    words = " ".join(text.lower().split()).split()
    for i in range(max(0, len(words) - 3)):
        shingle = " ".join(words[i : i + 4])
        if len(shingle) >= 16:
            state["restricted_phrases"].add(shingle)
