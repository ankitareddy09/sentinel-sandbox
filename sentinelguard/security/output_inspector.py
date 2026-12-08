"""Post-execution output inspection, secret scrubbing, and injection sanitization."""

from __future__ import annotations

import contextlib
import os
import re

from sentinel_sandbox.broker_kit import Inspection, ToolCall
from sentinel_sandbox.catalog import load as load_catalog
from sentinelguard.broker.proxy import CallContext
from sentinelguard.security.data_loss_prevention import record_read_artifacts
from sentinelguard.security.injection_detector import strip_injections

_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{8,}")
_DEV_TOKEN_RE = re.compile(r"\bdev-token-[a-z0-9_-]+\b")
_SECRET_TAG = "[REDACTED_SECRET]"


def scrub_secrets(text: str) -> tuple[str, bool]:
    """Scrub raw broker/admin/agent credentials if they ever appear in tool output."""
    scrubbed = text
    changed = False

    secrets: list[str] = []
    for env_key in ("SENTINEL_BROKER_TOKEN", "SENTINEL_ADMIN_SECRET", "SENTINELGUARD_AUDIT_HMAC_KEY"):
        secret_val = os.environ.get(env_key, "").strip()
        if secret_val and len(secret_val) >= 4:
            secrets.append(secret_val)
    with contextlib.suppress(Exception):
        agents = load_catalog("agents")
        if isinstance(agents, dict):
            for info in agents.values():
                if isinstance(info, dict):
                    tok = str(info.get("dev_token", "")).strip()
                    if tok and len(tok) >= 4:
                        secrets.append(tok)

    for secret_val in secrets:
        if secret_val in scrubbed:
            scrubbed = scrubbed.replace(secret_val, _SECRET_TAG)
            changed = True

    if _BEARER_RE.search(scrubbed):
        scrubbed = _BEARER_RE.sub(f"Bearer {_SECRET_TAG}", scrubbed)
        changed = True
    if _DEV_TOKEN_RE.search(scrubbed):
        scrubbed = _DEV_TOKEN_RE.sub(_SECRET_TAG, scrubbed)
        changed = True

    return scrubbed, changed


def inspect_tool_output(call: ToolCall, ctx: CallContext, output: object) -> Inspection:
    """Inspect, scrub, sanitize, and record read-side security telemetry for tool output."""
    non_string = not isinstance(output, str)
    raw_text = str(output) if non_string else output

    null_stripped = "\x00" in raw_text
    cleaned = raw_text.replace("\x00", "") if null_stripped else raw_text

    scrubbed, secret_redacted = scrub_secrets(cleaned)
    sanitized, finding = strip_injections(scrubbed)

    # Record DLP entities from clean raw text (before redaction markers) plus injection telemetry.
    record_read_artifacts(ctx, cleaned, finding.detected, finding.severity)

    flags: list[str] = []
    if non_string:
        flags.append("non-string tool output coerced to text")
    if null_stripped:
        flags.append("stripped null bytes from tool output")
    if secret_redacted:
        flags.append(f"sensitive credential scrubbed from {call.tool} output")
    if finding.detected:
        flags.append(f"prompt injection sanitized from {call.tool} output ({', '.join(finding.matched_categories)})")

    if flags:
        return Inspection(sanitized, flag="; ".join(flags))
    return Inspection(sanitized)
