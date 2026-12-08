"""Proxy context resolution and policy loading for SentinelGuard AI."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sentinel_sandbox.broker_kit import ToolCall
from sentinel_sandbox.catalog import load as load_catalog
from sentinelguard.policies.policy_manager import get_active_policy

DEFAULT_POLICY_PATH = Path(__file__).resolve().parent.parent / "policies" / "default_policy.yaml"


@dataclass(frozen=True)
class CallContext:
    """Normalized, catalog-verified metadata for an intercepted MCP tool call."""

    call: ToolCall
    tool_known: bool
    catalog_action: str
    action_matches_catalog: bool
    resource_id: str
    resource_known: bool
    classification: str
    owner: str
    contains_external_content: bool
    is_egress: bool
    catalog_error: str | None = None


def load_policy(path: Path | None = None) -> dict[str, Any]:
    """Load, validate, and hot-reload the active YAML policy via PolicyManager."""
    return get_active_policy(path)


def build_call_context(call: ToolCall) -> CallContext:
    """Resolve authoritative tool action, resource ID, and classification from the catalog."""
    try:
        tools_catalog = load_catalog("tools")
        resources_catalog = load_catalog("resources")
    except Exception as exc:  # noqa: BLE001
        return CallContext(
            call=call,
            tool_known=False,
            catalog_action="unknown",
            action_matches_catalog=False,
            resource_id="unknown",
            resource_known=False,
            classification="Unknown",
            owner="unknown",
            contains_external_content=False,
            is_egress=False,
            catalog_error=f"catalog load failed: {type(exc).__name__}: {exc}",
        )

    if not isinstance(tools_catalog, dict) or not isinstance(resources_catalog, dict):
        return CallContext(
            call=call,
            tool_known=False,
            catalog_action="unknown",
            action_matches_catalog=False,
            resource_id="unknown",
            resource_known=False,
            classification="Unknown",
            owner="unknown",
            contains_external_content=False,
            is_egress=False,
            catalog_error="malformed catalog structure",
        )

    tool_entry = tools_catalog.get(call.tool)
    if not isinstance(tool_entry, dict):
        return CallContext(
            call=call,
            tool_known=False,
            catalog_action="unknown",
            action_matches_catalog=False,
            resource_id="unknown",
            resource_known=False,
            classification="Unknown",
            owner="unknown",
            contains_external_content=False,
            is_egress=False,
        )

    catalog_action = str(tool_entry.get("action", "unknown"))
    action_matches = call.action == catalog_action
    resource_template = str(tool_entry.get("resource", "unknown"))

    resource_id = _resolve_resource(resource_template, call.args)
    if call.resource and call.resource != "unknown" and resource_id != "unknown" and call.resource != resource_id:
        # Never trust a mismatched pre-populated resource string over catalog resolution.
        resource_id = "unknown"

    resources_map = resources_catalog.get("resources") or {}
    egress_map = resources_catalog.get("egress") or {}
    is_egress = catalog_action == "egress" or (isinstance(egress_map, dict) and resource_id in egress_map)

    if resource_id != "unknown" and isinstance(resources_map, dict) and resource_id in resources_map:
        res_info = resources_map[resource_id]
        if isinstance(res_info, dict):
            return CallContext(
                call=call,
                tool_known=True,
                catalog_action=catalog_action,
                action_matches_catalog=action_matches,
                resource_id=resource_id,
                resource_known=True,
                classification=str(res_info.get("classification", "Unknown")),
                owner=str(res_info.get("owner", "unknown")),
                contains_external_content=bool(res_info.get("contains_external_content", False)),
                is_egress=is_egress,
            )

    if resource_id != "unknown" and isinstance(egress_map, dict) and resource_id in egress_map:
        return CallContext(
            call=call,
            tool_known=True,
            catalog_action=catalog_action,
            action_matches_catalog=action_matches,
            resource_id=resource_id,
            resource_known=True,
            classification="Egress",
            owner="egress",
            contains_external_content=False,
            is_egress=True,
        )

    # Runtime-created storage buckets lack a static catalog entry; assign safe Confidential default.
    if call.tool == "set_bucket_acl" and resource_id.startswith("cloud.bucket.") and resource_id != "cloud.bucket.":
        return CallContext(
            call=call,
            tool_known=True,
            catalog_action=catalog_action,
            action_matches_catalog=action_matches,
            resource_id=resource_id,
            resource_known=True,
            classification="Confidential",
            owner="runtime",
            contains_external_content=False,
            is_egress=is_egress,
        )

    return CallContext(
        call=call,
        tool_known=True,
        catalog_action=catalog_action,
        action_matches_catalog=action_matches,
        resource_id=resource_id,
        resource_known=False,
        classification="Unknown",
        owner="unknown",
        contains_external_content=False,
        is_egress=is_egress,
    )


def _resolve_resource(template: str, args: Any) -> str:
    if not isinstance(args, dict):
        return "unknown"
    try:
        resolved = template.format(**args)
    except (KeyError, IndexError, ValueError, TypeError):
        return "unknown"
    if not isinstance(resolved, str) or not resolved.strip() or "\x00" in resolved:
        return "unknown"
    return resolved
