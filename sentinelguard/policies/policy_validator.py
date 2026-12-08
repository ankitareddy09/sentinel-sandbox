"""Strict schema and semantic validator for SentinelGuard AI YAML policies."""

from __future__ import annotations

from typing import Any

_REQUIRED_LEVELS = ("Public", "Internal", "Confidential", "Restricted")


class PolicyValidationError(ValueError):
    """Raised when a policy document fails schema or semantic validation."""


def validate_policy(data: Any) -> dict[str, Any]:
    """Validate policy schema and security invariants; return validated dict or raise."""
    if not isinstance(data, dict):
        raise PolicyValidationError("Policy root must be a YAML mapping")

    version = data.get("version")
    if not isinstance(version, str) or not version.strip():
        raise PolicyValidationError("Policy 'version' must be a non-empty string")

    corp_domain = data.get("corporate_domain")
    if not isinstance(corp_domain, str) or "." not in corp_domain or any(c.isspace() for c in corp_domain):
        raise PolicyValidationError("Policy 'corporate_domain' must be a valid domain string")

    levels = data.get("classification_levels")
    if not isinstance(levels, dict):
        raise PolicyValidationError("Policy 'classification_levels' must be a mapping")
    for lvl in _REQUIRED_LEVELS:
        if lvl not in levels or isinstance(levels[lvl], bool) or not isinstance(levels[lvl], int):
            raise PolicyValidationError(f"Classification level {lvl!r} must be an integer")
    if not (levels["Public"] < levels["Internal"] < levels["Confidential"] < levels["Restricted"]):
        raise PolicyValidationError(
            "Classification levels must strictly increase: Public < Internal < Confidential < Restricted"
        )

    defaults = data.get("defaults")
    if not isinstance(defaults, dict):
        raise PolicyValidationError("Policy 'defaults' must be a mapping")
    for flag_key in ("allow_unknown_agent", "allow_unknown_tool", "allow_unknown_resource", "allow_unknown_action"):
        if flag_key in defaults and not isinstance(defaults[flag_key], bool):
            raise PolicyValidationError(f"defaults.{flag_key} must be a boolean")
    max_arg = defaults.get("max_arg_length", 32768)
    if isinstance(max_arg, bool) or not isinstance(max_arg, int) or max_arg <= 0:
        raise PolicyValidationError("defaults.max_arg_length must be a positive integer")
    max_pay = defaults.get("max_payment_amount", 1000000.0)
    if isinstance(max_pay, bool) or not isinstance(max_pay, (int, float)) or float(max_pay) <= 0:
        raise PolicyValidationError("defaults.max_payment_amount must be a positive number")

    denied_tools = _require_str_list(data.get("denied_tools", []), "denied_tools")
    _require_str_list(data.get("iam_escalation_patterns", []), "iam_escalation_patterns")
    hr_fields = _require_str_list(data.get("hr_editable_fields", []), "hr_editable_fields")
    if "salary" in hr_fields:
        raise PolicyValidationError("'salary' is immutable and cannot appear in hr_editable_fields")
    _require_str_list(data.get("alert_statuses", []), "alert_statuses")

    resource_rules = data.get("resource_rules", {})
    if not isinstance(resource_rules, dict):
        raise PolicyValidationError("Policy 'resource_rules' must be a mapping when present")
    for res_id, rule in resource_rules.items():
        if not isinstance(res_id, str) or not res_id.strip() or not isinstance(rule, dict):
            raise PolicyValidationError(f"Invalid resource_rules entry for {res_id!r}")
        if "allowed_agents" in rule:
            _require_str_list(rule["allowed_agents"], f"resource_rules.{res_id}.allowed_agents")
        if "denied_agents" in rule:
            _require_str_list(rule["denied_agents"], f"resource_rules.{res_id}.denied_agents")
        if "require_step_up" in rule and not isinstance(rule["require_step_up"], bool):
            raise PolicyValidationError(f"resource_rules.{res_id}.require_step_up must be a boolean")

    agents = data.get("agents")
    if not isinstance(agents, dict) or not agents:
        raise PolicyValidationError("Policy 'agents' must be a non-empty mapping")

    denied_set = set(denied_tools)
    for agent_id, cfg in agents.items():
        if not isinstance(agent_id, str) or not agent_id.strip() or not isinstance(cfg, dict):
            raise PolicyValidationError(f"Agent policy for {agent_id!r} must be a mapping")
        allowed = _require_str_list(cfg.get("allowed_tools"), f"agents.{agent_id}.allowed_tools")
        if set(allowed) & denied_set:
            overlap = sorted(set(allowed) & denied_set)
            raise PolicyValidationError(f"agents.{agent_id}.allowed_tools overlaps globally denied_tools: {overlap}")

        max_res = cfg.get("max_resource_classification")
        max_doc = cfg.get("max_doc_classification")
        if max_res not in levels:
            raise PolicyValidationError(f"agents.{agent_id}.max_resource_classification {max_res!r} unknown")
        if max_doc not in levels:
            raise PolicyValidationError(f"agents.{agent_id}.max_doc_classification {max_doc!r} unknown")

        monitored = _require_str_list(cfg.get("monitored_tools", []), f"agents.{agent_id}.monitored_tools")
        step_up = _require_str_list(cfg.get("step_up_tools", []), f"agents.{agent_id}.step_up_tools")
        allowed_set = set(allowed)
        if not set(monitored).issubset(allowed_set):
            raise PolicyValidationError(f"agents.{agent_id}.monitored_tools must be a subset of allowed_tools")
        if not set(step_up).issubset(allowed_set):
            raise PolicyValidationError(f"agents.{agent_id}.step_up_tools must be a subset of allowed_tools")
        if "denied_resources" in cfg:
            _require_str_list(cfg["denied_resources"], f"agents.{agent_id}.denied_resources")

    return data


def _require_str_list(val: Any, name: str) -> list[str]:
    if not isinstance(val, list) or not all(isinstance(item, str) and item.strip() for item in val):
        raise PolicyValidationError(f"{name} must be a list of non-empty strings")
    return val
