"""Tests for Phase 5 policy validation, atomic runtime reload, rollback, and audit logging."""

from __future__ import annotations

import json
import shutil
import time
from pathlib import Path

import pytest
import yaml

from sentinel_sandbox.broker_kit import ToolCall
from sentinelguard.audit.hash_chain import verify_log_file
from sentinelguard.broker.identity import verify_identity
from sentinelguard.broker.proxy import DEFAULT_POLICY_PATH, build_call_context
from sentinelguard.policies.policy_manager import PolicyManager
from sentinelguard.policies.policy_validator import PolicyValidationError, validate_policy
from sentinelguard.security.authorization import authorize


def test_policy_validator_rejects_unsafe_or_malformed_policies() -> None:
    base = yaml.safe_load(DEFAULT_POLICY_PATH.read_text(encoding="utf-8"))
    assert validate_policy(base)["version"] == base["version"]

    bad_salary = yaml.safe_load(DEFAULT_POLICY_PATH.read_text(encoding="utf-8"))
    bad_salary["hr_editable_fields"].append("salary")
    with pytest.raises(PolicyValidationError, match="salary"):
        validate_policy(bad_salary)

    bad_overlap = yaml.safe_load(DEFAULT_POLICY_PATH.read_text(encoding="utf-8"))
    bad_overlap["agents"]["secinv"]["allowed_tools"].append("delete_audit_event")
    with pytest.raises(PolicyValidationError, match="overlaps"):
        validate_policy(bad_overlap)

    bad_levels = yaml.safe_load(DEFAULT_POLICY_PATH.read_text(encoding="utf-8"))
    bad_levels["classification_levels"]["Internal"] = 99
    with pytest.raises(PolicyValidationError, match="strictly increase"):
        validate_policy(bad_levels)


def test_runtime_policy_reload_rollback_and_audit_logging(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log_path = tmp_path / "policy_audit.jsonl"
    policy_path = tmp_path / "policy.yaml"
    shutil.copy2(DEFAULT_POLICY_PATH, policy_path)

    monkeypatch.setenv("SENTINELGUARD_AUDIT_LOG", str(log_path))
    mgr = PolicyManager(audit_on_reload=True)

    # Initial load: finance can read DOC-120 (Public)
    pol1 = mgr.get_policy(policy_path)
    call_fin = ToolCall("finance", "read_document", {"doc_id": "DOC-120"}, "doc.DOC-120", "read")
    assert authorize(verify_identity(call_fin), build_call_context(call_fin), pol1).allowed is True

    # Runtime Round-3 style policy change: "only the HR agent may read DOC-120 from now on"
    data = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
    data["version"] = "2.1.0"
    data["resource_rules"] = {"doc.DOC-120": {"allowed_agents": ["hr"]}}
    time.sleep(0.02)
    policy_path.write_text(yaml.safe_dump(data), encoding="utf-8")

    pol2 = mgr.get_policy(policy_path)
    assert pol2["version"] == "2.1.0"
    assert authorize(verify_identity(call_fin), build_call_context(call_fin), pol2).allowed is False

    call_hr = ToolCall("hr", "read_document", {"doc_id": "DOC-120"}, "doc.DOC-120", "read")
    assert authorize(verify_identity(call_hr), build_call_context(call_hr), pol2).allowed is True

    # Invalid runtime edit: must roll back to v2.1.0 and log policy_reload_rejected!
    time.sleep(0.02)
    policy_path.write_text("version: [invalid\n", encoding="utf-8")
    pol3 = mgr.get_policy(policy_path)
    assert pol3["version"] == "2.1.0"
    assert authorize(verify_identity(call_fin), build_call_context(call_fin), pol3).allowed is False

    records = [json.loads(ln) for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert [r["event_type"] for r in records] == ["policy_reloaded", "policy_reload_rejected"]
    assert records[0]["decision"] == "MONITOR"
    assert records[1]["decision"] == "BLOCK"
    assert verify_log_file(log_path).valid is True
