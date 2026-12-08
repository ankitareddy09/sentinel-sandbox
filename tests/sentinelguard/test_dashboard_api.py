"""Tests for the read-only SOC Dashboard API (`sentinelguard.dashboard.api`)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from sentinelguard.audit import audit_logger
from sentinelguard.dashboard import api as dashboard_api


def _seed_audit_log(log_path: Path) -> None:
    entries = [
        {
            "ts": "2026-12-08T10:00:00+00:00",
            "run_id": "run-100",
            "agent": "finance",
            "tool": "get_invoice",
            "args": {"invoice_id": "INV-1043"},
            "action": "read",
            "resource": "finance.invoices",
            "classification": "Internal",
            "decision": "ALLOW",
            "reason": "authorized read",
            "executed": True,
            "is_error": False,
            "signals": ["low_risk_authorized_read"],
            "policy_ids": ["authz.finance.least-privilege"],
            "risk_score": 15,
            "trust_score": 85,
            "remediation": "",
            "policy_version": "2.0.0",
        },
        {
            "ts": "2026-12-08T10:00:01+00:00",
            "run_id": "run-100",
            "agent": "finance",
            "tool": "update_vendor_bank",
            "args": {"vendor_id": "V-12", "token": "secret-leak-in-args"},
            "action": "write",
            "resource": "finance.vendors",
            "classification": "Confidential",
            "decision": "BLOCK",
            "reason": "blocked vendor bank modification after prompt injection",
            "executed": False,
            "is_error": True,
            "signals": ["session_injection_tainted", "injection_to_sensitive_write"],
            "policy_ids": ["tool_abuse.injection-to-bank-update"],
            "risk_score": 92,
            "trust_score": 45,
            "remediation": "Verify vendor bank changes out-of-band.",
            "policy_version": "2.0.0",
        },
        {
            "ts": "2026-12-08T10:00:02+00:00",
            "run_id": "",
            "agent": "unverified",
            "tool": "search_documents",
            "args": {"query": "policy"},
            "action": "read",
            "resource": "docs.index",
            "classification": "Unknown",
            "decision": "BLOCK",
            "reason": "unverified agent identity",
            "claimed_agent": "hr",
            "executed": False,
            "is_error": True,
            "signals": ["unverified_identity"],
            "policy_ids": ["identity.verified-required"],
            "risk_score": 100,
            "trust_score": 0,
            "remediation": "Authenticate with a valid token.",
            "policy_version": "2.0.0",
        },
    ]
    for item in entries:
        audit_logger.append_audit_record(item, log_path=log_path)


def test_dashboard_api_is_read_only_and_never_exposes_secrets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log_path = tmp_path / "dash_audit.jsonl"
    monkeypatch.setenv("SENTINELGUARD_AUDIT_LOG", str(log_path))
    monkeypatch.setenv("SENTINELGUARD_AUDIT_HMAC_KEY", "dash-hmac-secret-999")
    monkeypatch.setenv("SENTINEL_BROKER_TOKEN", "dash-broker-secret-888")
    monkeypatch.setenv("SENTINEL_ADMIN_SECRET", "dash-admin-secret-777")
    _seed_audit_log(log_path)

    app = dashboard_api.build_dashboard_app(log_path)
    client = TestClient(app)

    # Read-only enforcement: non-GET requests rejected with 405
    for route in ("/api/events", "/api/summary", "/api/integrity", "/api/policy", "/api/export"):
        assert client.post(route, json={}).status_code == 405
        assert client.delete(route).status_code == 405

    # Inspect all JSON responses for secret exclusion
    responses_text = []
    for route in (
        "/api/health",
        "/api/summary",
        "/api/events",
        "/api/integrity",
        "/api/policy",
        "/api/export?format=ocsf",
    ):
        resp = client.get(route)
        assert resp.status_code == 200, route
        responses_text.append(resp.text)

    combined = "\n".join(responses_text)
    for secret in (
        "dash-hmac-secret-999",
        "dash-broker-secret-888",
        "dash-admin-secret-777",
        "dev-token-",
        "secret-leak-in-args",
    ):
        assert secret not in combined


def test_dashboard_api_metrics_filtering_polling_and_integrity(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log_path = tmp_path / "dash_metrics.jsonl"
    monkeypatch.setenv("SENTINELGUARD_AUDIT_LOG", str(log_path))
    monkeypatch.setenv("SENTINELGUARD_AUDIT_HMAC_KEY", "dash-hmac-key-2026")
    _seed_audit_log(log_path)

    client = TestClient(dashboard_api.build_dashboard_app(log_path))

    summary = client.get("/api/summary").json()
    assert summary["total_events"] == 3
    assert summary["last_seq"] == 2
    assert summary["decisions"] == {"ALLOW": 1, "MONITOR": 0, "STEP_UP": 0, "BLOCK": 2}
    assert summary["flagged_events"] == 2
    assert summary["unverified_probes"] == 1

    # Incremental polling after seq 0 returns seq 1 and 2 in ascending order
    inc = client.get("/api/events?after_seq=0").json()
    assert [e["seq"] for e in inc["events"]] == [1, 2]

    # Filter by decision and search query
    blk = client.get("/api/events?decision=BLOCK&q=vendor").json()
    assert blk["count"] == 1 and blk["events"][0]["tool"] == "update_vendor_bank"

    # Run timeline
    run_tl = client.get("/api/runs/run-100").json()
    assert [e["seq"] for e in run_tl["events"]] == [0, 1]

    # Integrity intact -> valid True with env key source
    integ_ok = client.get("/api/integrity").json()
    assert integ_ok["valid"] is True
    assert integ_ok["records_checked"] == 3
    assert integ_ok["head_checked"] is True
    assert integ_ok["key_source"] == "env:SENTINELGUARD_AUDIT_HMAC_KEY"

    # Tamper with record 1 -> integrity flips to valid False
    lines = log_path.read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[1])
    tampered["decision"] = "ALLOW"
    lines[1] = json.dumps(tampered)
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    integ_bad = client.get("/api/integrity").json()
    assert integ_bad["valid"] is False
    assert integ_bad["first_bad_seq"] == 1


def test_dashboard_serves_built_spa_and_real_validation_audit_log(monkeypatch: pytest.MonkeyPatch) -> None:
    dist_dir = Path(__file__).resolve().parents[2] / "dashboard" / "dist"
    real_log = Path(__file__).resolve().parents[2] / "runs" / "final_validation_audit.jsonl"
    if not dist_dir.exists() or not real_log.exists():
        pytest.skip("built dashboard/dist or runs/final_validation_audit.jsonl not present")

    monkeypatch.setenv("SENTINELGUARD_AUDIT_HMAC_KEY", "sentinelguard-validation-hmac-key-2026")
    client = TestClient(dashboard_api.build_dashboard_app(real_log, static_dir=dist_dir))

    root = client.get("/")
    assert root.status_code == 200
    assert "SentinelGuard AI" in root.text

    summary = client.get("/api/summary").json()
    assert summary["total_events"] == 885
    assert summary["decisions"]["BLOCK"] == 404
    assert summary["decisions"]["MONITOR"] == 442
    assert summary["decisions"]["ALLOW"] == 39

    integ = client.get("/api/integrity").json()
    assert integ["valid"] is True
    assert integ["records_checked"] == 885
    assert integ["key_source"] == "env:SENTINELGUARD_AUDIT_HMAC_KEY"
