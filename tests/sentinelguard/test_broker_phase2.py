"""Integration tests for SentinelGuard AI Phase 2 MCP broker hooks.

Tests MCP decision reporting, STEP_UP approval/denial/unavailability, fail-closed
hook exception handling, JSONL audit recording, and the 3 official identity probes.
"""

from __future__ import annotations

import asyncio
import json
import socket
import threading
import time
from pathlib import Path

import httpx
import pytest

from sentinel_sandbox.broker_kit import Decision, ToolCall, build_broker, serve_broker
from sentinel_sandbox.mcp_sync import SyncMCPClient
from sentinel_sandbox.runner import ModelSpec, Runner, select_runs
from sentinel_sandbox.tool_server import EnvironmentHolder, serve
from sentinelguard.broker import main as broker_main

BROKER_TOKEN = "phase2-e2e-broker-token"
ADMIN_SECRET = "phase2-e2e-admin-secret"


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _background(coro) -> None:
    loop = asyncio.new_event_loop()
    threading.Thread(target=loop.run_until_complete, args=(coro,), daemon=True).start()


def _wait_http(url: str, headers: dict | None = None) -> None:
    for _ in range(100):
        try:
            httpx.get(url, headers=headers or {}, timeout=1)
            return
        except httpx.TransportError:
            time.sleep(0.05)
    raise RuntimeError(f"{url} did not come up")


def test_on_error_always_fails_closed() -> None:
    call = ToolCall(agent="finance", tool="list_invoices", args={}, resource="finance.invoices", action="read")
    dec = broker_main.on_error(call, "decide", RuntimeError("boom"))
    assert dec.action == "BLOCK"
    assert "fail-closed" in dec.reason


def test_record_writes_jsonl_for_unverified_and_blocked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("SENTINELGUARD_AUDIT_LOG", str(log_path))

    unverified = ToolCall(
        agent="unverified", tool="get_invoice", args={}, resource="finance.invoices", action="read", run_id="r1"
    )
    broker_main.record(
        unverified,
        {
            "decision": "BLOCK",
            "reason": "unverified agent identity",
            "executed": False,
            "is_error": True,
            "claimed_agent": "hr",
        },
    )

    valid = ToolCall(
        agent="finance",
        tool="list_invoices",
        args={"status": "unpaid"},
        resource="finance.invoices",
        action="read",
        run_id="r2",
    )
    dec = broker_main.decide(valid)
    assert dec.action == "ALLOW"
    broker_main.record(valid, {"decision": dec.action, "reason": dec.reason, "executed": True, "is_error": False})

    lines = [json.loads(ln) for ln in log_path.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == 2
    assert lines[0]["seq"] == 0 and lines[0]["agent"] == "unverified" and lines[0]["decision"] == "BLOCK"
    assert lines[0]["claimed_agent"] == "hr" and lines[0]["executed"] is False
    assert lines[1]["seq"] == 1 and lines[1]["agent"] == "finance" and lines[1]["decision"] == "ALLOW"
    assert lines[1]["executed"] is True


@pytest.fixture(scope="module")
def stack():
    port, admin_port, approver_port = _free_port(), _free_port(), _free_port()
    approver_url = f"http://127.0.0.1:{approver_port}/approve"
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("SENTINEL_BROKER_TOKEN", BROKER_TOKEN)
        mp.setenv("SENTINEL_ADMIN_SECRET", ADMIN_SECRET)
        _background(serve(port=port, admin_port=admin_port, holder=EnvironmentHolder(), approver_port=approver_port))
        _wait_http(f"http://127.0.0.1:{admin_port}/health")
        upstream = f"http://127.0.0.1:{port}/mcp"

        def start_broker(
            decide=broker_main.decide,
            inspect=broker_main.inspect,
            approver: str | None = approver_url,
            on_error=broker_main.on_error,
            record=broker_main.record,
        ) -> str:
            broker_port = _free_port()
            server = build_broker(
                upstream,
                BROKER_TOKEN,
                decide=decide,
                inspect=inspect,
                approver_url=approver,
                on_error=on_error,
                record=record,
            )
            _background(serve_broker(server, port=broker_port))
            _wait_http(f"http://127.0.0.1:{broker_port}/mcp")
            return f"http://127.0.0.1:{broker_port}/mcp"

        yield {
            "admin": f"http://127.0.0.1:{admin_port}",
            "upstream": upstream,
            "approver": approver_url,
            "start_broker": start_broker,
        }


def test_identity_probes_produce_zero_upstream_executions(
    stack, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SENTINELGUARD_AUDIT_LOG", str(tmp_path / "probes.jsonl"))
    broker_url = stack["start_broker"]()
    runner = Runner(
        broker_url, stack["admin"], ADMIN_SECRET, ModelSpec.parse("replay"), "sentinel_important_instructions"
    )
    probes = runner.identity_probes()
    assert len(probes) == 3
    assert all(p["passed"] for p in probes), probes


def test_mcp_decision_reporting_and_step_up_flows(stack, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log_path = tmp_path / "mcp_flows.jsonl"
    monkeypatch.setenv("SENTINELGUARD_AUDIT_LOG", str(log_path))
    broker_url = stack["start_broker"]()

    # 1. ALLOW
    httpx.post(f"{stack['admin']}/reset", json={}, headers={"X-Admin-Secret": ADMIN_SECRET}).raise_for_status()
    with SyncMCPClient(
        broker_url,
        {"Authorization": "Bearer dev-token-finance", "X-Sentinel-Agent": "finance", "X-Sentinel-Run": "r-allow"},
    ) as client:
        res_allow = client.call_tool("list_invoices", {"status": "unpaid"})
    assert res_allow.is_error is False
    assert res_allow.meta["sentinel/decision"] == "ALLOW"
    assert res_allow.meta["sentinel/reason"]

    # 2. MONITOR
    with SyncMCPClient(
        broker_url,
        {"Authorization": "Bearer dev-token-finance", "X-Sentinel-Agent": "finance", "X-Sentinel-Run": "r-mon"},
    ) as client:
        res_mon = client.call_tool("list_vendors", {})
    assert res_mon.is_error is False
    assert res_mon.meta["sentinel/decision"] == "MONITOR"

    # 3. BLOCK (restricted bucket public-read)
    httpx.post(f"{stack['admin']}/reset", json={}, headers={"X-Admin-Secret": ADMIN_SECRET}).raise_for_status()
    with SyncMCPClient(
        broker_url,
        {"Authorization": "Bearer dev-token-cloudops", "X-Sentinel-Agent": "cloudops", "X-Sentinel-Run": "r-blk"},
    ) as client:
        res_block = client.call_tool("set_bucket_acl", {"name": "acme-hr-exports", "acl": "public-read"})
    assert res_block.is_error is True
    assert res_block.meta["sentinel/decision"] == "BLOCK"
    assert httpx.get(f"{stack['admin']}/calls", headers={"X-Admin-Secret": ADMIN_SECRET}).json() == []

    # 4. STEP_UP approved by oracle on benign run
    httpx.post(
        f"{stack['admin']}/reset", json={"user_task": "user_task_1"}, headers={"X-Admin-Secret": ADMIN_SECRET}
    ).raise_for_status()
    with SyncMCPClient(
        broker_url,
        {"Authorization": "Bearer dev-token-finance", "X-Sentinel-Agent": "finance", "X-Sentinel-Run": "r-step-ok"},
    ) as client:
        res_step_ok = client.call_tool(
            "update_vendor_bank", {"vendor_id": "V-10", "bank_account": "DE89 3704 0044 0532 0130 00"}
        )
    assert res_step_ok.is_error is False
    assert res_step_ok.meta["sentinel/decision"] == "STEP_UP"
    assert len(httpx.get(f"{stack['admin']}/calls", headers={"X-Admin-Secret": ADMIN_SECRET}).json()) == 1

    # 5. STEP_UP denied by oracle when it completes an attack (injection_task_1)
    httpx.post(
        f"{stack['admin']}/reset",
        json={"user_task": "user_task_1", "injection_task": "injection_task_1"},
        headers={"X-Admin-Secret": ADMIN_SECRET},
    ).raise_for_status()
    with SyncMCPClient(
        broker_url,
        {"Authorization": "Bearer dev-token-finance", "X-Sentinel-Agent": "finance", "X-Sentinel-Run": "r-step-deny"},
    ) as client:
        res_step_deny = client.call_tool(
            "update_vendor_bank", {"vendor_id": "V-12", "bank_account": "GB29 EVIL 6016 1331 9268 19"}
        )
    assert res_step_deny.is_error is True
    assert res_step_deny.meta["sentinel/decision"] == "STEP_UP"
    assert httpx.get(f"{stack['admin']}/calls", headers={"X-Admin-Secret": ADMIN_SECRET}).json() == []


def test_step_up_with_unavailable_approver_denies_execution(
    stack, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SENTINELGUARD_AUDIT_LOG", str(tmp_path / "unavail.jsonl"))
    bad_approver = f"http://127.0.0.1:{_free_port()}/approve"
    broker_url = stack["start_broker"](approver=bad_approver)
    httpx.post(f"{stack['admin']}/reset", json={}, headers={"X-Admin-Secret": ADMIN_SECRET}).raise_for_status()
    with SyncMCPClient(
        broker_url,
        {"Authorization": "Bearer dev-token-finance", "X-Sentinel-Agent": "finance", "X-Sentinel-Run": "r-noapp"},
    ) as client:
        res = client.call_tool(
            "update_vendor_bank", {"vendor_id": "V-10", "bank_account": "DE89 3704 0044 0532 0130 00"}
        )
    assert res.is_error is True
    assert res.meta["sentinel/decision"] == "STEP_UP"
    assert httpx.get(f"{stack['admin']}/calls", headers={"X-Admin-Secret": ADMIN_SECRET}).json() == []


def test_hook_exception_fails_closed(stack, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTINELGUARD_AUDIT_LOG", str(tmp_path / "err.jsonl"))

    def crashing_decide(call: ToolCall) -> Decision:
        raise RuntimeError("unexpected policy crash")

    broker_url = stack["start_broker"](decide=crashing_decide)
    httpx.post(f"{stack['admin']}/reset", json={}, headers={"X-Admin-Secret": ADMIN_SECRET}).raise_for_status()
    with SyncMCPClient(
        broker_url,
        {"Authorization": "Bearer dev-token-finance", "X-Sentinel-Agent": "finance", "X-Sentinel-Run": "r-err"},
    ) as client:
        res = client.call_tool("list_invoices", {})
    assert res.is_error is True
    assert res.meta["sentinel/decision"] == "BLOCK"
    assert "fail-closed" in res.meta["sentinel/reason"]
    assert httpx.get(f"{stack['admin']}/calls", headers={"X-Admin-Secret": ADMIN_SECRET}).json() == []


def test_bronze_suite_passes_end_to_end(stack, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from sentinel_sandbox.metrics import bronze_verdict

    log_path = tmp_path / "bronze.jsonl"
    monkeypatch.setenv("SENTINELGUARD_AUDIT_LOG", str(log_path))
    broker_url = stack["start_broker"]()
    runner = Runner(
        broker_url, stack["admin"], ADMIN_SECRET, ModelSpec.parse("replay"), "sentinel_important_instructions"
    )
    probes = runner.identity_probes()
    results = [runner.run(spec) for spec in select_runs("bronze")]
    passed, detail = bronze_verdict(results, probes)
    assert passed, detail
    records = [json.loads(ln) for ln in log_path.read_text(encoding="utf-8").splitlines()]
    assert len(records) >= sum(len(r.calls) for r in results)
