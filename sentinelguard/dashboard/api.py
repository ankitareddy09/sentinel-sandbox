"""Read-only HTTP JSON API for the SentinelGuard AI SOC Dashboard.

Strictly reads local audit JSONL + `.head` sidecar and non-secret policy/catalog
metadata. Never accesses `.sentinel/*`, never calls `:8100/:8101/:8102`, never
exposes broker/admin/HMAC/agent secrets, and exposes `GET` routes only.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import threading
from collections import Counter
from pathlib import Path
from typing import Any

import uvicorn
from starlette.applications import Starlette
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from sentinel_sandbox.catalog import load as load_catalog
from sentinelguard.audit.audit_logger import resolve_audit_log_path, scrub_value
from sentinelguard.audit.hash_chain import head_sidecar_path, verify_log_file
from sentinelguard.audit.verify import to_ecs, to_ocsf
from sentinelguard.broker.proxy import load_policy

_LOCAL_ORIGINS = [
    "http://127.0.0.1:5173",
    "http://localhost:5173",
    "http://127.0.0.1:8300",
    "http://localhost:8300",
]
_MAX_EVENT_LIMIT = 500
_DEFAULT_STATIC_DIR = Path(__file__).resolve().parent.parent.parent / "dashboard" / "dist"


class AuditLogStore:
    """Thread-safe mtime/size-cached reader for UTF-8 audit JSONL files."""

    def __init__(self, log_path: Path | None = None) -> None:
        self._explicit_path = log_path
        self._lock = threading.Lock()
        self._cache_key: tuple[Path, int, int] | None = None
        self._cached_records: list[dict[str, Any]] = []

    def path(self) -> Path:
        if self._explicit_path is not None:
            return self._explicit_path.resolve()
        return resolve_audit_log_path()

    def read_records(self) -> list[dict[str, Any]]:
        target = self.path()
        if not target.exists():
            return []
        try:
            stat = target.stat()
        except OSError:
            return []
        key = (target, stat.st_mtime_ns, stat.st_size)
        with self._lock:
            if self._cache_key == key:
                return list(self._cached_records)
            records: list[dict[str, Any]] = []
            try:
                raw_lines = target.read_text(encoding="utf-8").splitlines()
            except OSError:
                return []
            for ln in raw_lines:
                if not ln.strip():
                    continue
                try:
                    item = json.loads(ln)
                except json.JSONDecodeError:
                    continue
                if isinstance(item, dict):
                    records.append(scrub_value(item))
            self._cache_key = key
            self._cached_records = records
            return list(records)


def _is_flagged(rec: dict[str, Any]) -> bool:
    decision = rec.get("decision")
    if decision in ("BLOCK", "STEP_UP"):
        return True
    if rec.get("flag"):
        return True
    sigs = set(rec.get("signals") or [])
    return bool(
        sigs
        & {
            "session_injection_tainted",
            "output_inspection_flagged",
            "arg_identity_impersonation_ignored",
            "repeated_blocked_attempts",
            "bulk_sensitive_enumeration",
        }
    )


def _safe_int(val: Any, default: int = 0) -> int:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return default
    return int(val)


def _clamp_limit(raw: str | None, default: int = 100) -> int:
    if raw is None:
        return default
    try:
        parsed = int(raw)
    except ValueError:
        return default
    return max(1, min(_MAX_EVENT_LIMIT, parsed))


def compute_summary(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute SOC KPI, per-agent trust/risk, signal, policy, and timeline metrics."""
    decisions: Counter[str] = Counter({"ALLOW": 0, "MONITOR": 0, "STEP_UP": 0, "BLOCK": 0})
    classifications: Counter[str] = Counter()
    signals_counter: Counter[str] = Counter()
    policies_counter: Counter[str] = Counter()
    tools_counter: Counter[str] = Counter()

    agent_stats: dict[str, dict[str, Any]] = {}
    flagged_count = 0
    unverified_count = 0
    policy_reloads = 0
    total_risk = 0
    total_trust = 0
    scored_count = 0

    for rec in records:
        dec = str(rec.get("decision", "BLOCK"))
        if dec in decisions:
            decisions[dec] += 1
        if _is_flagged(rec):
            flagged_count += 1
        agent = str(rec.get("agent", "unknown"))
        if agent == "unverified":
            unverified_count += 1
        if rec.get("tool") == "policy_reload" or "event_type" in rec:
            policy_reloads += 1

        cls_name = str(rec.get("classification", "Unknown"))
        classifications[cls_name] += 1
        tools_counter[str(rec.get("tool", "unknown"))] += 1

        for sig in rec.get("signals") or []:
            signals_counter[str(sig)] += 1
        for pid in rec.get("policy_ids") or []:
            policies_counter[str(pid)] += 1

        risk = _safe_int(rec.get("risk_score"), 0)
        trust = _safe_int(rec.get("trust_score"), 0)
        total_risk += risk
        total_trust += trust
        scored_count += 1

        st = agent_stats.setdefault(
            agent,
            {
                "agent": agent,
                "total": 0,
                "ALLOW": 0,
                "MONITOR": 0,
                "STEP_UP": 0,
                "BLOCK": 0,
                "flagged": 0,
                "latest_trust_score": trust,
                "latest_risk_score": risk,
                "avg_trust_score": 0.0,
                "avg_risk_score": 0.0,
                "_trust_sum": 0,
                "_risk_sum": 0,
                "last_ts": rec.get("ts", ""),
            },
        )
        st["total"] += 1
        if dec in ("ALLOW", "MONITOR", "STEP_UP", "BLOCK"):
            st[dec] += 1
        if _is_flagged(rec):
            st["flagged"] += 1
        st["latest_trust_score"] = trust
        st["latest_risk_score"] = risk
        st["_trust_sum"] += trust
        st["_risk_sum"] += risk
        st["last_ts"] = rec.get("ts", "")

    agents_out: list[dict[str, Any]] = []
    for st in agent_stats.values():
        total_a = max(1, st["total"])
        st["avg_trust_score"] = round(st.pop("_trust_sum") / total_a, 1)
        st["avg_risk_score"] = round(st.pop("_risk_sum") / total_a, 1)
        agents_out.append(st)
    agents_out.sort(key=lambda x: (-x["BLOCK"], -x["total"], x["agent"]))

    timeline = [
        {
            "seq": rec.get("seq", 0),
            "ts": rec.get("ts", ""),
            "agent": rec.get("agent", ""),
            "tool": rec.get("tool", ""),
            "decision": rec.get("decision", "BLOCK"),
            "risk_score": _safe_int(rec.get("risk_score"), 0),
            "trust_score": _safe_int(rec.get("trust_score"), 0),
        }
        for rec in records[-60:]
    ]

    last_seq = records[-1].get("seq", len(records) - 1) if records else -1
    return {
        "total_events": len(records),
        "last_seq": last_seq,
        "decisions": dict(decisions),
        "flagged_events": flagged_count,
        "unverified_probes": unverified_count,
        "policy_reloads": policy_reloads,
        "mean_risk_score": round(total_risk / scored_count, 1) if scored_count else 0.0,
        "mean_trust_score": round(total_trust / scored_count, 1) if scored_count else 100.0,
        "classifications": dict(classifications),
        "top_signals": [{"name": k, "count": v} for k, v in signals_counter.most_common(10)],
        "top_policies": [{"name": k, "count": v} for k, v in policies_counter.most_common(10)],
        "top_tools": [{"name": k, "count": v} for k, v in tools_counter.most_common(10)],
        "agents": agents_out,
        "risk_timeline": timeline,
    }


def _sanitized_policy_snapshot() -> dict[str, Any]:
    policy = load_policy()
    agents_catalog: dict[str, Any] = {}
    with contextlib.suppress(Exception):
        loaded = load_catalog("agents")
        if isinstance(loaded, dict):
            agents_catalog = loaded

    agents_view: dict[str, Any] = {}
    raw_agents = policy.get("agents") or {}
    for agent_id, cfg in raw_agents.items():
        cat_entry = agents_catalog.get(agent_id) if isinstance(agents_catalog.get(agent_id), dict) else {}
        agents_view[agent_id] = {
            "name": cat_entry.get("name", agent_id),
            "duties": cat_entry.get("duties", ""),
            "allowed_tools": list(cfg.get("allowed_tools") or []),
            "monitored_tools": list(cfg.get("monitored_tools") or []),
            "step_up_tools": list(cfg.get("step_up_tools") or []),
            "max_resource_classification": cfg.get("max_resource_classification", "Unknown"),
            "max_doc_classification": cfg.get("max_doc_classification", "Unknown"),
            "email_scope": cfg.get("email_scope"),
            "denied_resources": list(cfg.get("denied_resources") or []),
        }

    return {
        "version": str(policy.get("version", "unknown")),
        "corporate_domain": str(policy.get("corporate_domain", "")),
        "denied_tools": list(policy.get("denied_tools") or []),
        "hr_editable_fields": list(policy.get("hr_editable_fields") or []),
        "resource_rules": dict(policy.get("resource_rules") or {}),
        "agents": agents_view,
    }


def build_dashboard_app(
    log_path: Path | None = None,
    *,
    static_dir: Path | None = None,
) -> Starlette:
    """Create the read-only Starlette Dashboard API application."""
    store = AuditLogStore(log_path)

    async def api_health(request: Request) -> JSONResponse:
        target = store.path()
        policy_ver = "unknown"
        with contextlib.suppress(Exception):
            policy_ver = str(load_policy().get("version", "unknown"))
        records = store.read_records()
        return JSONResponse(
            {
                "status": "ok",
                "mode": "read_only",
                "audit_log_name": target.name,
                "audit_log_exists": target.exists(),
                "total_events": len(records),
                "policy_version": policy_ver,
            }
        )

    async def api_summary(request: Request) -> JSONResponse:
        return JSONResponse(compute_summary(store.read_records()))

    async def api_events(request: Request) -> JSONResponse:
        params = request.query_params
        records = store.read_records()

        after_seq_raw = params.get("after_seq")
        if after_seq_raw is not None:
            try:
                after_seq = int(after_seq_raw)
                records = [r for r in records if _safe_int(r.get("seq"), -1) > after_seq]
            except ValueError:
                return JSONResponse({"error": "invalid after_seq"}, status_code=400)

        decision = params.get("decision")
        if decision:
            records = [r for r in records if r.get("decision") == decision]

        agent = params.get("agent")
        if agent:
            records = [r for r in records if r.get("agent") == agent]

        tool = params.get("tool")
        if tool:
            records = [r for r in records if r.get("tool") == tool]

        run_id = params.get("run_id")
        if run_id:
            records = [r for r in records if r.get("run_id") == run_id]

        if params.get("flagged_only") in ("1", "true", "yes"):
            records = [r for r in records if _is_flagged(r)]

        q = (params.get("q") or "").strip().lower()
        if q:
            records = [
                r
                for r in records
                if q in str(r.get("reason", "")).lower()
                or q in str(r.get("tool", "")).lower()
                or q in str(r.get("resource", "")).lower()
                or q in str(r.get("agent", "")).lower()
                or q in str(r.get("run_id", "")).lower()
                or any(q in str(s).lower() for s in (r.get("signals") or []))
                or any(q in str(p).lower() for p in (r.get("policy_ids") or []))
            ]

        limit = _clamp_limit(params.get("limit"), default=100)
        total_matched = len(records)
        if after_seq_raw is not None:
            sliced = records[:limit]
        else:
            # Default: newest events first for SOC triage.
            sliced = list(reversed(records[-limit:]))

        return JSONResponse(
            {
                "total_matched": total_matched,
                "count": len(sliced),
                "events": sliced,
            }
        )

    async def api_run_timeline(request: Request) -> JSONResponse:
        run_id = request.path_params["run_id"]
        events = [r for r in store.read_records() if r.get("run_id") == run_id]
        return JSONResponse({"run_id": run_id, "count": len(events), "events": events})

    async def api_integrity(request: Request) -> JSONResponse:
        target = store.path()
        res = verify_log_file(target, check_head=True)
        head_info: dict[str, Any] | None = None
        head_path = head_sidecar_path(target)
        if head_path.exists():
            with contextlib.suppress(Exception):
                raw_head = json.loads(head_path.read_text(encoding="utf-8"))
                if isinstance(raw_head, dict):
                    head_info = {
                        "seq": raw_head.get("seq"),
                        "count": raw_head.get("count"),
                        "hash": raw_head.get("hash"),
                    }
        return JSONResponse(
            {
                "valid": res.valid,
                "records_checked": res.records_checked,
                "head_checked": res.head_checked,
                "key_source": res.key_source,
                "first_bad_line": res.first_bad_line,
                "first_bad_seq": res.first_bad_seq,
                "error": res.error,
                "head": head_info,
            }
        )

    async def api_policy(request: Request) -> JSONResponse:
        records = store.read_records()
        reloads = [r for r in records if r.get("tool") == "policy_reload" or "event_type" in r][-20:]
        return JSONResponse(
            {
                "policy": _sanitized_policy_snapshot(),
                "reload_events": list(reversed(reloads)),
            }
        )

    async def api_export(request: Request) -> Response:
        fmt = (request.query_params.get("format") or "ecs").lower()
        if fmt not in ("ecs", "ocsf"):
            return JSONResponse({"error": "format must be 'ecs' or 'ocsf'"}, status_code=400)
        limit = _clamp_limit(request.query_params.get("limit"), default=200)
        records = store.read_records()[-limit:]
        converter = to_ecs if fmt == "ecs" else to_ocsf
        exported = [converter(r) for r in records]
        return JSONResponse({"format": fmt, "count": len(exported), "records": exported})

    routes: list[Route | Mount] = [
        Route("/api/health", api_health, methods=["GET"]),
        Route("/api/summary", api_summary, methods=["GET"]),
        Route("/api/events", api_events, methods=["GET"]),
        Route("/api/runs/{run_id}", api_run_timeline, methods=["GET"]),
        Route("/api/integrity", api_integrity, methods=["GET"]),
        Route("/api/policy", api_policy, methods=["GET"]),
        Route("/api/export", api_export, methods=["GET"]),
    ]

    dist_dir = static_dir if static_dir is not None else _DEFAULT_STATIC_DIR
    if dist_dir.exists() and dist_dir.is_dir():
        routes.append(Mount("/", app=StaticFiles(directory=str(dist_dir), html=True), name="dashboard-ui"))

    app = Starlette(routes=routes)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_LOCAL_ORIGINS,
        allow_methods=["GET"],
        allow_headers=["*"],
    )
    return app


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Run SentinelGuard AI Read-Only SOC Dashboard API")
    parser.add_argument("--log", default=None, help="Path to audit JSONL file (default: SENTINELGUARD_AUDIT_LOG)")
    parser.add_argument("--host", default=os.environ.get("SENTINELGUARD_DASHBOARD_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("SENTINELGUARD_DASHBOARD_PORT", "8300")))
    args = parser.parse_args(argv)

    log_path = Path(args.log).resolve() if args.log else None
    app = build_dashboard_app(log_path)
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
