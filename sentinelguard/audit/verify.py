"""CLI for verifying, inspecting, and SIEM-exporting SentinelGuard AI audit trails.

Examples:
    uv run --no-sync python -m sentinelguard.audit.verify verify audit.jsonl
    uv run --no-sync python -m sentinelguard.audit.verify view audit.jsonl --limit 25
    uv run --no-sync python -m sentinelguard.audit.verify export audit.jsonl --format ecs
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from sentinelguard.audit.hash_chain import verify_log_file


def _load_records(log_path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for line in log_path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            records.append(json.loads(line))
    return records


def to_ecs(record: dict[str, Any]) -> dict[str, Any]:
    """Convert an audit record into Elastic Common Schema (ECS) JSON."""
    decision = str(record.get("decision", "BLOCK"))
    outcome = "success" if decision in ("ALLOW", "MONITOR") or record.get("executed") else "failure"
    return {
        "@timestamp": record.get("ts"),
        "ecs": {"version": "8.11.0"},
        "event": {
            "kind": "event",
            "category": ["process", "iam"] if decision == "BLOCK" else ["process"],
            "type": ["denied"] if decision == "BLOCK" else ["allowed"],
            "action": record.get("tool"),
            "outcome": outcome,
            "reason": record.get("reason"),
            "risk_score": record.get("risk_score"),
            "sequence": record.get("seq"),
        },
        "user": {"name": record.get("agent")},
        "trace": {"id": record.get("run_id")},
        "rule": {
            "id": ",".join(record.get("policy_ids") or []),
            "version": record.get("policy_version"),
        },
        "sentinelguard": {
            "decision": decision,
            "action": record.get("action"),
            "resource": record.get("resource"),
            "classification": record.get("classification"),
            "signals": record.get("signals") or [],
            "trust_score": record.get("trust_score"),
            "remediation": record.get("remediation", ""),
            "hash": record.get("hash"),
            "prev_hash": record.get("prev_hash"),
        },
    }


def to_ocsf(record: dict[str, Any]) -> dict[str, Any]:
    """Convert an audit record into Open Cybersecurity Schema Framework (OCSF) API Activity JSON."""
    decision = str(record.get("decision", "BLOCK"))
    severity_id = {"ALLOW": 1, "MONITOR": 2, "STEP_UP": 3, "BLOCK": 4}.get(decision, 0)
    disposition_id = {"ALLOW": 1, "MONITOR": 15, "STEP_UP": 17, "BLOCK": 2}.get(decision, 0)
    return {
        "class_uid": 6003,
        "class_name": "API Activity",
        "category_uid": 6,
        "category_name": "Application Activity",
        "activity_id": 1,
        "time": record.get("ts"),
        "severity_id": severity_id,
        "disposition_id": disposition_id,
        "disposition": decision,
        "status": "Success" if record.get("executed") else "Failure",
        "status_detail": record.get("reason"),
        "actor": {"user": {"name": record.get("agent"), "uid": record.get("agent")}},
        "api": {
            "operation": record.get("tool"),
            "request": {"uid": record.get("run_id"), "data": record.get("args")},
        },
        "resources": [
            {
                "name": record.get("resource"),
                "type": record.get("action"),
                "labels": [record.get("classification")],
            }
        ],
        "risk_score": record.get("risk_score"),
        "enrichments": [
            {"name": "signals", "value": record.get("signals") or []},
            {"name": "policy_ids", "value": record.get("policy_ids") or []},
            {"name": "trust_score", "value": record.get("trust_score")},
            {"name": "hash", "value": record.get("hash")},
        ],
    }


def _cmd_verify(args: argparse.Namespace) -> int:
    result = verify_log_file(
        Path(args.log),
        hmac_key=args.hmac_key,
        check_head=not args.no_head,
        require_env_key=bool(args.require_env_key),
    )
    if args.json:
        print(
            json.dumps(
                {
                    "valid": result.valid,
                    "records_checked": result.records_checked,
                    "head_checked": result.head_checked,
                    "key_source": result.key_source,
                    "first_bad_line": result.first_bad_line,
                    "first_bad_seq": result.first_bad_seq,
                    "error": result.error,
                },
                indent=2,
            )
        )
    elif result.valid:
        head_note = "head anchor verified" if result.head_checked else "no .head sidecar"
        print(f"AUDIT VERIFY PASS: {result.records_checked} records intact ({head_note}, key={result.key_source})")
    else:
        loc = f"seq={result.first_bad_seq}, line={result.first_bad_line}: " if result.first_bad_line else ""
        print(f"AUDIT VERIFY FAIL: {loc}{result.error}", file=sys.stderr)
    return 0 if result.valid else 1


def _cmd_view(args: argparse.Namespace) -> int:
    records = _load_records(Path(args.log))
    if args.decision:
        records = [r for r in records if r.get("decision") == args.decision]
    if args.agent:
        records = [r for r in records if r.get("agent") == args.agent]
    if args.limit and args.limit > 0:
        records = records[-args.limit :]

    for rec in records:
        seq = rec.get("seq", "?")
        ts = str(rec.get("ts", ""))[:19]
        agent = rec.get("agent", "?")
        tool = rec.get("tool", "?")
        dec = rec.get("decision", "?")
        risk = rec.get("risk_score", "?")
        trust = rec.get("trust_score", "?")
        res = rec.get("resource", "?")
        reason = rec.get("reason", "")
        print(
            f"[{seq:>4}] {ts} | {dec:<7} | agent={agent:<10} | tool={tool:<22} | res={res} | risk={risk} trust={trust}"
        )
        print(f"       reason: {reason}")
        if rec.get("remediation"):
            print(f"       remediation: {rec['remediation']}")
    return 0


def _cmd_export(args: argparse.Namespace) -> int:
    records = _load_records(Path(args.log))
    converter = to_ecs if args.format == "ecs" else to_ocsf
    converted = [converter(r) for r in records]
    if args.array:
        text = json.dumps(converted, indent=2, ensure_ascii=False) + "\n"
    else:
        text = "\n".join(json.dumps(item, ensure_ascii=False) for item in converted) + ("\n" if converted else "")
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sentinelguard-audit", description="SentinelGuard AI audit trail CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_verify = sub.add_parser("verify", help="Verify cryptographic hash chain, HMAC, and anchored head")
    p_verify.add_argument("log", help="Path to audit JSONL file")
    p_verify.add_argument("--hmac-key", default=None, help="Explicit HMAC key (overrides SENTINELGUARD_AUDIT_HMAC_KEY)")
    p_verify.add_argument(
        "--require-env-key",
        action="store_true",
        help="Fail if SENTINELGUARD_AUDIT_HMAC_KEY (or --hmac-key) is not explicitly configured",
    )
    p_verify.add_argument("--no-head", action="store_true", help="Skip anchored <log>.head sidecar verification")
    p_verify.add_argument("--json", action="store_true", help="Emit JSON result")
    p_verify.set_defaults(func=_cmd_verify)

    p_view = sub.add_parser("view", help="Human-readable forensic timeline view")
    p_view.add_argument("log", help="Path to audit JSONL file")
    p_view.add_argument("--limit", type=int, default=0, help="Show only the last N matching records")
    p_view.add_argument("--decision", choices=("ALLOW", "MONITOR", "STEP_UP", "BLOCK"), default=None)
    p_view.add_argument("--agent", default=None)
    p_view.set_defaults(func=_cmd_view)

    p_export = sub.add_parser("export", help="Export audit log to SIEM JSON/NDJSON (ECS or OCSF)")
    p_export.add_argument("log", help="Path to audit JSONL file")
    p_export.add_argument("--format", choices=("ecs", "ocsf"), default="ecs")
    p_export.add_argument("--array", action="store_true", help="Emit JSON array instead of NDJSON")
    p_export.add_argument("--out", default=None, help="Output file path (default: stdout)")
    p_export.set_defaults(func=_cmd_export)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
