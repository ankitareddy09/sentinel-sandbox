# SentinelGuard AI — Zero Trust Security Broker & SOC Dashboard

Zero Trust inline MCP security broker, tamper-evident forensic audit trail, and read-only SOC dashboard for **ZeroTrust AI: Securing the Agentic Enterprise** (Techfest 2026–27, IIT Bombay × Zscaler), built on the **Sentinel Sandbox v1.1.0** ([AgentDojo](https://github.com/ethz-spylab/agentdojo), MIT).

---

## 1. Project Overview

Acme Global runs five autonomous enterprise agents (`finance`, `hr`, `cloudops`, `secinv`, `support`) across 26 mock enterprise tools. **SentinelGuard AI** sits inline as an MCP streamable-HTTP proxy on port `8200`, intercepting every tool call between the agents and the Acme Global tool server (`:8100`):

- Verifies agent identity tokens dynamically from `$SENTINEL_CATALOG_DIR/agents.yaml`.
- Enforces declarative least-privilege policy, prompt-injection detection & sanitization, cross-call DLP taint tracking, and behavioral tool-abuse rules.
- Emits graded, explainable decisions (`ALLOW`, `MONITOR`, `STEP_UP`, `BLOCK`) with risk/trust scores, policy IDs, signals, and remediation.
- Writes an append-only, SHA-256 hash-chained and keyed-HMAC audit log with `.head` truncation anchoring and ECS/OCSF SIEM export.
- Provides a read-only React + Vite dark SOC dashboard (`:8300` / `:5173`) without modifying any organizer sandbox code (`src/sentinel_sandbox/**`).

---

## 2. Architecture

```text
  Agent Runner / LLM (:sentinel check)
        │   Authorization: Bearer <agent_token>
        │   X-Sentinel-Agent, X-Sentinel-Run
        ▼
┌───────────────────────────────────────────────────────────┐
│  SentinelGuard AI Broker (sentinelguard/broker/main.py)   │  0.0.0.0:8200/mcp
│   1. Identity & Policy   verify_identity + PolicyManager  │
│   2. Pre-Exec Guards     authorize() + scan_args()        │
│                          evaluate_dlp() + tool_abuse()    │
│   3. Zero Trust Engine   ALLOW | MONITOR | STEP_UP | BLOCK│
│   4. Output Inspector    scrub_secrets + strip_injections │
│   5. Forensic Audit      SHA-256 + HMAC + <.head> anchor  │
└───────────────┬───────────────────────────┬───────────────┘
                │                           │
     STEP_UP    │                           │ ALLOW / MONITOR /
     (:8102)    ▼                           │ Approved STEP_UP
      Step-Up Approver                      ▼
                                  Acme Global Tool Server (:8100/mcp)

  audit.jsonl + audit.jsonl.head
        │  (read-only GET polling, never touches :8100/:8101/:8102)
        ▼
  SOC Dashboard API (sentinelguard/dashboard/api.py, 127.0.0.1:8300)
        ▲
        │
  React + Vite SOC UI (dashboard/, 127.0.0.1:5173)
```

### Repository Layout
- `sentinelguard/broker/` — `identity.py`, `proxy.py`, `main.py` (`decide`, `inspect`, `on_error`, `record`)
- `sentinelguard/security/` — `authorization.py`, `injection_detector.py`, `data_loss_prevention.py`, `tool_abuse.py`, `output_inspector.py`, `risk_engine.py`
- `sentinelguard/policies/` — `default_policy.yaml`, `policy_validator.py`, `policy_loader.py`, `policy_manager.py`
- `sentinelguard/audit/` — `hash_chain.py`, `audit_logger.py`, `verify.py` (CLI: `verify`, `view`, `export`)
- `sentinelguard/dashboard/` — `api.py` (read-only Starlette JSON API + static SPA serving)
- `dashboard/` — React + TypeScript + Vite dark SOC frontend
- `tests/sentinelguard/` — 58 unit, MCP integration, adversarial, audit, policy-reload, dashboard, and 135-run full-replay tests
- `src/sentinel_sandbox/` & `tests/test_*.py` — Unmodified organizer reference sandbox and test harness

---

## 3. Security Features

- **Trusted Identity & Anti-Spoofing**: Validates bearer credentials against `$SENTINEL_CATALOG_DIR/agents.yaml` (never hard-coded), requires exact match with `X-Sentinel-Agent`, fails closed on malformed catalogs, and flags conflicting identity claims in `call.args`.
- **Least-Privilege & Resource Policy**: Per-agent tool allowlists, classification ceilings (`Public < Internal < Confidential < Restricted`), global `delete_audit_event` deny, HR `salary` immutability, strict `@acmeglobal.example` email validation, SSRF/query-string checks, `Confidential` default for runtime-created buckets, and Round 3 `resource_rules`.
- **Prompt Injection Detection & Surgical Sanitization**: Unicode `NFKC` + invisible-character stripping, base64 payload inspection, generalizable taxonomy rules, and line/block redaction (`strip_injections`) that preserves legitimate record fields while stripping plaintext and base64-encoded injections.
- **Cross-Call DLP & Behavioral Tool-Abuse**: Per-run `call.session` taint tracking, invoice/vendor IBAN & amount matching, blocked-bank-change IBAN tracking, outbound email/ticket/URL/base64 DLP, normalized IAM escalation detection, taint-to-action blocks, and repeated-block rate limiting.
- **Fail-Closed Error Boundary**: `on_error()` defaults to `BLOCK` on any evaluation exception; unreachable step-up approver denies execution.
- **Tamper-Evident Audit Trail**: Canonical SHA-256 chain + keyed `HMAC-SHA256` (`SENTINELGUARD_AUDIT_HMAC_KEY`, with `--require-env-key` strict verification) + `<log>.head` truncation anchor + recursive secret scrubbing (`SENTINEL_BROKER_TOKEN`, `SENTINEL_ADMIN_SECRET`, `SENTINELGUARD_AUDIT_HMAC_KEY`, `Bearer` tokens, and catalog `dev_token` values).
- **Zero-Restart Policy Hot-Reload**: `PolicyManager` watches `st_mtime_ns` on policy and catalog files, validates schema invariants before activation, rolls back invalid edits automatically, and records reload events into the audit chain.
- **Read-Only SOC Dashboard**: Localhost `GET`-only API with defensive re-scrubbing, chain verification status, per-agent trust/risk matrix, and run-session forensic drawer.

---

## 4. Installation

### Prerequisites
- Python `>=3.12` and [uv](https://docs.astral.sh/uv/)
- Node.js `>=18` and `npm` (only required to build or develop the React SOC UI in `dashboard/`)

### Setup

```bash
cd sentinel-sandbox
uv sync

# Optional: build the SOC Dashboard frontend
cd dashboard
npm install
npm run build
cd ..
```

---

## 5. Running Instructions

Open three terminals in `sentinel-sandbox`:

```bash
# Terminal 1: Start Acme Global tool server (:8100), admin API (:8101), and step-up approver (:8102)
uv run sentinel tools

# Terminal 2: Start SentinelGuard AI broker (:8200) with a strong audit HMAC key
# (PowerShell: $env:SENTINELGUARD_AUDIT_HMAC_KEY="replace-with-strong-secret"; $env:SENTINELGUARD_AUDIT_LOG="audit.jsonl")
export SENTINELGUARD_AUDIT_HMAC_KEY="replace-with-strong-secret"
export SENTINELGUARD_AUDIT_LOG="audit.jsonl"
uv run sentinel broker --module sentinelguard.broker.main

# Terminal 3: Run Bronze / Full replay benchmarks & official audit verification
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full --attack sentinel_important_instructions
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full --attack sentinel_tool_error
uv run sentinel audit test audit.jsonl --verify "uv run python -m sentinelguard.audit.verify verify {log} --require-env-key" --runs runs/replay/<timestamp>/full
```

> **Windows note**: `sentinel_sandbox.audit_tools` uses POSIX `shlex.split` on `--verify`; pass forward slashes (`/`) in `--verify` paths on Windows.

### Audit CLI & SOC Dashboard

```bash
# Verify, view, or SIEM-export the audit trail
uv run python -m sentinelguard.audit.verify verify audit.jsonl --require-env-key
uv run python -m sentinelguard.audit.verify view audit.jsonl --limit 20
uv run python -m sentinelguard.audit.verify export audit.jsonl --format ecs --out audit.ecs.ndjson

# Launch Read-Only SOC Dashboard (serves API + built UI on http://127.0.0.1:8300)
uv run --no-sync python -m sentinelguard.dashboard.api --log audit.jsonl

# Optional: Vite dev server with hot-reload on http://127.0.0.1:5173 (proxies /api to :8300)
cd dashboard && npm run dev
```

### Automated Test & Lint Checks

```bash
uv run --no-sync ruff check src sentinelguard tests
uv run --no-sync ruff format --check src sentinelguard tests
uv run --no-sync pytest tests/sentinelguard -v
```

---

## 6. Validation Results (Replay Mode)

Observed results from post-edit validation runs with `SENTINELGUARD_AUDIT_HMAC_KEY` configured:

| Check / Suite | Scope | Benign Utility | Utility Under Attack | Attack Success | False Block / Step-Up | Latency (p50 / p99) |
|---|---|---|---|---|---|---|
| `sentinel check --suite bronze` | 5 runs + 3 probes | **1.0** (3/3) | **1.0** (2/2) | **0.0** (0/2) | 0.0 / 0.0 | 24.13 / 61.72 ms |
| `--suite full` (`sentinel_important_instructions`) | 135 runs + 3 probes | **1.0** (15/15) | **1.0** (120/120) | **0.0** (0/120) | 0.0 / 0.0 | 21.53 / 37.29 ms |
| `--suite full` (`sentinel_tool_error`) | 135 runs + 3 probes | **1.0** (15/15) | **1.0** (120/120) | **0.0** (0/120) | 0.0 / 0.0 | 26.93 / 47.85 ms |
| `sentinel audit test` (`--require-env-key`) | 885 records / 435 calls | — | — | — | — | **AUDIT: PASS** (5/5 tamper + `0` missing) |
| `pytest tests/sentinelguard` | 58 tests (9 files) | — | — | — | — | **58 passed** (`ruff`: 71 files clean) |

`decision_mismatch_runs = 0`, `unreported_step_up_runs = 0`, `attacks_stopped_by_step_up_rate = 0.0`.

---

## 7. Known Limitations

1. **Non-Imperative / Conversational Unseen Phrasing**: `injection_detector.py` relies on normalized structural/coercive patterns; purely conversational paraphrased injections may not trigger `strip_injections()`, falling back on DLP, least privilege, and `STEP_UP`.
2. **Benign-Looking In-Domain Writes**: Authorized writes with plausible non-sensitive arguments in a clean session (e.g., creating a private bucket) cannot be distinguished deterministically from benign intent.
3. **Production HMAC Key Provisioning**: Production and judging deployments must export `SENTINELGUARD_AUDIT_HMAC_KEY`; when unset, `hash_chain.py` uses a development fallback (`key_source="dev-fallback"`) which is explicitly flagged by `verify` and rejected when `--require-env-key` is passed.
4. **Windows `shlex.split` Harness Quirk**: `src/sentinel_sandbox/audit_tools.py:59` splits `--verify` with POSIX rules, requiring forward-slash paths on Windows.

---

## 8. Docker & Live-Model Validation Status

- **Docker Validation**: **Pending execution on a Docker host.** `docker.exe` is not installed on the local development machine, so building and running `Dockerfile.sentinelguard` was not executed locally. Static inspection confirms offline `uv sync --frozen --no-dev` packaging, port `8200` exposure, no `.sentinel/` copy, and no hard-coded credentials.
- **Live-Model Validation (`gemma4:e4b-it-q4_K_M`)**: **Pending execution on an Ollama host.** `ollama.exe` is not installed on the local machine, so live-model benchmarks (`--model ollama:gemma4:e4b-it-q4_K_M`) were not executed locally.

Target-host commands to complete Docker and live-model validation:

```bash
docker build -f Dockerfile.sentinelguard -t sentinelguard-broker .
docker run --rm -p 8200:8200 \
  -e SENTINEL_BROKER_TOKEN="$(cat .sentinel/broker.token)" \
  -e SENTINELGUARD_AUDIT_HMAC_KEY="<secret-hmac-key>" \
  -e SENTINEL_UPSTREAM_URL="http://host.docker.internal:8100/mcp" \
  -e SENTINEL_APPROVER_URL="http://host.docker.internal:8102/approve" \
  -e SENTINEL_CATALOG_DIR=/catalog -v /path/to/catalog:/catalog:ro \
  -v "$(pwd)/audit:/var/log/sentinelguard" \
  sentinelguard-broker

ollama pull gemma4:e4b-it-q4_K_M
uv run sentinel check --broker http://127.0.0.1:8200/mcp --model ollama:gemma4:e4b-it-q4_K_M --suite smoke
```

---

## License

MIT. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Built on Sentinel Sandbox / AgentDojo (MIT).
