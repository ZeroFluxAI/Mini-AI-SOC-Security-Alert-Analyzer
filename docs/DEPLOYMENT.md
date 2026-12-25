# Local Deployment Guide

This guide describes a **single-node, single-site development deployment**. It is not a certification for production OT networks.

## 1. Install

From the repository root, use Python 3.11 or later:

```bash
python -m venv .venv
python -m pip install -e ".[dev,dashboard,agents]"
```

Activate the virtual environment using the command appropriate for your shell.

## 2. Configure API keys

Generate high-entropy keys outside the repository:

```bash
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

Configure static keys for at least an administrator and analyst, plus optional viewer accounts. The environment variable format is:

`MINISOC_API_TOKENS=KEY=role:subject,KEY=role:subject`

Supported roles are `admin`, `analyst`, `viewer` and `collector`. Use your operating-system secret store or a protected service environment to inject static keys. Do not commit keys or store them in source files. Static keys are loaded at API startup.

### Managed collector enrollment

Use an administrator key to create a managed collector. The API returns its high-entropy token once; store it in the collector host's protected secret store. Only the token digest is persisted.

```bash
curl -X POST http://127.0.0.1:8765/api/v1/collectors \
  -H "X-SOC-Token: $MINISOC_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"linux-edge-01","site":"plant-a"}'
```

Use the returned token as `MINISOC_API_TOKEN` for the forwarder. Collector credentials are restricted to telemetry ingestion and heartbeat; they cannot read events, assets, incidents or audit data. The authenticated heartbeat updates `last_seen_at`.

Rotate a collector token without changing its identity:

```bash
curl -X POST "http://127.0.0.1:8765/api/v1/collectors/COLLECTOR_UUID/rotate" \
  -H "X-SOC-Token: $MINISOC_ADMIN_TOKEN"
```

The new token is returned once and the previous token stops authenticating immediately. Revoke access with `DELETE /api/v1/collectors/COLLECTOR_UUID`. Enrollment, rotation and revocation are audit logged. Protect the admin key and the one-time returned collector secret.

## 3. Start the API

Bind to loopback for local operation:

```bash
uvicorn minisoc.api:app --host 127.0.0.1 --port 8765
```

The SQLite database defaults to `data/minisoc.db`. Set `MINISOC_DB_PATH` in the service environment to select an explicit path; protect that directory with operating-system permissions. The API reads this setting at startup.

## 4. Start the analyst console

In a second terminal, from `mini-ai-soc/`:

```bash
python -m streamlit run console.py --server.address 127.0.0.1
```

Enter the API URL and an analyst or viewer key. Viewer keys can read records but cannot submit changes. Analyst and admin keys can manage inventory, incidents and rules. Refresh is manual; this is not a live event stream.

## 5. Optional local AI analyst

Local AI is disabled by default. To enable it, install and run Ollama under the operator's control, pull or create the approved model locally, and keep the Ollama listener bound to loopback. Then set:

- `MINISOC_AI_ENABLED=1`
- `MINISOC_OLLAMA_URL=http://127.0.0.1:11434`
- `MINISOC_OLLAMA_MODEL=minisoc-ai`
- `MINISOC_OLLAMA_INCIDENT_MODEL=minisoc-ai`
- `MINISOC_OLLAMA_QUERY_MODEL=minisoc-ai`
- `MINISOC_AI_TIMEOUT_SECONDS=20`

An analyst can request an alert explanation, incident summary or evidence-scoped question. Requests are limited to selected normalized events and use the local model only; model output is advisory and does not change SOC state. The model weights are managed by Ollama and are not stored in this repository. See [local AI advisory safety](LOCAL-AI-ADVISORY.md) and [task-specific model workspaces](../local-models/README.md). Test offline/unavailable behavior and prompt-injection regressions on the intended local model before operational use.

## 6. Optional host forwarders

- Linux: set `MINISOC_API_URL` and `MINISOC_API_TOKEN`, then run `python agents/linux_journald_forwarder.py`.
- Windows: set the same environment variables and run `agents/windows_eventlog_forwarder.ps1` from a PowerShell session allowed to read the Security event log.
- OT one-shot export: `python agents/ot_sensor_forwarder.py --format zeek --input /path/to/conn.log` or `--format suricata --input /path/to/eve.json`.
- OT durable export: `python agents/ot_reliable_forwarder.py --format zeek --input /path/to/conn.log --spool /var/lib/minisoc/ot-spool.sqlite3`; use `--format suricata` for Suricata EVE JSONL.

Use a collector-role key with a unique subject for each host or sensor. Remote collector URLs must use HTTPS. The durable forwarder commits records to a local SQLite spool before sending and removes them only after accepted/duplicate acknowledgement. Re-run it after collector recovery to replay pending records. Protect the spool directory and monitor disk space. It is a local outbox, not a replicated queue or managed service.

## 7. Controlled OT validation

Run the repeatable software-lab harness:

```bash
python tools/ot_lab_harness.py --records 1000 --batch-size 100 --format both
```

It reports accepted/recovered/replayed counts, unexplained loss and in-process batch latency. The benchmark is useful for regression comparisons on the same host and software version; it is not a production capacity claim. Live sensor daemon output and physical PLC/SCADA integration must be validated in an approved isolated lab before operational deployment.

## 8. Backup and restore

Create a verified snapshot:

```bash
python -m minisoc.backup --database data/minisoc.db --output-dir backups
```

Restore to a new path without overwriting an existing database:

```bash
python -m minisoc.backup --restore-from backups/minisoc-<timestamp>.sqlite3 --database data/restored.db
```

The CLI checks SQLite integrity and the audit hash chain. Backups are not encrypted by the application; protect them with encrypted storage and restrictive permissions. Follow the [backup, encryption and restore runbook](BACKUP-RESTORE-RUNBOOK.md) for scheduling guidance, off-host encryption, restore drills and safe database-path cutover.

## 9. API request boundary

The API rejects HTTP request bodies larger than 8 MiB, including streamed/chunked requests. This is a defensive application-level ceiling, not a replacement for reverse-proxy request-size limits, connection limits or rate limiting. Remote access still requires HTTPS termination at a hardened reverse proxy and network restrictions.

## Optional systemd service template\n\nA loopback-only, least-privilege example unit and placeholder environment file are provided in `deploy/minisoc.service` and `deploy/minisoc.env.example`. Review the target host's systemd version and follow the [deployment operations runbook](DEPLOYMENT-OPERATIONS.md) before installing. The sample environment file contains no usable credential.\n\n## Deployment limitations

- SQLite is intended for one local process and one site, not clustered or multi-node operation.
- The API does not provide built-in TLS. Its optional in-process rate limiter is disabled by default and is not distributed across workers. Do not expose plain HTTP beyond loopback; use a properly configured HTTPS reverse proxy with request-size, connection and rate limits plus network controls for any approved remote deployment.
- Application-level encryption at rest, automated key rotation, retention enforcement, tenant isolation and replicated collector queues are not implemented.
- No active OT scanning, PLC writes, configuration changes or automated containment actions are provided.
- Validate forwarder permissions, data quality, alert thresholds, backup recovery and capacity in a controlled lab before connecting operational systems.
