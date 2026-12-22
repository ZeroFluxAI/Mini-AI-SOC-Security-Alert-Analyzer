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

Configure separate keys for admin, analyst, viewer and each collector. For rotation, add a newly generated key with the same role and subject, restart the API, move the client/collector to the new key, then remove the old key and restart again. This permits a short overlap without changing audit identity. The environment variable format is:

`MINISOC_API_TOKENS=KEY=role:subject,KEY=role:subject`

Supported roles are `admin`, `analyst`, `viewer` and `collector`. Use your operating-system secret store or a protected service environment to inject the values. Do not commit keys or store them in source files. Restart the API after changing keys; the current implementation loads keys at startup.

## 3. Start the API

Bind to loopback for local operation:

```bash
uvicorn minisoc.api:app --host 127.0.0.1 --port 8765
```

The SQLite database is created at `data/minisoc.db`. Protect that directory with operating-system permissions.

## 4. Start the analyst console

In a second terminal, from `mini-ai-soc/`:

```bash
python -m streamlit run console.py --server.address 127.0.0.1
```

Enter the API URL and an analyst or viewer key. Viewer keys can read records but cannot submit changes. Analyst and admin keys can manage inventory, incidents and rules. Refresh is manual; this is not a live event stream.

## 5. Optional host forwarders

- Linux: set `MINISOC_API_URL` and `MINISOC_API_TOKEN`, then run `python agents/linux_journald_forwarder.py`.
- Windows: set the same environment variables and run `agents/windows_eventlog_forwarder.ps1` from a PowerShell session allowed to read the Security event log.

Use a collector-role key with a unique subject for each host. Remote collector URLs must use HTTPS. The sample scripts are one-shot forwarders; scheduling, managed service installation, heartbeats and durable retry queues are not included. The Windows script has not been lab-executed in this code-only phase.

## 6. Backup and restore

Create a verified snapshot:

```bash
python -m minisoc.backup --database data/minisoc.db --output-dir backups
```

Restore to a new path without overwriting an existing database:

```bash
python -m minisoc.backup --restore-from backups/minisoc-<timestamp>.sqlite3 --database data/restored.db
```

The CLI checks SQLite integrity and the audit hash chain. Backups are not encrypted by the application; protect them with encrypted storage and restrictive permissions. Schedule backups and test restores using your operating-system tools.

## Deployment limitations

- SQLite is intended for one local process and one site, not clustered or multi-node operation.
- The API does not provide built-in TLS. Do not expose plain HTTP beyond loopback; use a properly configured HTTPS reverse proxy and network controls for any approved remote deployment.
- Application-level encryption at rest, automated key rotation, retention enforcement, tenant isolation and durable collector queues are not implemented.
- No active OT scanning, PLC writes, configuration changes or automated containment actions are provided.
- Validate forwarder permissions, data quality, alert thresholds, backup recovery and capacity in a controlled lab before connecting operational systems.
