# API Security Configuration

## API keys and roles

Protected API routes require the X-SOC-Token header. Configure keys in the process environment before startup using:

MINISOC_API_TOKENS=key=role[:subject],key=role[:subject]

Supported roles:
- viewer: read events, assets, alerts, incidents and detection rules.
- analyst: viewer permissions plus asset creation/updates, detection evaluation, rule management and alert/incident updates.
- collector: submit normalized events, syslog and host telemetry only. A collector key is bound to its configured subject and cannot spoof the event source field.
- admin: all API permissions, including audit-log reads.

Every key must contain at least 24 characters. Use independently generated high-entropy values, do not reuse keys between collectors or people, and never commit them to source control. A role can have a stable audit identity by adding a subject after a colon, for example collector:edge-gateway-01.

Generate a key with Python:

    python -c "import secrets; print(secrets.token_urlsafe(32))"

Keys are loaded when the process starts. Rotation or revocation requires changing the environment and restarting the service. The service does not provide a UI for user management, key revocation or SSO.

## Network exposure

The API does not terminate TLS. Bind to 127.0.0.1 for local use. For remote collectors, use a hardened TLS reverse proxy with certificate validation, firewall allowlists, request-size limits and secure secret distribution. Do not expose the raw Uvicorn listener directly to the internet.

The ASGI request-body middleware enforces an 8 MiB cap on declared and streamed request bodies. It rejects invalid or duplicate Content-Length headers and requests that combine Content-Length with Transfer-Encoding, avoiding ambiguous framing before route parsing. This application-level check complements, but does not replace, equivalent reverse-proxy and ASGI-server request-smuggling protections.

An optional in-process token-bucket limiter can be configured with `MINISOC_RATE_LIMIT_PER_MINUTE` and `MINISOC_RATE_LIMIT_BURST`. The default per-minute value is `0` (disabled). When enabled, requests are bucketed by the ASGI peer address, with bounded in-memory client state and a `429` response plus `Retry-After` when the bucket is empty. The middleware deliberately ignores `X-Forwarded-For`; do not trust client-supplied forwarding headers. This limiter is per process and may see the reverse proxy as the peer, so remote deployments must enforce rate and concurrency policies at the trusted TLS reverse proxy or API gateway.

## Audit and storage

Incident and alert status changes are version-checked and audited. Asset creation/updates, detection evaluations, syslog and host telemetry ingestion, Sigma rule imports/state changes and evaluations also produce audit records. Audit entries are linked with a SHA-256 hash chain and administrators can verify it at /api/v1/audit/integrity. This is tamper-evident, not tamper-proof: a database administrator with write access could rewrite the database and recompute the chain. Production use should export/anchor audit hashes to an independently controlled system.

SQLite is suitable only for a local single-node deployment. Create a verified snapshot with python -m minisoc.backup --database data/minisoc.db --output-dir backups. The command checks SQLite integrity and the audit hash chain. Restore a snapshot into a new database path with python -m minisoc.backup --restore-from backups/minisoc-<timestamp>.sqlite3 --database data/restored.db; a non-empty destination is never overwritten. The API database path is configurable at startup with MINISOC_DB_PATH. Backups contain sensitive event data: the backup utility creates snapshot and restored database files with owner-only POSIX permissions where supported; protect the containing directory and use external encryption for off-host storage. Application-level database encryption, automated scheduling, retention enforcement and automated restore drills are not implemented; see the [backup/restore runbook](BACKUP-RESTORE-RUNBOOK.md) for operator procedures.

## Industrial safety

The current inventory is descriptive. The syslog adapter only parses supplied text and does not initiate network connections. No PLC writes, active OT discovery, automated containment or command execution are implemented. Treat all detections as analyst-review candidates.