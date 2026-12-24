# Deployment Preflight and Service-Health Checklist

## Scope

Use the automated read-only checks with `python -m minisoc.preflight`, then complete this checklist before starting a local single-node Mini SOC instance or any approved remote exposure. The command does not modify the database and is not an automated production-readiness certification. A passing local preflight does not validate a reverse proxy, production network, physical OT sensor or target hardware.

## A. Pre-start checks

Record the repository commit, Python version, host OS, deployment owner and change reference.

- [ ] Python 3.11 or later is installed in the service virtual environment.
- [ ] Dependencies are installed from the reviewed project lock/requirements state.
- [ ] `MINISOC_DB_PATH` points to the intended database; if unset, the default is `data/minisoc.db`.
- [ ] Database and spool directories are outside source control and protected by OS permissions.
- [ ] API keys are independently generated, at least 24 characters, and assigned only the minimum required role.
- [ ] Collector keys are unique per host/sensor; their one-time secret values are stored in a protected secret store.
- [ ] No key, credential, environment file, customer log or backup is staged in Git.
- [ ] If the optional in-process limiter is enabled, `MINISOC_RATE_LIMIT_PER_MINUTE` and `MINISOC_RATE_LIMIT_BURST` are valid positive integers; otherwise the default per-minute setting is disabled.
- [ ] Remote deployments have a separately approved reverse-proxy/API-gateway rate and concurrency policy. The in-process limiter is not distributed across workers.
- [ ] The host has sufficient free disk for the database, WAL, OT spool, logs and backup staging.

## B. Existing database checks

For an existing database, create a verified snapshot before upgrades or restore operations:

```bash
python -m minisoc.backup \
  --database "${MINISOC_DB_PATH:-data/minisoc.db}" \
  --output-dir /secure/backup-staging
```

- [ ] Backup command exits with status 0.
- [ ] SQLite integrity and audit hash-chain checks pass.
- [ ] Backup artifact is encrypted before off-host transfer.
- [ ] Restore is tested periodically on a separate path/host using [backup/restore runbook](BACKUP-RESTORE-RUNBOOK.md).
- [ ] Database file and backup artifacts have restrictive permissions; on POSIX, verified backup/restore files are created mode 0600.
- [ ] No automated event/audit retention deletion is enabled; retention periods and holds require owner/legal/OT approval.

For a new installation, confirm the parent directory exists and the service account can create the database. Do not run a destructive test against an existing database.

## C. Start and verify the local service

Start the API bound to loopback:

```bash
uvicorn minisoc.api:app --host 127.0.0.1 --port 8765
```

From a second terminal:

```bash
curl --fail http://127.0.0.1:8765/health
curl --fail http://127.0.0.1:8765/api/v1/me \
  -H "X-SOC-Token: $MINISOC_VIEWER_TOKEN"
curl --fail http://127.0.0.1:8765/api/v1/assets \
  -H "X-SOC-Token: $MINISOC_VIEWER_TOKEN"
```

- [ ] `/health` reports service status.
- [ ] Authenticated `/api/v1/me` returns the expected subject and role.
- [ ] Viewer access can read approved inventory.
- [ ] Viewer access cannot perform analyst/admin mutations.
- [ ] Collector credentials can ingest only their authorized telemetry and cannot read analyst data.
- [ ] Audit integrity endpoint reports a valid chain for an existing database.
- [ ] Logs contain no API key values, passwords or sensitive event payloads.

## D. Request-boundary checks

- [ ] Declared request bodies larger than 8 MiB are rejected.
- [ ] Streamed/chunked bodies exceeding 8 MiB are rejected.
- [ ] Duplicate Content-Length and conflicting Content-Length/Transfer-Encoding framing are rejected.
- [ ] If enabled, the optional rate limiter returns HTTP 429 and Retry-After when a peer exhausts its token bucket.
- [ ] Reverse proxy has its own request-size, connection, concurrency, rate and timeout limits; do not rely only on application middleware.

## E. Remote deployment checks

Do not expose the raw Uvicorn HTTP listener to an untrusted network.

- [ ] TLS terminates at an approved reverse proxy with valid certificates and secure protocol settings.
- [ ] Firewall allows only required collector and analyst paths.
- [ ] Proxy strips untrusted forwarded-IP headers and sets trusted client metadata according to its own policy.
- [ ] Proxy enforces rate, concurrency, connection and request-size limits.
- [ ] Secrets are injected from a protected store and rotated under an approved procedure.
- [ ] Admin endpoints are restricted to approved management paths.
- [ ] Monitoring, alerting, log protection, disk thresholds and backup job failures are covered by operations.

## F. OT acceptance gate

- [ ] Phase 3 physical-lab acceptance plan has been executed in an approved isolated OT lab.
- [ ] Live Zeek/Suricata daemons are validated on a passive TAP/SPAN feed.
- [ ] Representative PLC/SCADA endpoint mappings are checked against vendor/lab documentation.
- [ ] Sensor restart, outage, spool capacity and event-loss/recovery cases are evidenced.
- [ ] Target-hardware throughput, latency and retention thresholds are agreed and measured.

No production OT network should be connected solely because the software CI suite passes. Do not issue PLC writes, active probes, packet injection or control changes as part of this preflight.

## G. Sign-off record

| Field | Record |
|---|---|
| Date/time | Not completed |
| Operator / service owner | Not completed |
| Change reference | Not completed |
| Repository commit | Not completed |
| Python / OS | Not completed |
| Database path | Not completed |
| Backup artifact / checksum | Not completed |
| SQLite integrity / audit result | Not completed |
| Local health / auth checks | Not completed |
| Proxy / firewall review | Not completed |
| OT physical-lab evidence reference | Not completed |
| Exceptions / risk acceptance | Not completed |
| Approval | Not completed |
