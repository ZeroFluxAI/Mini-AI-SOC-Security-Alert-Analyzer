# Phase 2–5 Code-Level Security Review

**Review scope:** repository code and automated tests for the Phase 2–5 implementation baseline. The API request-body limit is covered by unit and API integration tests. No live industrial environment, Windows endpoint or OT network was accessed. This review is not a production security certification.

## Controls reviewed

| Area | Code-level result |
|---|---|
| API authentication | Protected routes require configured API keys; missing configuration fails closed. Keys are compared using constant-time comparison. |
| Authorization | Viewer, analyst, collector and admin roles are enforced per route. Collector keys cannot read the global event or asset inventory and are bound to a source subject for ingestion. |
| Event ingestion | Pydantic rejects extra fields and invalid timestamps; raw JSON is bounded to 64 KiB, message length is bounded and NUL bytes are rejected. The API overwrites client-supplied received_at timestamps. |
| Asset inventory | API-generated IDs/timestamps/versions; IP parsing; OT metadata fields; optimistic version checks; audited updates. |
| Host and syslog adapters | Bounded normalized payloads, collector source binding, safe text parsing and replay deduplication for host event IDs. |
| Passive OT flow pipeline | Bounded 250-record batches, authenticated collector identity, stable flow IDs, transactional evidence/alert/audit persistence, duplicate suppression and no packet/control payload fields. |
| OT sensor adapters | Zeek conn.log and Suricata EVE flow fixtures; bounded JSONL forwarder; HTTPS required for remote API endpoints; no packet capture or active discovery. |
| PLC/SCADA/engineering logs | Strict role/event-code schema, stable event IDs, collector identity binding, transactional evidence/alert/audit persistence and read-only viewer access. |
| Sigma rules | Safe YAML loader, duplicate-key rejection, bounded rule documents/conditions, explicit condition parser, no dynamic eval or regex execution, bounded supported modifiers. |
| Incident/alert workflows | Optimistic concurrency, evidence-reference checks and transactional audit entries. |
| Audit | SHA-256 hash chain and administrator verification endpoint. Tampering with stored payloads or chain links is detected by the verifier. |
| Storage | SQLite parameterized statements, busy timeout, WAL, full synchronous setting, schema migration tests, online backup and non-destructive verified restore. |
| Console/forwarders | API key sent in a header, redirects disabled, response size cap, remote HTTPS requirement; forwarders use argument-list subprocess execution and no shell. |
| API request boundary | ASGI middleware rejects declared or streamed request bodies above 8 MiB before route parsing; invalid Content-Length is rejected. Proxy-level limits and rate controls are still required for remote exposure. |
| CI | Ruff and API, CSV, dashboard, host/OT forwarder, OT flow/log, backup, audit, asset, incident and Sigma tests run across Python 3.11–3.13. |

## Residual risks and production gates

1. **Network security:** the API does not terminate TLS. Keep it on loopback or place it behind a hardened HTTPS reverse proxy with firewall restrictions.
2. **Request abuse:** an 8 MiB ASGI request-body cap is implemented, including streamed/chunked bodies. Application-level rate limiting is not implemented. Enforce additional request-size, concurrency and rate limits at the reverse proxy before any remote exposure.
3. **Secrets:** administrator, analyst and viewer keys remain process-environment credentials; managed collector tokens are digest-stored and can be rotated/revoked. Protect all returned secrets in an OS secret store; there is no SSO or human-user lifecycle.
4. **Storage confidentiality:** SQLite data and backups are not encrypted by the application. Use encrypted host/backup storage and restrictive file permissions.
5. **Audit anchoring:** the hash chain is tamper-evident, not tamper-proof against an administrator able to rewrite the database and recompute hashes. Export/anchor hashes independently for stronger assurance.
6. **Recovery operations:** the backup and restore commands are tested at code level, but automated scheduling, retention, encryption and operational restore drills remain open.
7. **Collector operations:** the one-shot Linux, Windows and OT JSONL forwarders are not managed services. Durable retry queues, service installation and live sensor integration remain open.
8. **Identity scope:** API keys provide role-based access for a single-site deployment; there is no SSO, human-user lifecycle UI or per-site/tenant isolation.
9. **Detection coverage:** the Sigma evaluator supports a documented subset, not the complete official Sigma specification. Validate custom rules against representative local telemetry before operational use.
10. **Industrial safety:** no PLC writes, active OT probing, packet injection, automated containment or control actions are implemented. Zeek/Suricata adapters are fixture-tested only; vendor-specific PLC/SCADA parsing, live sensor integration and representative capacity/failure-mode tests require a controlled lab. Port-based protocol recognition is a visibility hint, not deep packet inspection.

## Review outcome

No critical code-level defect was identified in the reviewed code-only scope after the automated regression suite passed. The Phase 3 flow and device-log pipeline has automated fixture, authorization, deduplication, topology, alert, batch-bound and backup/restore coverage; it has not been validated against a live industrial network. The residual risks above are explicit release gates for any network-exposed or production industrial deployment. Live environment testing remains separate.
