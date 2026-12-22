# Architecture

## Initial vertical slice

The first implementation establishes a validated canonical event contract, an idempotent SQLite event store and a small FastAPI boundary. SQLite is intended for development and single-node deployments; shared or multi-site deployments will use PostgreSQL after migration and concurrency testing.

## Trust boundaries

- Ingestion is untrusted input: validate schema, sizes, timestamps and source identity.
- Collector credentials must be scoped and stored outside source control.
- Raw event payloads may contain sensitive data; enforce access controls, retention and redaction policies before production.
- AI output is untrusted advisory text and must not trigger response actions.
- OT collectors are passive by default and must not transmit control commands.

## Planned service boundaries

- Collectors/adapters: acquire telemetry, attach source identity and provenance.
- Ingestion: validate, normalize, rate-limit, deduplicate and enqueue.
- Storage: events, assets, alerts, incidents, evidence and audit records.
- Detection: deterministic rule evaluation and correlation.
- SOC API: authenticated query and workflow operations.
- UI: analyst and administrator workflows.
- AI assistant: evidence-grounded explanation only.

## Current limitations

The initial API is a development scaffold. It does not yet provide authentication, authorization, TLS termination, production database migrations, tenant isolation, collector authentication, rate limiting, or a hardened deployment profile. Do not expose it to an untrusted network until those controls are implemented and verified.
