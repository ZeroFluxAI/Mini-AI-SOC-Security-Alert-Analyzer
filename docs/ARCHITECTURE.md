# Architecture

## Current local foundation

The repository currently contains two connected-by-product but separate code paths:

1. `src/minisoc/`: the new typed FastAPI service with SQLite event and asset persistence, event validation, API endpoints and deterministic authentication-burst detection.
2. `mini-ai-soc/`: the earlier Streamlit CSV analysis prototype with normalization, starter rules, evidence correlation, reports and optional local Ollama advice.

The Streamlit prototype does not yet use the API's persistent store. Its uploaded data and analyst triage remain session-scoped. This is a known migration boundary, not a production integration claim.

## Trust boundaries

- Event and asset API payloads are untrusted. Pydantic schemas reject unknown fields, constrain field lengths and validate timestamps, IP addresses and raw event JSON size.
- CSV ingestion applies file-size and row-count limits, normalizes headers, rejects malformed structures and checks required fields.
- Raw event text is evidence, not executable instruction. Optional AI receives a small evidence excerpt and is restricted to loopback Ollama endpoints.
- AI output is untrusted advisory text. It cannot create detections or execute response actions.
- OT asset records are passive metadata. No active OT discovery or control-plane writes are implemented.
- API routes currently have no authentication, authorization, tenant isolation or rate limiting. Keep the service bound to loopback.

## Storage

SQLite provides local single-node persistence for events and assets, with unique event/asset IDs and bounded list queries. A per-process lock and SQLite busy timeout protect basic local concurrency; this is not a multi-node storage design. PostgreSQL migration, backup/restore verification and retention enforcement remain future release work.

## Detection

The API's initial rule evaluates repeated authentication failures grouped by host/asset/source and returns alert evidence IDs. The legacy CSV pipeline has separate account-based authentication and failed-web-request burst rules. These are starter rules, not comprehensive coverage or validated industrial threat analytics.

## Next architecture work

- Persist alerts, incidents, evidence and analyst actions with audit history.
- Add authenticated identity, RBAC and per-site access boundaries before network exposure.
- Introduce authenticated collectors and a bounded ingestion queue.
- Add Sigma-compatible rules, suppression and ATT&CK mapping with regression fixtures.
- Build a persistent analyst UI over the API.
- Add passive network telemetry integrations and OT protocol metadata only after lab validation.
- Add tested backup/restore, retention, upgrade and rollback workflows.
