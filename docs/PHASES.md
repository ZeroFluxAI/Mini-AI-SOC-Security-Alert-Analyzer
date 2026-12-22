# Mini SOC Center Delivery Phases

These phases are specific to Mini SOC Center and remain separate from NexusAI's web-testing roadmap.

## Phase 1 — Local foundation

Scope:
- [x] Typed event and asset contracts with bounded fields and validation.
- [x] Idempotent SQLite event persistence, bounded queries and consistent backup helper.
- [x] Local asset inventory with IT/OT classification and criticality.
- [x] Versioned API routes for health, events, assets and starter detection evaluation.
- [x] CSV ingestion limits, header validation and invalid timestamp handling.
- [x] Deterministic authentication and failed-web-request burst rules.
- [x] Evidence-linked starter alerts and analyst export helpers.
- [x] Loopback-only, optional Ollama advisory with bounded evidence context.
- [x] CI workflow covering supported Python versions, both test suites and a headless dashboard startup smoke test.
- [x] Green CI matrix on Python 3.11, 3.12 and 3.13; reproducible failures fixed.
- [x] Code-level regression/security review and local setup smoke verification completed.

Phase 1 is complete only when all checked implementation items remain green in CI and the final two gates are verified. Live customer/industrial environment testing is not part of this phase.

## Phase 2 — Operational SOC workflows

- Persistent alerts, incident lifecycle, evidence records and analyst audit trail.
- Authenticated users, role-based permissions and site/tenant boundaries.
- Syslog and host telemetry collector adapters with enrollment and source identity.
- Sigma-compatible detection management, suppression, rule versioning and ATT&CK mapping.
- Persistent analyst dashboard using the API rather than session-only CSV state.
- Backup/restore, retention, health/metrics and deployment hardening.

## Phase 3 — Industrial visibility

- Passive network metadata collection and OT protocol-aware asset visibility.
- Zone/conduit mapping and safety-aware monitoring for industrial networks.
- Lab-tested integrations with network sensors and supported OT telemetry sources.
- Capacity, failure-mode and recovery benchmarks.
- No active OT probing or control writes by default; any future exception requires separate design approval and controlled validation.

## Explicitly out of scope

Web application penetration testing, exploitation, payload execution and web-target attack automation belong to NexusAI, not Mini SOC Center.
