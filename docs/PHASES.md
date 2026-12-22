# Mini SOC Center Delivery Phases

These phases are specific to Mini SOC Center and remain separate from NexusAI's web-testing roadmap.

## Phase 1 — Local foundation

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
- [x] Code-level regression/security review and local setup smoke verification.

Phase 1 is complete. Live customer/industrial environment testing is not part of this code-only milestone.

## Phase 2 — Operational SOC workflows

### Implemented on the Phase 2 branch
- [x] API-key authentication with viewer, analyst, collector and admin role checks.
- [x] Versioned IT/OT asset inventory with zone, network segment, manufacturer, model and protocol metadata, audited updates and optimistic concurrency.
- [x] Collector source identity binding and ingestion-only access.
- [x] Normalized Windows/Linux host telemetry adapter and authenticated ingestion endpoint.
- [x] Persistent alerts with idempotent detection IDs, acknowledgement/suppression/closure status, version checks and audit records.
- [x] Persistent incident creation, assignment, lifecycle state, evidence references and optimistic concurrency.
- [x] Append-only hash-chained audit records for incident/alert changes, asset creation/updates, detection evaluations and collector ingestion, with administrator integrity verification.
- [x] Administrator-only Prometheus-compatible aggregate metrics endpoint.
- [x] Bounded RFC5424/RFC3164 syslog parser and authenticated HTTP ingestion endpoint.
- [x] Sigma-style safe YAML parser/evaluator with selection, boolean, negation, parentheses and numeric threshold conditions; rule registry, version checks, suppression and evidence-linked alerts.
- [x] Green CI on Python 3.11, 3.12 and 3.13, including the console, host forwarder and operational workflow tests.
- [x] Code-level security review of API-key handling, audit integrity and storage migrations; residual production gates documented in SECURITY-REVIEW.md.

### Remaining Phase 2 work
- [x] Managed collector enrollment, one-time token provisioning, immediate revocation/rotation, source binding and authenticated heartbeat/last-seen tracking.
- [x] Documented and tested bounded Sigma subset: safe YAML, selection logic, boolean/negation/parentheses, numeric thresholds, supported scalar modifiers and constrained logsource matching.
- [x] Persistent API-backed Streamlit analyst console for events, assets, alerts, incidents and Sigma-style rules.
- [x] Verified SQLite backup and non-destructive restore CLI with database integrity and audit-chain checks.
- [x] Verified backup/restore commands with integrity and audit-chain checks; deployment guide documents host-level scheduling and encrypted storage requirements.
- [x] Explicit single-site/single-node boundary documented; multi-site tenancy and human SSO/user lifecycle are excluded from this phase.
- [x] Connected authenticated viewer console test, API-key header/redirect/response-limit tests and role-aware read-only messaging.
- [x] End-to-end analyst write-action UI test against a connected API session; viewer remains read-only.

Phase 2 is complete for the documented single-site, single-node operational scope. The bounded Sigma implementation is intentionally not full Sigma-specification compatibility. Phase completion does not mean production OT certification or live endpoint validation.

### Deferred production hardening (separate from Phase 2 completion)
- Managed systemd/Windows service installation and durable offline collector retry queues.
- Automated backup scheduling/retention and operational restore drills; use host-level scheduling until a deployment-specific policy is defined.
- Application-level encryption at rest; use encrypted host and backup storage.
- Multi-site tenancy, SSO and human-user lifecycle management.
- Wider official Sigma corpus compatibility beyond the explicitly tested subset.
- Windows forwarder execution and real endpoint/industrial network validation.

## Phase 3 — Industrial visibility

- [x] Passive network-flow metadata ingestion with bounded batches, stable IDs and idempotent persistence.
- [x] Protocol-aware OT visibility for Modbus TCP, EtherNet/IP, CIP, S7comm, OPC UA, DNP3, BACnet/IP and IEC 104.
- [x] Passive OT service-endpoint inventory enrichment with explicit unverified classification/criticality tags; analyst-managed fields are preserved.
- [x] Zone/conduit aggregation and evidence-linked cross-zone industrial-protocol alerts.
- [x] Fixture-tested Zeek conn.log and Suricata EVE flow adapters plus bounded JSONL forwarder.
- [x] Normalized PLC, SCADA and engineering-workstation log ingestion with stable event IDs, evidence-linked review rules and audit records.
- [x] Criticality remains analyst-assigned; passive discoveries are explicitly tagged unclassified/unassessed until engineering records are checked.
- [x] Maximum batch, duplicate replay, authorization, asset-enrichment and SQLite backup/restore regression tests.
- [x] Read-only OT visibility tab in the API-backed analyst console.
- [ ] Live Zeek/Suricata sensor lab integration and representative industrial telemetry validation.
- [ ] Deployment-specific capacity, sensor outage/recovery and failover benchmarks.

Phase 3 code implementation is complete for the single-node, code-only scope. The two unchecked items require an isolated, approved OT lab and cannot be claimed from fixture tests or GitHub CI. No production OT certification is implied.

Safety invariant: passive metadata only. No active OT probing, packet injection, PLC writes, configuration changes, firewall modifications or automated production intervention. Any future active capability requires separate design approval and controlled validation.

## Explicitly out of scope

Web application penetration testing, exploitation, payload execution and web-target attack automation belong to NexusAI, not Mini SOC Center.
