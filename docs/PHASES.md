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
- [x] Green CI matrix on Python 3.11, 3.12 and 3.13; reproducible failures fixed.

Phase 1 is complete.

## Phase 2 — Operational SOC workflows

- [x] API-key authentication with viewer, analyst, collector and admin role checks.
- [x] Versioned asset inventory and audited analyst updates.
- [x] Collector source identity binding and ingestion-only access.
- [x] Normalized Windows/Linux host telemetry and syslog ingestion.
- [x] Persistent alerts and incidents with lifecycle controls and audit records.
- [x] Sigma-style bounded YAML parser/evaluator and versioned rule registry.
- [x] Hash-chained audit log, administrator metrics and SQLite backup/restore.
- [x] API-backed analyst console and managed collector enrollment/rotation/revocation.
- [x] CI verification across Python 3.11, 3.12 and 3.13.

Phase 2 is complete for the documented single-site, single-node scope. The Sigma implementation is a documented subset, not full official Sigma-specification compatibility.

## Phase 3 — Industrial visibility

- [x] Passive network-flow metadata ingestion with bounded batches, stable IDs and idempotent persistence.
- [x] Protocol-aware OT visibility for Modbus TCP, EtherNet/IP, CIP, S7comm, OPC UA, DNP3, BACnet/IP and IEC 104.
- [x] Passive OT service-endpoint inventory enrichment with explicit unverified classification/criticality tags.
- [x] Zone/conduit aggregation and evidence-linked cross-zone review alerts.
- [x] Zeek conn.log and Suricata EVE adapters and bounded JSONL forwarder.
- [x] Normalized PLC, SCADA and engineering-workstation log ingestion with evidence-linked review rules.
- [x] Read-only OT visibility tab in the API-backed analyst console.
- [x] Durable SQLite outbox for OT forwarder; acknowledgement-gated deletion and outage replay.
- [x] Automated tests for outbox persistence, repeated input, failed acknowledgement and recovery replay.
- [x] Controlled software-lab harness for both sensor formats, API ingestion, outage/recovery, idempotent replay and zero unexplained loss.
- [x] CI executes the controlled harness on Python 3.11, 3.12 and 3.13.
- [ ] Live Zeek/Suricata daemon output integration in an isolated network lab.
- [ ] Representative physical PLC/SCADA endpoint validation.
- [ ] Deployment-specific hardware/network capacity and failover benchmark.

The software validation items are complete only when the CI run passes. The remaining unchecked items require actual sensor daemons, approved lab networking and representative controllers; generated sensor-format records cannot substitute for those physical tests.

Safety invariant: passive metadata only. No active OT probing, packet injection, PLC writes, configuration changes, firewall modifications or automated production intervention.

## Phase 4 — Detection engineering and correlation

Initial scope:
- [ ] Introduce a versioned detection catalog with stable rule IDs, severity, evidence requirements and explicit ATT&CK technique references where applicable.
- [ ] Add deterministic multi-event correlation with bounded time windows, deduplication and evidence-linked results.
- [ ] Add a repeatable detection regression corpus covering positive, negative and boundary cases.
- [ ] Add rule quality metadata: false-positive guidance, prerequisites, tuning notes and test coverage.
- [ ] Add analyst-facing correlation context to alerts without allowing AI to decide whether a detection is true.
- [ ] Verify performance and storage bounds for correlation workloads.

Phase 4 remains defensive and passive. No autonomous response, exploitation or active OT control is included.

## Explicitly out of scope

Web application penetration testing, exploitation, payload execution and web-target attack automation belong to NexusAI, not Mini SOC Center.
