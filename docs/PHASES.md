# Mini SOC Center Implementation Workstreams

> This file tracks implementation-level hardening and verification items. The authoritative ten-phase product roadmap is [TEN-PHASE-PLAN.md](TEN-PHASE-PLAN.md). Its numbering takes precedence; the API/deployment hardening work below is cross-cutting and supports product phases 9–10.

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
- [x] Zeek conn.log and Suricata EVE adapters and bounded JSONL forwarder; non-flow Suricata EVE records are ignored by the OT flow path.
- [x] Host-native discovery for Kali, Parrot, BlackArch and compatible Debian/Arch systems, plus offline PCAP replay using already-installed Zeek/Suricata binaries.
- [x] Normalized PLC, SCADA and engineering-workstation log ingestion with evidence-linked review rules.
- [x] Read-only OT visibility tab in the API-backed analyst console.
- [x] Durable SQLite outbox for OT forwarder; acknowledgement-gated deletion and outage replay.
- [x] Automated tests for outbox persistence, repeated input, failed acknowledgement and recovery replay.
- [x] Controlled software-lab harness for both sensor formats, API ingestion, outage/recovery, idempotent replay and zero unexplained loss.
- [x] CI executes the controlled harness on Python 3.11, 3.12 and 3.13; [validation report](OT-SOFTWARE-VALIDATION-REPORT.md) records the latest successful Python 3.11/3.12/3.13 matrix (181 tests passed on each version in [run 51511607248](https://github.com/ZeroFluxAI/Mini-AI-SOC-Security-Alert-Analyzer/actions/runs/51511607248)) and zero unexplained loss in the generated 1,000-flow sensor-format workloads.
- [ ] Live Zeek/Suricata daemon output integration in an isolated network lab.
- [ ] Representative physical PLC/SCADA endpoint validation.
- [ ] Deployment-specific hardware/network capacity and failover benchmark.

The Phase 3 software scope is implemented: passive adapters, durable outbox/replay, authenticated ingestion, failure/recovery simulation, CI workload validation and optional offline PCAP replay through host-installed sensor binaries. The remaining unchecked items are physical acceptance gates, so Phase 3 must not be described as fully field-validated or production-ready. Use the [Linux-native tool guide](LINUX-PLATFORM-SUPPORT.md) for supported host discovery and offline PCAP replay. Use the [OT physical-lab acceptance plan](OT-PHYSICAL-LAB-ACCEPTANCE-PLAN.md) to execute and record those tests safely; its results table remains explicitly Not run until an approved lab execution is evidenced. They require actual sensor daemons, approved lab networking and representative controllers; generated sensor-format records cannot substitute for those physical tests.

Safety invariant: passive metadata only. No active OT probing, packet injection, PLC writes, configuration changes, firewall modifications or automated production intervention.

## Phase 4 — Detection engineering and correlation

Initial implementation:
- [x] Add a versioned built-in detection catalog with stable rule IDs, severity, prerequisites, evidence requirements and false-positive guidance.
- [x] Add explicit ATT&CK technique references for the authentication brute-force detection family.
- [x] Add deterministic failed-authentication-then-success correlation with a bounded time window and stable evidence-linked alert IDs.
- [x] Expose the detection catalog to authenticated viewer/analyst roles and include the correlation rule in analyst evaluation.
- [x] Add positive, negative, cross-host, time-boundary and API integration tests for the first correlation rule.
- [x] Expand the regression corpus with IT authentication synonyms and negative coverage for OT flow, OT device-log, DNS and process event families.
- [x] Add an authenticated, evidence-ID-scoped alert timeline API and analyst-console timeline view.
- [x] Add built-in catalog metadata for existing passive OT zone-crossing and OT device-log review detections.
- [x] Replace repeated full-history scans in authentication correlation with a timestamp-grouped sliding window; add a 20,000-event unmatched regression workload and API/UI tests.
- [x] Add repeatable synthetic detection/SQLite insert, correlation, database-footprint and backup-integrity benchmark to CI; document its methodology, measured CI observations and limitations.
- [ ] Run deployment-specific sustained throughput and storage-retention benchmarks on target hardware.

Phase 4 implementation is complete for the documented software scope. Deployment-specific capacity certification remains a release gate. It remains defensive and passive; no autonomous response, exploitation or active OT control is included.


## Phase 5 — API boundary hardening and deployment readiness

Initial implementation:
- [x] Add an 8 MiB ASGI request-body cap that checks declared content length before route parsing and counts streamed/chunked body bytes.
- [x] Add regression tests for declared oversized bodies, streamed overflow, invalid content-length and non-HTTP ASGI scopes.
- [x] Reject duplicate Content-Length and conflicting Content-Length/Transfer-Encoding framing headers before route parsing.
- [x] Add optional bounded in-process token-bucket rate limiting keyed by the ASGI peer address, with configurable per-minute rate and burst; do not trust forwarded client-IP headers.
- [x] Document reverse-proxy rate/concurrency enforcement for remote access; the in-process limiter is single-process and is not a substitute for proxy controls.
- [x] Add a configurable `MINISOC_DB_PATH` so a verified restored database can be selected at service startup.
- [x] Create verified SQLite snapshot/restore files with owner-only POSIX permissions and test the permission behavior.
- [x] Document backup scheduling guidance, external encryption, restore verification and safe database-path cutover in the [backup/restore runbook](BACKUP-RESTORE-RUNBOOK.md).
- [ ] Implement managed backup scheduling/alerting and retention enforcement after operational policy approval; the runbook's cron example is operator-configured, not automatically installed.
- [x] Draft an evidence-aware retention design covering event classes, alert/incident references, legal holds, audit-chain preservation, archives and deletion release gates ([design](EVENT-RETENTION-POLICY-DESIGN.md)).
- [ ] Obtain owner/legal/OT approval for retention periods and implement/test enforcement only after the policy is approved.
- [x] Document a repeatable deployment preflight and service-health checklist ([checklist](DEPLOYMENT-PREFLIGHT.md)).
- [x] Add a read-only automated preflight command for Python version, database integrity/audit chain, API credentials, rate-limit configuration and database permissions; cover it with regression tests.
- [ ] Validate reverse-proxy TLS, network restrictions, backup recovery and capacity on a dedicated target host.

Phase 5 is in progress. The request-size cap and optional in-process rate limiter are application-level guardrails, not substitutes for proxy-level request limits/rate controls, TLS termination, distributed throttling or host resource controls.

## Explicitly out of scope

Web application penetration testing, exploitation, payload execution and web-target attack automation belong to NexusAI, not Mini SOC Center.
