# Mini SOC Center Roadmap

## Product boundary

Mini SOC Center is a defensive monitoring and security-operations product for small IT/OT environments. Web application penetration testing and exploitation workflows are out of scope and remain in NexusAI.

## Workstreams

1. Core: event contracts, ingestion, normalization, durable storage, deduplication, health and configuration.
2. IT telemetry: Windows Security/Sysmon, Linux auth/audit, Syslog, firewall, DNS and DHCP integrations.
3. Detection: deterministic rules, Sigma import/translation, correlation, suppression, ATT&CK mapping and rule tests.
4. Assets: inventory, ownership, criticality, software and collector health.
5. OT: passive network metadata, protocol-aware visibility, zone/conduit mapping, evidence-linked safe alerting, Zeek/Suricata adapters and durable local spool/replay. Physical sensor/controller validation remains an isolated-lab gate; use the [physical-lab acceptance plan](OT-PHYSICAL-LAB-ACCEPTANCE-PLAN.md) for prerequisites, safe test steps and evidence criteria.
6. SOC operations: alerts, incidents, evidence, timeline, analyst notes, assignments, approvals and reports.
7. AI: optional local explanations and summaries grounded in evidence; AI never becomes the source of truth or autonomous response authority.
8. Hardening: authentication, MFA, RBAC, tenant/site isolation, TLS, audit, secrets, backups, restore, retention and secure updates.
9. Deployment: single-node profile, PostgreSQL profile, collectors, offline installation, health checks, upgrades and rollback.

## Phase 4 focus — Detection engineering and correlation

Initial implementation now includes a versioned built-in catalog, analyst prerequisites/evidence/false-positive metadata, ATT&CK T1110 mapping for the authentication brute-force family, and deterministic failed-then-successful authentication correlation with stable evidence-linked IDs. The authenticated API exposes the catalog and runs the new correlation rule.

Delivered in the current Phase 4 implementation:
- Regression corpus across IT authentication synonyms and negative OT flow, OT device-log, DNS and process families.
- Authenticated evidence-linked alert timeline API and analyst-console timeline view.
- Built-in catalog metadata for authentication and existing passive OT rule families.
- Timestamp-grouped sliding-window authentication correlation with a 20,000-event unmatched regression workload.

Delivered benchmark tooling:
- Repeatable synthetic event insert, correlation, SQLite footprint and backup-integrity benchmark in the Python CI matrix; see [benchmark methodology](DETECTION-BENCHMARKING.md).

Remaining release gates:
- Deployment-specific sustained throughput and storage-retention certification on target hardware.
- Approve the [evidence-aware retention design](EVENT-RETENTION-POLICY-DESIGN.md) with data, legal/compliance and OT owners before implementing any event pruning/deletion workflow.

## Phase 5 focus — API boundary hardening and deployment readiness

Phase 5 has started with an 8 MiB ASGI request-body limit covering declared and streamed bodies. Remaining work includes proxy-level rate/concurrency enforcement, an automated preflight command, managed backup scheduling/alerting, approved retention policy enforcement and target-host validation. The operator checklist is documented in [deployment preflight](DEPLOYMENT-PREFLIGHT.md). See [phase definitions](PHASES.md).

## Release gates

- Automated tests and security checks pass.
- Ingestion is bounded, validated and idempotent.
- Original event evidence and provenance are retained.
- Authentication and authorization are enforced before network exposure.
- Backup restoration and failure recovery are demonstrated.
- OT monitoring remains passive unless a separately approved and tested capability is introduced.
- Capacity claims are supported by reproducible benchmarks.
- No unresolved critical/high security defects.

Features are not considered complete merely because they appear in this roadmap.
