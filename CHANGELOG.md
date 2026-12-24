# Changelog

All notable changes to Mini SOC Center are documented here. This project uses
semantic versioning; unreleased work is tracked separately from published releases.

## [Unreleased]

Work toward the first stable public release is in progress. Version 1.0.0 will not be assigned until all ten product phases and their applicable validation gates are complete.

### Added\n- Single-node systemd service and protected environment templates with deployment, verification and rollback guidance.\n- API response security headers and weekly Dependabot dependency update checks.\n- Industrial dashboard enhancements for collector heartbeat health, protocol distribution and filtered passive OT flow review.\n- Asset-linked vulnerability/configuration finding imports (bounded JSON/CSV), deterministic deduplication and versioned remediation tracking with audit records.\n- Incident case notes, append-only activity timeline and JSON report export, with analyst authorization and audit-chain recording.\n- Manual incident playbooks for identity, endpoint and OT triage, including explicit approval-decision audit records and no automated execution.\n- Optional analyst-triggered local Ollama advisory endpoint, disabled by default, loopback-only, evidence-bounded and advisory-only.
- Local-first FastAPI SOC service with versioned event ingestion and SQLite persistence.
- IT/OT asset inventory, alert and incident workflows, role-based API-key access,
  collector enrollment/rotation/revocation, and hash-chained audit records.
- Syslog and normalized Windows/Linux telemetry ingestion.
- Bounded Sigma-style rule evaluation and versioned built-in detection catalog.
- Deterministic authentication correlation and evidence-linked alert timelines.
- Passive OT flow metadata visibility for supported industrial protocol families.
- Zeek conn.log and Suricata EVE adapters, durable SQLite spool, acknowledgement-gated
  replay, and controlled software-lab validation.
- API request-body and framing protections, optional in-process rate limiting,
  verified SQLite backup/restore, and read-only deployment preflight.
- Analyst console, deployment guidance, security review, and operational runbooks.

### Validation
- Ten-phase roadmap and pre-1.0 metadata are in place.
- GitHub Actions run 51560558381 (run 727) passed 212 tests on each of Python 3.11, 3.12 and 3.13; Ruff, source/wheel build and clean-wheel install smoke test passed.
- This is automated software validation only; live local Ollama, physical OT, target-hardware and clean-host operational acceptance remain separate gates.
- Controlled generated Zeek-shaped and Suricata-shaped software-lab workloads
  reported zero unexplained loss.

### Known limitations
- No live Zeek/Suricata daemon on a passive TAP/SPAN feed or physical PLC/SCADA
  acceptance has been performed.
- Target-hardware sustained capacity, physical sensor failure/recovery and
  production retention have not been certified. No owner-approved retention policy exists, so automatic event/audit pruning is intentionally absent.
- SQLite is a single-node/single-site profile; no clustered or multi-tenant profile.
- TLS is not terminated by the application; remote access requires a hardened
  HTTPS reverse proxy and network controls.
- Optional rate limiting is in-process and not distributed across workers.
- Sigma support is a documented subset, not full official Sigma compatibility.
- No active OT scanning, PLC writes, packet injection or automated containment.
