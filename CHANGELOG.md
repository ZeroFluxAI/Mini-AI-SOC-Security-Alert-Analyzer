# Changelog

All notable changes to Mini SOC Center are documented here. This project uses
semantic versioning; unreleased work is tracked separately from published releases.

## [Unreleased]

### Security and reliability hardening (unreleased)
- Viewer event, alert-timeline and OT-log APIs now return minimized event summaries; full event evidence is analyst/admin-only and access is audited.
- Added evidence-grounded structured AI output validation, IOC syntax/provenance checks, ATT&CK ID rejection, prompt-field redaction, per-analyst inference quotas and pinned public-IP HTTPS transport for remote AI.
- Raw security-tool output is withheld from remote AI prompts.
- OT flow and PLC/SCADA event batches now use atomic SQLite transactions; replay repairs passive inventory after a post-commit enrichment failure.
- Repeated open alerts merge evidence within a bounded window with versioning, highest-severity preservation and audit recording.
- Authentication correlation now uses normalized account identity; syslog, Linux journald and Windows Event Log adapters populate the identity where source records provide it.
- Added SQLite page-count capacity limits and sanitized HTTP 507 responses, plus request IDs, privacy-safe structured access logs and process-local HTTP metrics.
- Added full-history TruffleHog scanning with digest-pinned scanner image, exact historical false-positive fingerprints, metadata-only reporting, and CycloneDX dependency SBOM artifact generation.
- Added Windows-runner PowerShell parser/identity regression checks. This does not replace real event-log permission and deployment testing.
- The release remains single-customer/single-site/single-node; durable queues, tenant isolation, SSO/MFA, database encryption, retention enforcement and physical OT acceptance remain release blockers.

### Security
- Pin Pillow to upstream commit `f1d7ae17507a9131ee5f7599dd045a6ef4d40e08`, which contains the ImageMath INT32_MIN / -1 overflow fix. The VCS build reports `13.1.0.dev0` and is not published on PyPI; CI separately tests the fixed ImageMath operation in an isolated subprocess, then excludes only this VCS-only package from `pip-audit --local` while auditing the remaining installed dependencies.

Work toward the first stable public release is in progress. Version 1.0.0 will not be assigned until all ten product phases and their applicable validation gates are complete.

### Added
- Single-node systemd service and protected environment templates with deployment, verification and rollback guidance.
- API response security headers and weekly Dependabot dependency update checks.
- Industrial dashboard enhancements for collector heartbeat health, protocol distribution and filtered passive OT flow review.
- Asset-linked vulnerability/configuration finding imports (bounded JSON/CSV), deterministic deduplication and versioned remediation tracking with audit records.
- Incident case notes, append-only activity timeline and JSON report export, with analyst authorization and audit-chain recording.
- Manual incident playbooks for identity, endpoint and OT triage, including explicit approval-decision audit records and no automated execution.
- Optional analyst-triggered local Ollama advisory endpoint, disabled by default, loopback-only, evidence-bounded and advisory-only.
- SARIF 2.1.0 scanner-report file import with explicit artifact-URI-to-asset mapping and bounded severity normalization.
- Industrial dashboard heartbeat freshness classification and 1-hour/24-hour/7-day/all-returned OT flow windows.
- Python-traced peak allocation measurement in the synthetic detection/storage benchmark.
- Loopback HTTP protocol-stub integration tests for local Ollama request/response bounds.
- Illustrative Nginx TLS reverse-proxy template with edge request and connection limits.
- Clean-wheel CI smoke test now installs dependencies, starts the API, and verifies health, authentication and asset reads.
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
- Loopback Ollama clients and API/host/OT forwarders now disable ambient proxy use and reject redirects; response sizes/timeouts and collector acknowledgements are bounded and validated.
- POSIX SQLite databases and durable OT spools are created owner-only; symlink paths are rejected, and restore publishes verified snapshots atomically without overwriting existing paths.
- Atomic JSON/CSV/SARIF finding imports, bounded YAML/SARIF parsing, streamed audit-chain verification and safe bounded Markdown incident reports.
- CI security gates for PyPI-indexed installed dependency advisories (`pip-audit --local`), Python static analysis (Bandit), a separate Pillow ImageMath overflow regression test and scheduled/pull-request CodeQL analysis.
- Kali tool orchestration now strips Mini SOC secrets from child environments, terminates subprocess groups on timeout, records tool-launch failures without aborting the profile, and stores reports in owner-only files while rejecting output symlinks.\n- Industrial AI configuration, remote-processing enablement and operator consent are validated before local or remote model processing.\n- OT spool and backup output directories are tightened to owner-only permissions on POSIX and symlinked directories are rejected.\n- Passive OT asset discovery now uses a normalized, indexed IP-to-asset table (with one-time legacy backfill) instead of loading and parsing every asset for each flow; event, OT-flow, alert, finding and audit listing paths gained supporting composite indexes.

- Analyst console, deployment guidance, security review, and operational runbooks.

### Validation
- Ten-phase roadmap and pre-1.0 metadata are in place.
- GitHub Actions run 51560558381 (run 727) passed 212 tests on each of Python 3.11, 3.12 and 3.13; Ruff, source/wheel build and clean-wheel install smoke test passed.
- GitHub Actions run 51595972958 (run 824) passed 222 tests on each of Python 3.11, 3.12 and 3.13; Ruff, source/wheel build, clean-wheel API startup/auth/read smoke test, controlled OT software-lab validation and synthetic detection/storage benchmark passed.
- GitHub Actions run 51596385311 (run 830) passed 222 tests on each of Python 3.11, 3.12 and 3.13 on the branch head after dashboard time-window integration and representative OT UI regression coverage.
- GitHub Actions run 51597422398 (run 844) passed 222 tests on each of Python 3.11, 3.12 and 3.13; added ephemeral Nginx syntax/HTTPS proxy/body-limit validation and `systemd-analyze verify` for the service unit.
- GitHub Actions PR run 51598003682 (run 859) passed 222 tests on each of Python 3.11, 3.12 and 3.13 on the reviewed branch head, including Nginx HTTPS proxy/body-limit validation and systemd unit static verification.
- Branch-head CI run 51630628470 passed the full Python 3.11–3.13 matrix, wheel/install smoke tests, lint, API/CSV tests, controlled OT software-lab validation and synthetic storage benchmarks. The dependency audit and Bandit passed; the VCS-only Pillow build is separately regression-tested and excluded from the PyPI audit. CodeQL run 51630628461 completed successfully; alert counts were not independently reviewed.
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
