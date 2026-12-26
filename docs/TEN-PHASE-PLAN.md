# Mini SOC Center — Ten-Phase Product Completion Plan

**Release policy:** Mini SOC Center remains pre-1.0 throughout this plan. Version 1.0.0, its tag, and public release are deferred until all ten phases have been implemented, tested, documented, and reviewed. A phase is not complete merely because code or a checklist exists.

**Product boundary:** This is a defensive monitoring and security-operations product for small IT/OT environments. Web application penetration testing and exploitation remain in NexusAI.

## Phase 1 — Core SOC architecture
**Status:** Complete for the documented software scope.
- Validated event and asset contracts, bounded ingestion, normalization and deduplication.
- Durable local persistence, health/configuration surfaces, backup primitives and evidence-linked starter detections.
- Reproducible tests and supported Python-version CI.

**Exit evidence:** passing automated tests, deterministic ingestion/detection tests, documented data model and installation path.

## Phase 2 — Endpoint and infrastructure monitoring
**Status:** Complete for the documented single-site/single-node scope.
- Authenticated collector ingestion for supported Windows/Linux host telemetry and syslog.
- Asset inventory, collector identity/lifecycle, alert and incident persistence, RBAC and audit records.
- Bounded Sigma-style rules and analyst workflows.

**Exit evidence:** positive/negative adapter tests, authorization matrix, replay/idempotency tests and audited workflow tests. Sigma compatibility must remain accurately described as a supported subset.

## Phase 3 — Passive industrial OT security
**Status:** Software implementation complete; physical acceptance remains open.
- Passive OT flow metadata, protocol-aware classification, endpoint/zone visibility and evidence-linked review alerts.
- Zeek and Suricata adapters, durable spool/replay, acknowledgement and recovery handling.
- Read-only native executable discovery for Kali, Parrot, BlackArch/Arch and Debian/Ubuntu hosts, plus offline PCAP replay through the host-installed Zeek/Suricata binaries. This does not install tools or start live capture.
- Isolated software-lab validation for duplicates, outage/recovery and event-loss accounting.

**Open external gates:** live Zeek/Suricata daemon feed in an isolated lab; representative PLC/SCADA endpoint validation; physical sensor failure/recovery and event-loss drills; target-network capacity testing. These require approved equipment and lab access. Never claim physical validation from synthetic fixtures.

**Safety invariant:** passive visibility only. No active OT probing, packet injection, PLC writes, control changes or automated containment.

## Phase 4 — Advanced detection and threat intelligence
**Status:** Complete for the documented software scope; target-hardware capacity and retention certification remain external deployment gates.
- Versioned detection catalogue, evidence requirements, false-positive guidance and ATT&CK mapping where supported.
- Deterministic bounded correlation, alert timelines and regression coverage across IT/OT event families.
- Reproducible detection/storage benchmark tooling, including Python-traced peak allocation measurement alongside runtime and storage observations.

**Exit evidence:** rule-by-rule positive and negative corpus, explainable evidence links, bounded runtime/memory behavior and documented benchmark results. Target-hardware sustained throughput and retention measurements remain required before capacity claims.

## Phase 5 — Optional local AI analyst
**Status:** Alert advisory, incident summary and evidence-scoped analyst-query API/console workflows are CI-validated with a loopback HTTP protocol stub; live local-model acceptance remains pending.
- Optional local Ollama integration for evidence-grounded alert explanation, incident summaries and analyst query assistance. The incident summary and bounded analyst-query endpoints are analyst-triggered, use selected evidence only, and remain advisory/non-mutating.
- Task-specific local model workspaces are provided for alert triage, incident summaries, log analysis, detection review and OT telemetry; alert triage and incident summaries are connected to the API; log analysis, detection review and OT telemetry remain reserved profiles. Model weights remain operator-managed and excluded from source control.
- AI must be disabled by default, loopback-only by default, bounded by time/token/context limits, and clearly labelled advisory.
- AI must not create/close incidents, change rules, execute commands, perform containment or override deterministic detections.
- Treat all event/log content as untrusted prompt data; minimize/redact sensitive evidence and provide graceful offline behavior.
- A local HTTP stub verifies the Ollama request/response protocol and response-size rejection; this does not replace a live Ollama model run.

**Exit evidence:** mocked and local-model integration tests, prompt-injection regression cases, timeout/oversize/offline tests, privacy documentation and UI tests proving analyst approval is required.

## Phase 6 — Incident response and case management
**Status:** Complete for the documented manual-only scope; CI passed 201 tests on Python 3.11–3.13. Automated response, binary evidence attachments and ticketing integrations are not included.
- Complete incident case lifecycle, assignment, severity, notes, evidence attachments/references and activity timeline.
- Add playbook/checklist templates with human approval gates and explicit action audit.
- Add exportable case reports and evidence integrity/provenance.
- Keep response actions manual and non-invasive; no autonomous OT containment.

**Exit evidence:** role/permission matrix, lifecycle transition tests, concurrent-update tests, evidence traceability and complete audit records.

## Phase 7 — Vulnerability and configuration management
**Status:** Complete for the documented authenticated file-import/remediation scope, including JSON, CSV and bounded SARIF 2.1.0 with explicit asset mapping. Live scanner API connectors and continuous configuration-baseline collection are future extensions, not claimed capabilities.
- Add asset-linked software/configuration findings from safe imported sources and operator-supplied data.
- Track severity, affected asset, source, observed time, remediation owner, status and verification evidence.
- Support authenticated imports and bounded CSV/JSON/SARIF 2.1.0 validation; avoid active OT scanning.
- Provide remediation tracking and configuration-drift review without making changes to endpoints.

**Exit evidence:** parser validation, duplicate/replay handling, asset linkage, authorization/audit tests and remediation state tests. No claim of comprehensive vulnerability scanning unless separately implemented and validated.

## Phase 8 — Industrial dashboard
**Status:** Complete for the documented single-node dashboard scope: collector freshness classification, analyst-selected thresholds, bounded 1-hour/24-hour/7-day/all-returned flow windows, protocol/zone filtering, OT inventory/logs and zone communication are implemented and integration-tested. Durable alert generation, saved filters and graph visualization are future enhancements.
- Build a coherent IT/OT overview with asset/zone topology, sensor health, protocol observations, alert trends and incident status.
- Add useful filters, time windows, evidence drill-down and export with bounded queries. Current time windows filter only the latest 500 API-returned flows, not the full database history.
- Make stale data and collection gaps visible; do not label periodic refresh as real-time. The current heartbeat threshold is a visual aid only, not a configured site SLA or incident trigger.
- Enforce viewer/analyst/admin affordances consistently and test the user workflows.

**Exit evidence:** dashboard integration tests, role-based UI tests, empty/error/stale-data handling and representative IT/OT demo datasets.

## Phase 9 — Enterprise security and reliability
**Status:** API hardening, dependency-maintenance controls and an illustrative Nginx TLS reverse-proxy template are implemented. CI validates Nginx syntax, a temporary-certificate HTTPS proxy to the API and the 8 MiB edge body limit; production certificate/firewall validation, identity assurance, approved retention enforcement and multi-process reliability remain open.
- Reassess identity, authorization boundaries, secret rotation, session/security controls and audit integrity.
- Complete proxy/TLS deployment guidance and validation, backup/restore drills, retention policy approval and enforcement.
- Add operational health/metrics, resource bounds, failure recovery, dependency/security scanning and upgrade/rollback tests.
- Provide an Nginx reverse-proxy example with TLS 1.2/1.3 and edge request/connection limits; validate actual syntax, certificates, ingress policy and limits on the deployment host.
- Evaluate PostgreSQL/multi-site needs only with explicit threat model and migration tests; do not imply multi-tenant isolation until implemented.

**Exit evidence:** threat-model review, security regression suite, restore and upgrade drills, approved retention policy, deployment hardening evidence and documented residual risks. Independent penetration testing is a separate assurance activity and must not be claimed unless performed.

## Phase 10 — Deployment and operations
**Status:** Least-privilege systemd/environment templates, Nginx proxy example and deployment runbook are present. CI clean-wheel installation/API startup/health/auth/read smoke tests pass; `systemd-analyze verify` checks the unit on Ubuntu and Nginx proxy smoke tests pass with a temporary certificate. Actual target-host systemd start/stop, upgrade/rollback and monitoring acceptance remains open.
- Provide repeatable single-node installation, offline-capable packaging where feasible, service configuration and least-privilege runbooks.
- Provide health checks, backup/restore, upgrades/rollback, log rotation and operator troubleshooting.
- Produce a clean installation smoke test and a reproducible demonstration using synthetic data.
- Finalize architecture, operator, security, troubleshooting and release documentation.

**Exit evidence:** clean-machine install, API and dashboard smoke tests, backup/restore exercise, upgrade/rollback exercise, final security/content/provenance review and passing CI on the exact release candidate.

## Cross-cutting implementation already present
The current branch contains API request-size/framing protections, optional in-process rate limiting, configurable SQLite path, verified backup/restore helpers and a read-only deployment preflight. These are supporting controls for Phases 9–10, not a substitute for the ten product phases or for proxy, host and physical-lab validation.

## Version 1.0.0 release gate
Do not assign or publish v1.0.0 until:
1. All ten phase exit criteria are evidenced or explicitly scoped out by the product owner.
2. Physical OT claims and target-hardware capacity claims are limited to what was actually tested.
3. Full automated tests, static checks, packaging, clean-install and dashboard/API smoke tests pass on the exact candidate.
4. Security, secrets, dependency, provenance and third-party licence reviews are complete.
5. Deployment, recovery, upgrade and rollback procedures are verified.
6. The licence and copyright ownership are explicitly approved.
7. The user explicitly authorizes the release commit, tag and publication.

Until then, keep work on feature branches, preserve the unmerged state of the current PR, and do not publish a stable release.
