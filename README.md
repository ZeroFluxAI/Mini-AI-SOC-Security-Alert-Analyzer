# Mini SOC Center

**Release status:** pre-1.0 development. The ten-phase product roadmap must be completed and validated before a v1.0.0 release is considered. No stable release has been published. **Licence direction:** MIT selected by the owner, conditional on source-provenance and copyright verification; no repository-wide licence grant is made until that review is complete ([decision record](docs/LICENSING-AND-PROVENANCE.md)).

A local-first defensive security operations platform for small IT/OT environments, with an OT-aware inventory model and passive-by-default design.

**Product boundary:** Mini SOC handles telemetry ingestion, inventory, detections, investigations and reporting. NexusAI remains a separate authorized web-application testing project; it is not a dependency or feature set of this SOC.

## Current capabilities

### Event and asset foundation
- FastAPI service with validated, versioned event ingestion and bounded event queries.
- SQLite single-node persistence with idempotent event IDs and consistent backup support.
- IT/OT asset inventory with criticality, site, zone, network segment, manufacturer, model and protocol metadata, plus versioned analyst updates.
- Deterministic failed-authentication burst detection with supporting event IDs.

### Phase 2 operational SOC workflows
- API-key authentication with viewer, analyst, collector and administrator roles.
- Persistent alerts and incidents with lifecycle controls, version checks and audit records.
- RFC5424/RFC3164 syslog and normalized Windows/Linux host telemetry ingestion.
- Bounded Sigma-style YAML subset, versioned rule registry and evidence-linked evaluation; imported rules reject YAML aliases and excessive nesting.
- Hash-chained audit log, administrator-only metrics, managed collector enrollment/rotation/revocation and verified SQLite backup/restore.
- API-backed Streamlit analyst console.

The Sigma evaluator intentionally supports a documented subset; it is not full official Sigma-spec coverage. The deployment scope remains single-site/single-node.

### Phase 3 industrial OT visibility
- Passive OT flow ingestion and protocol-aware visibility for Modbus TCP, EtherNet/IP/CIP, S7comm, OPC UA, DNP3, BACnet/IP and IEC 104.
- Passive endpoint inventory enrichment, zone/conduit topology and evidence-linked review alerts.
- Normalized PLC, SCADA and engineering-workstation event ingestion.
- Zeek conn.log and Suricata EVE adapters, bounded one-shot forwarder and durable SQLite-spooled forwarder with acknowledgement-gated replay.
- Controlled software-lab harness for Zeek/Suricata-shaped records, authenticated API ingestion, simulated outage/recovery, duplicate replay and zero-loss assertions.
- Read-only OT visibility tab in the API-backed Streamlit console.

Linux host integration also detects Kali Linux, Parrot Security OS, BlackArch/Arch and Debian/Ubuntu families, resolves already-installed native tools, and can replay a local PCAP through the host's Zeek/Suricata binaries in offline-read mode. It never installs packages, starts live capture, transmits packets or contacts PLCs. See the [Linux platform support guide](docs/LINUX-PLATFORM-SUPPORT.md).

This is flow-metadata visibility, not deep packet inspection. It does not identify PLC read/write function codes, capture payloads or perform active discovery. CI software-lab results do not establish live daemon, physical PLC/SCADA or production capacity validation. See the [OT visibility guide](docs/OT-VISIBILITY.md), [software-lab validation report](docs/OT-SOFTWARE-VALIDATION-REPORT.md), and [detection/storage benchmark methodology](docs/DETECTION-BENCHMARKING.md).

### Phase 4 — Detection engineering and correlation
Phase 4 software implementation is complete for the current scope: the versioned catalog now covers authentication and existing passive OT detections; authentication correlation uses a bounded sliding window; and the authenticated API and analyst console expose evidence-linked alert timelines. Regression tests cover IT/OT event families, authorization, timeline retrieval and a 20,000-event unmatched workload. The synthetic benchmark records runtime, SQLite footprint, backup integrity and Python-traced peak allocation (not process RSS). Deployment-specific capacity benchmarking remains a release gate. See [phase definitions](docs/PHASES.md).

### Phase 5 — Optional local AI analyst
- Analyst-triggered, authenticated loopback Ollama workflows for alert explanations, incident summaries and bounded analyst questions over explicitly selected events.
- Disabled by default; each request is bounded to 20 normalized evidence events and excludes raw event payloads.
- AI output is not persisted and cannot alter alerts, incidents, rules or OT systems.
- CI includes loopback HTTP protocol-stub tests for request bounds and oversized-response rejection; live local-model validation remains pending. See the [local AI advisory safety guide](docs/LOCAL-AI-ADVISORY.md).

Task-specific local model workspace directories are provided under `local-models/` for alert triage, incident summaries, log analysis, detection review and OT telemetry. Alert triage and incident summaries are API-integrated; the other task profiles remain reserved. Model weights and caches are ignored by Git; Ollama manages its own model store. See [local model workspace guidance](local-models/README.md).

### Phase 6 — Incident response and case management
- Persistent incident lifecycle, assignment, severity and evidence references.
- Append-only analyst notes in the hash-chained audit log, case activity timeline and JSON case report export.
- Manual account-compromise, endpoint-malware and OT-anomaly playbooks with audited approval decisions; approval does not execute actions.
- No automated containment or response actions. See the [incident case management guide](docs/INCIDENT-CASE-MANAGEMENT.md).

### Phase 7 — Vulnerability and configuration management
- Asset-linked vulnerability and configuration findings can be imported through authenticated bounded JSON, CSV and SARIF 2.1.0 APIs; SARIF artifacts require an explicit URI-to-asset mapping.
- Deterministic deduplication, severity, source IDs, remediation guidance, assigned owner and versioned remediation status are tracked.
- No active scanning or endpoint/configuration changes. Live scanner API connectors and continuous baseline collection remain open. See the [finding import guide](docs/FINDINGS-IMPORT.md).

### Phase 8 — Industrial dashboard
- API-backed dashboard includes collector heartbeat/status, passive OT protocol distribution, zone communication, OT device logs and OT inventory.
- Protocol and zone filters plus 1-hour, 24-hour, 7-day and all-returned-record time windows help analysts narrow the latest 500 stored OT flow records.
- A display-only heartbeat threshold classifies active collectors as healthy, stale, never seen or timestamp-invalid; it does not create incidents or prove packet coverage.
- Manual refresh is explicit; durable staleness alerts, saved filters and topology visualization remain open. See the [industrial dashboard guide](docs/INDUSTRIAL-DASHBOARD.md).

### Phase 9 — Enterprise security and reliability
- Existing RBAC, collector credential lifecycle, audit chain, request limits, optional rate limiting, backup/restore and preflight checks are supplemented by API response security headers.
- Dependabot checks root Python dependencies, the legacy dashboard requirements and GitHub Actions weekly.
- CI audits installed dependencies with `pip-audit`, scans maintained and legacy Python source with Bandit, and runs CodeQL `security-extended` analysis on pushes and pull requests.
- File-backed SQLite databases and OT forwarder spools are created with owner-only POSIX permissions; database/spool symlink paths are rejected. Verified restore rejects existing destination paths and publishes a validated temporary database atomically.
- JSON, CSV and SARIF finding imports are committed as a single transaction with their audit records.
- Both Ollama clients disable environment proxies, refuse HTTP redirects and enforce bounded responses so local evidence is not forwarded to redirected endpoints. The Streamlit API console and Python Linux/OT forwarders also bypass ambient proxies; the Windows forwarder uses a direct HTTP client with proxy and redirect handling disabled.
- Incident Markdown exports escape untrusted alert/evidence text and cap rendered evidence at 1,000 rows to prevent markup injection and oversized reports.
- Added an illustrative Nginx TLS reverse-proxy template with edge request/connection limits; CI validates Nginx syntax, temporary-certificate HTTPS proxying and the 8 MiB edge limit. Production TLS/firewall validation, SSO/MFA, retention enforcement, distributed rate limiting and multi-process database reliability remain open.

### Phase 10 — Deployment and operations
- Added a loopback-only, least-privilege systemd API service example, placeholder-only environment template and installation/rollback runbook.
- Existing read-only preflight, health checks, verified SQLite backup/restore and clean-wheel CI smoke test support single-node deployment.
- CI now installs the built wheel with dependencies, starts the API, and checks health, authentication and asset reads; it also runs `systemd-analyze verify` on the unit. Real target-host systemd start/stop, upgrade/rollback, production proxy/TLS and operational monitoring drills remain required before production use. See the [deployment operations guide](docs/DEPLOYMENT-OPERATIONS.md).

### Existing CSV analyst prototype
The `mini-ai-soc/` directory retains the earlier Streamlit analyst interface and sample CSV fixtures. Optional Ollama advice is loopback-only and does not influence deterministic detections.

### Kali tool orchestration
- A PowerShell module can open a Kali session over SSH or WSL, list available tools and run named defensive profiles.
- The bridge's exported commands, fixed profile allowlist, SSH argument quoting, invalid-input rejection and WSL argument construction are tested with mocked transports on Windows PowerShell 5.1 and PowerShell 7; no real SSH/WSL session is claimed by those unit tests.
- Initial profiles cover read-only host posture (Lynis, ss, journalctl), endpoint inventory (osquery), ClamAV detection-only malware scanning, Trivy filesystem scanning, and offline PCAP analysis (Zeek, Suricata, TShark).
- Tool execution uses fixed argument templates, no shell invocation, evidence-root path checks, timeouts and bounded output artifacts. Tools are not silently installed.
- Small deployments remain deterministic and AI-free; larger local deployments can use loopback-only Ollama; industrial deployments can opt into local-plus-remote AI using an HTTPS allowlisted OpenAI-compatible endpoint and explicit evidence-transfer consent.
- The AI reviews bounded tool-output excerpts and remains advisory; autonomous browsing, model-generated shell commands and remediation are intentionally not enabled.
- See [Kali tool orchestration guide](docs/KALI-TOOL-ORCHESTRATION.md). The PowerShell orchestration module passes mocked-transport validation on Windows PowerShell 5.1 and 7. A real authenticated SSH/WSL session to an operator-managed Kali host, including installed-tool execution and evidence review, remains a deployment acceptance test.

## Safety and deployment boundary
- OT asset records are descriptive only. No PLC writes, active OT scans or control actions are implemented.
- Deterministic rules are authoritative; optional AI text is advisory and must be analyst-validated.
- Protected API routes fail closed when no API keys are configured.
- The API rejects request bodies larger than 8 MiB and ambiguous Content-Length / Transfer-Encoding framing. An optional in-process token-bucket limiter can be enabled with environment settings; remote deployments still require proxy-level rate/concurrency controls and TLS.
- The API does not provide TLS. Keep it bound to loopback or place it behind a correctly configured TLS reverse proxy and network firewall.
- SQLite is for local single-node use. Shared/multi-site deployments require a separately tested PostgreSQL profile.
- This release line is single-customer/single-site. Do not place multiple customers in one shared instance; tenant isolation is not implemented.
- SQLite growth is capped by `MINISOC_MAX_DB_BYTES` (default 5 GiB; set to `0` only to disable). This is a storage ceiling, not a retention policy or per-collector quota.
- Viewer event and timeline responses omit host/message/raw evidence. Analysts/admins use the audited single-event evidence endpoint when full evidence is required.
- Do not upload customer logs, secrets, API keys or environment files to source control.
- See the [security product gate](docs/SECURITY-PRODUCT-GATE.md) for applied hardening, verification limits and remaining release blockers.

## Development

Python 3.11+ (reproducible setup with the committed lock):

```bash
python -m pip install uv==0.14.0
uv sync --all-extras --locked
```

Or install with pip for a non-locked editable development environment:

```bash
python -m venv .venv
python -m pip install -e ".[dev,dashboard,agents]"
python -m minisoc.preflight
python -m minisoc.platform_tools --json
python tools/ot_native_sensor_replay.py --help
pytest
ruff check src tests agents tools
python tools/ot_lab_harness.py --records 1000 --batch-size 100 --format both
```

Generate separate random keys for administrators, analysts, viewers and collectors. Example PowerShell setup (replace values with independently generated secrets):

```powershell
$env:MINISOC_API_TOKENS = "REPLACE_WITH_32_PLUS_CHAR_ADMIN_KEY=admin:local-admin,REPLACE_WITH_32_PLUS_CHAR_ANALYST_KEY=analyst:analyst-01,REPLACE_WITH_32_PLUS_CHAR_VIEWER_KEY=viewer:read-only,REPLACE_WITH_32_PLUS_CHAR_COLLECTOR_KEY=collector:edge-gateway-01"
uvicorn minisoc.api:app --host 127.0.0.1 --port 8765
```

## Delivery status

The ten-phase roadmap is the product delivery plan. Phases 1, 2, 4, 6, 7 and 8 are complete for their documented software scopes. Phase 3 software scope includes passive adapters, durable spool/replay, controlled software-lab loss accounting, read-only native Linux tool discovery for Kali/Parrot/BlackArch and offline PCAP replay tooling; physical sensor daemons, PLC/SCADA equipment, sensor outage drills and target-hardware capacity remain unvalidated external gates. Phase 5 includes disabled-by-default loopback Ollama workflows for alert explanations, incident summaries and bounded analyst queries; alert triage and incident summaries are API-integrated, other model profiles remain reserved, and live Ollama model acceptance remains pending. Phase 9 includes API hardening and security workflows; production TLS/firewall validation, approved retention enforcement, identity assurance and multi-process reliability remain open. Phase 10 includes package build/install/API smoke checks and deployment templates; target-host service start/stop, upgrade/rollback and monitoring drills remain open. Candidate branch `hardening/reaudit-20261225` at final candidate head `6954025e456730a1f7fcc8d1e95af405f3d30ecd` passed CI run [51776062854 (run 1255)](https://github.com/ZeroFluxAI/Mini-AI-SOC-Security-Alert-Analyzer/actions/runs/51776062854): 357 tests on each of Python 3.11, 3.12 and 3.13, Ruff, package build/install/API smoke, Linux native-tool discovery and offline replay CLI checks, controlled OT software-lab harness, synthetic detection/storage benchmark, PowerShell bridge tests, dependency audit and Bandit. CodeQL run [51773113284 (run 261)](https://github.com/ZeroFluxAI/Mini-AI-SOC-Security-Alert-Analyzer/actions/runs/51773113284) completed successfully. Full-history TruffleHog candidate scan [run 150](https://github.com/ZeroFluxAI/Mini-AI-SOC-Security-Alert-Analyzer/actions/runs/51776062773) reported zero verified and zero unverified findings in the latest commits; all-ref aggregate scan [run 116](https://github.com/ZeroFluxAI/Mini-AI-SOC-Security-Alert-Analyzer/actions/runs/51774287199) completed successfully. The preceding detailed all-ref report found zero verified secrets and four exact allowlisted unverified test-fixture findings; no candidate values were printed. No stable release is authorized.

The [Final Acceptance Playbook](docs/FINAL-ACCEPTANCE-PLAYBOOK.md) now provides live Ollama and native Linux acceptance scripts, a manual self-hosted runner workflow, deployment recovery drill, retention approval record and independent penetration-test scope. These procedures are not evidence that the external tests have already been run. The v1.0.0 release checklist records the remaining publication gates. Work remains on `hardening/reaudit-20261225`; draft PR #2 is unmerged and targets the security-product-gate branch, not `main`. Do not interpret the CI software harness as physical OT, target-hardware or production certification.

See [final acceptance playbook](docs/FINAL-ACCEPTANCE-PLAYBOOK.md), [retention owner approval](docs/RETENTION-OWNER-APPROVAL.md), [independent penetration test scope](docs/PENETRATION-TEST-SCOPE.md), [dependency lock guidance](docs/DEPENDENCY-LOCK.md), [phase definitions](docs/PHASES.md), [OT physical-lab acceptance plan](docs/OT-PHYSICAL-LAB-ACCEPTANCE-PLAN.md), [backup/restore runbook](docs/BACKUP-RESTORE-RUNBOOK.md), [event-retention design](docs/EVENT-RETENTION-POLICY-DESIGN.md), [deployment preflight](docs/DEPLOYMENT-PREFLIGHT.md), [roadmap](docs/ROADMAP.md), [architecture](docs/ARCHITECTURE.md), [security configuration](docs/SECURITY.md), [collector guide](docs/COLLECTORS.md), [asset inventory guide](docs/ASSET-INVENTORY.md), [deployment guide](docs/DEPLOYMENT.md), [security review](docs/SECURITY-REVIEW.md) and [OT visibility guide](docs/OT-VISIBILITY.md).
