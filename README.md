# Mini SOC Center

**Release status:** pre-1.0 development. The ten-phase product roadmap must be completed and validated before a v1.0.0 release is considered. No stable release has been published.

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
- Bounded Sigma-style YAML subset, versioned rule registry and evidence-linked evaluation.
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

This is flow-metadata visibility, not deep packet inspection. It does not identify PLC read/write function codes, capture payloads or perform active discovery. CI software-lab results do not establish live daemon, physical PLC/SCADA or production capacity validation. See the [OT visibility guide](docs/OT-VISIBILITY.md), [software-lab validation report](docs/OT-SOFTWARE-VALIDATION-REPORT.md), and [detection/storage benchmark methodology](docs/DETECTION-BENCHMARKING.md).

### Phase 4 — Detection engineering and correlation
Phase 4 software implementation is complete for the current scope: the versioned catalog now covers authentication and existing passive OT detections; authentication correlation uses a bounded sliding window; and the authenticated API and analyst console expose evidence-linked alert timelines. Regression tests cover IT/OT event families, authorization, timeline retrieval and a 20,000-event unmatched workload. Deployment-specific capacity benchmarking remains a release gate. See [phase definitions](docs/PHASES.md).

### Phase 5 — Optional local AI analyst
- Analyst-triggered, authenticated advisory endpoint backed by a loopback-only Ollama service.
- Disabled by default; bounded to 20 normalized evidence events and excludes raw event payloads.
- AI output is not persisted and cannot alter alerts, incidents, rules or OT systems.
- CI passes on Python 3.11–3.13; live local-model validation remains pending. See the [local AI advisory safety guide](docs/LOCAL-AI-ADVISORY.md).

### Phase 6 — Incident response and case management
- Persistent incident lifecycle, assignment, severity and evidence references.
- Append-only analyst notes in the hash-chained audit log, case activity timeline and JSON case report export.
- Manual account-compromise, endpoint-malware and OT-anomaly playbooks with audited approval decisions; approval does not execute actions.
- No automated containment or response actions. See the [incident case management guide](docs/INCIDENT-CASE-MANAGEMENT.md). See the [incident case management guide](docs/INCIDENT-CASE-MANAGEMENT.md).

### Phase 7 — Vulnerability and configuration management
- Asset-linked vulnerability and configuration findings can be imported through authenticated bounded JSON and CSV APIs.
- Deterministic deduplication, severity, source IDs, remediation guidance, assigned owner and versioned remediation status are tracked.
- No active scanning or endpoint/configuration changes. Scanner connectors and continuous baseline collection remain open. See the [finding import guide](docs/FINDINGS-IMPORT.md).

### Phase 8 — Industrial dashboard
- API-backed dashboard includes collector heartbeat/status, passive OT protocol distribution, zone communication, OT device logs and OT inventory.
- Protocol and zone filters help analysts narrow stored OT flow evidence.
- Manual refresh is explicit; sensor heartbeat is not presented as proof of complete coverage. Advanced time windows, stale-sensor alerting and topology visualization remain open. See the [industrial dashboard guide](docs/INDUSTRIAL-DASHBOARD.md).

### Phase 9 — Enterprise security and reliability
- Existing RBAC, collector credential lifecycle, audit chain, request limits, optional rate limiting, backup/restore and preflight checks are supplemented by API response security headers.
- Dependabot checks Python and GitHub Actions dependencies weekly.
- TLS/reverse-proxy validation, SSO/MFA, retention enforcement, distributed rate limiting and multi-process database reliability remain open.

### Phase 10 — Deployment and operations
- Added a loopback-only, least-privilege systemd API service example, placeholder-only environment template and installation/rollback runbook.
- Existing read-only preflight, health checks, verified SQLite backup/restore and clean-wheel CI smoke test support single-node deployment.
- Clean-host, upgrade/rollback, proxy/TLS and operational monitoring drills remain required before production use. See the [deployment operations guide](docs/DEPLOYMENT-OPERATIONS.md).

### Linux host-native security tools

Mini SOC now detects Kali Linux, Parrot Security OS, BlackArch and compatible Debian/Arch hosts. It resolves existing Zeek, Suricata, tcpdump, TShark and supporting utilities from the host PATH and can inspect the local apt/dpkg or pacman package database. It does not bundle or silently download/install system tools. See [Linux platform support](docs/LINUX-PLATFORM-SUPPORT.md).

Run the read-only discovery:

```bash
python -m minisoc.platform_tools
python -m minisoc.platform_tools --json
python -m minisoc.platform_tools --require zeek --require suricata
```

The offline PCAP replay utility invokes the locally installed Zeek and Suricata binaries in read-file mode. It does not open a live capture interface, transmit traffic or connect to the Mini SOC API:

```bash
python tools/ot_native_sensor_replay.py --pcap ./approved-lab-capture.pcap --format both
```

A Suricata replay requires an existing local `suricata.yaml`; provide it with `--suricata-config`. The replay validates real local binaries and generated log output, but it is not a physical OT lab acceptance test.

### Task-specific local AI model workspace

The `local-models/` directory separates optional local artifacts and profiles by task: `alert-triage/`, `incident-summaries/`, `log-analysis/`, `detection-review/` and `ot-telemetry/`. Model weights are intentionally excluded from Git. Ollama keeps its own active model store; this workspace does not automatically import or download weights.

Only alert triage is currently connected to the authenticated, analyst-triggered Ollama advisory endpoint. The other task folders are reserved for future integrations and must not be represented as active models. AI remains disabled by default, loopback-only and advisory; deterministic detections stay authoritative. See [local model workspace](local-models/README.md) and [AI advisory safety guide](docs/LOCAL-AI-ADVISORY.md).

### Existing CSV analyst prototype
The `mini-ai-soc/` directory retains the earlier Streamlit analyst interface and sample CSV fixtures. Optional Ollama advice is loopback-only and does not influence deterministic detections.

## Safety and deployment boundary
- OT asset records are descriptive only. No PLC writes, active OT scans or control actions are implemented.
- Deterministic rules are authoritative; optional AI text is advisory and must be analyst-validated.
- Protected API routes fail closed when no API keys are configured.
- The API rejects request bodies larger than 8 MiB and ambiguous Content-Length / Transfer-Encoding framing. An optional in-process token-bucket limiter can be enabled with environment settings; remote deployments still require proxy-level rate/concurrency controls and TLS.
- The API does not provide TLS. Keep it bound to loopback or place it behind a correctly configured TLS reverse proxy and network firewall.
- SQLite is for local single-node use. Shared/multi-site deployments require a separately tested PostgreSQL profile.
- Do not upload customer logs, secrets, API keys or environment files to source control.

## Development

Python 3.11+:

```bash
python -m venv .venv
python -m pip install -e ".[dev,dashboard,agents]"
python -m minisoc.preflight
python -m minisoc.platform_tools --json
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

The ten-phase roadmap is the product delivery plan. Phases 1, 2 and 6 are complete for their documented scopes; Phases 3, 4, 5, 7, 8, 9 and 10 still have software, integration or external acceptance gates. Phase 3 software implementation and controlled CI software-lab validation are complete; live sensor-daemon, physical PLC/SCADA and target-hardware acceptance remain open isolated-lab gates. Phase 4 software implementation is complete for its documented scope; deployment-specific capacity certification remains open. Phase 5 local AI advisory integration is implemented and CI-validated; live local-model validation remains pending. Cross-cutting API hardening includes an 8 MiB streamed API request-body cap, HTTP framing validation, an optional in-process rate limiter, configurable database path, private verified backup/restore files and a read-only deployment preflight; managed scheduling, approved retention enforcement, reverse-proxy validation and target-host sign-off remain open.

The v1.0.0 release checklist records the remaining publication gates. Work remains on the feature branch and the pull request is unmerged. Do not interpret the CI software harness as physical OT, target-hardware or production certification.

See [phase definitions](docs/PHASES.md), [OT physical-lab acceptance plan](docs/OT-PHYSICAL-LAB-ACCEPTANCE-PLAN.md), [backup/restore runbook](docs/BACKUP-RESTORE-RUNBOOK.md), [event-retention design](docs/EVENT-RETENTION-POLICY-DESIGN.md), [deployment preflight](docs/DEPLOYMENT-PREFLIGHT.md), [roadmap](docs/ROADMAP.md), [architecture](docs/ARCHITECTURE.md), [security configuration](docs/SECURITY.md), [collector guide](docs/COLLECTORS.md), [asset inventory guide](docs/ASSET-INVENTORY.md), [deployment guide](docs/DEPLOYMENT.md), [security review](docs/SECURITY-REVIEW.md) and [OT visibility guide](docs/OT-VISIBILITY.md).
