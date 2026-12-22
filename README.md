# Mini SOC Center

A local-first defensive security operations platform for small IT environments, with an OT-aware inventory model and passive-by-default design.

**Product boundary:** Mini SOC handles telemetry ingestion, inventory, detections, investigations and reporting. NexusAI remains a separate authorized web-application testing project; it is not a dependency or feature set of this SOC.

## Current capabilities

### Event and asset foundation
- FastAPI service with validated, versioned event ingestion and bounded event queries.
- SQLite single-node persistence with idempotent event IDs and consistent backup support.
- IT/OT asset inventory with criticality, site, zone, network segment, manufacturer, model and protocol metadata, plus versioned analyst updates.
- Deterministic failed-authentication burst detection with supporting event IDs.

### Phase 2 operational SOC workflows
- API-key authentication with viewer, analyst, collector and administrator roles.
- Collector keys can be bound to a named source identity; collectors can ingest but cannot browse the global event store or admin audit.
- Persistent alerts with acknowledgement, suppression and closure states, version checks and audit records.
- Persistent incident creation, assignment, investigation lifecycle and optimistic concurrency.
- RFC5424/RFC3164 syslog message parser and authenticated syslog ingestion endpoint.
- Normalized Windows/Linux host telemetry contracts, authenticated ingestion endpoint and optional one-shot journald/Windows Security forwarder examples. Managed services and live Windows validation are not included.
- Bounded Sigma-style YAML subset import with boolean, negation, parentheses, threshold, CIDR, exists and all-value modifier support, versioned rule registry, enable/disable suppression and evidence-linked evaluation.
- Hash-chained audit log with integrity verification, administrator-only aggregate Prometheus metrics and a verified SQLite backup CLI.

The Sigma evaluator intentionally supports a limited, documented condition/modifier subset; it is not full official Sigma-spec coverage. Phase 2 is complete for the documented single-site, single-node scope. Managed collector enrollment and key rotation/revocation are available; human SSO, tenant/site isolation, a live syslog daemon and built-in TLS termination are not included.

### Phase 3 industrial OT visibility
- Passive OT flow ingestion from trusted collector identities; bounded batches and idempotent flow IDs.
- Protocol-aware visibility for Modbus TCP, EtherNet/IP/CIP, S7comm, OPC UA, DNP3, BACnet/IP and IEC 104.
- Passive service-endpoint inventory enrichment with unverified classification and criticality labels; analyst-managed fields are preserved.
- Sensor-supplied zone/conduit topology and evidence-linked cross-zone review alerts.
- Normalized PLC, SCADA and engineering-workstation event ingestion with conservative analyst-review detections.
- Fixture-tested Zeek conn.log and Suricata EVE flow adapters, plus a bounded JSONL forwarder.
- Read-only OT visibility tab in the API-backed Streamlit console.

This is flow-metadata visibility, not deep packet inspection. It does not identify PLC read/write function codes, capture payloads or perform active discovery. Live sensor lab integration and representative OT capacity/failure-mode benchmarks remain separate validation gates. See [OT visibility guide](docs/OT-VISIBILITY.md).

### Existing CSV analyst prototype
The `mini-ai-soc/` directory retains the earlier Streamlit analyst interface and sample CSV fixtures. Its ingestion and normalization pipeline has bounded file/row limits, invalid timestamp handling, deterministic starter rules, evidence-linked findings and safer exports. Optional Ollama advice is loopback-only and does not influence deterministic detections.

The original CSV prototype still uses session-state triage. A separate API-backed Streamlit console is available at `mini-ai-soc/console.py`; it reads and updates persistent API records using the authenticated analyst role. Neither UI collects live endpoint/network telemetry by itself.

## Safety and deployment boundary
- OT asset records are descriptive only. No PLC writes, active OT scans or control actions are implemented.
- Deterministic rules are authoritative; optional AI text is advisory and must be analyst-validated.
- Protected API routes fail closed when no API keys are configured. Configure `MINISOC_API_TOKENS` before use.
- The API does not provide TLS. Keep it bound to loopback or place it behind a correctly configured TLS reverse proxy and network firewall.
- SQLite is for local single-node use. Shared/multi-site deployments require a separately tested PostgreSQL profile.
- Do not upload customer logs, secrets, API keys or environment files to source control.

## Development

Python 3.11+:

```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev,dashboard]"
pytest
ruff check src tests
```

Generate separate random keys for administrators, analysts, viewers and collectors. Example PowerShell setup (replace values with independently generated secrets):

```powershell
$env:MINISOC_API_TOKENS = "REPLACE_WITH_32_PLUS_CHAR_ADMIN_KEY=admin:local-admin,REPLACE_WITH_32_PLUS_CHAR_ANALYST_KEY=analyst:analyst-01,REPLACE_WITH_32_PLUS_CHAR_VIEWER_KEY=viewer:read-only,REPLACE_WITH_32_PLUS_CHAR_COLLECTOR_KEY=collector:edge-gateway-01"
uvicorn minisoc.api:app --host 127.0.0.1 --port 8765
```

Send the key in the `X-SOC-Token` header. Keys are loaded at process startup; rotate by updating the environment and restarting the service. See [security configuration](docs/SECURITY.md) and [collector guide](docs/COLLECTORS.md).

Run the legacy CSV dashboard from its own directory:

```bash
cd mini-ai-soc
python -m streamlit run app.py
```

## Delivery status

**Phase 1 local foundation is complete**, with CI passing on Python 3.11, 3.12 and 3.13. Phase 2 is implemented on `feature/phase-2-operational-soc`. Phase 3 code implementation is on `feature/phase-3-industrial-visibility`; live sensor integration and representative OT lab validation remain open. Neither feature branch has been merged into `main`.

See [phase definitions](docs/PHASES.md), [roadmap](docs/ROADMAP.md), [architecture](docs/ARCHITECTURE.md), [security configuration](docs/SECURITY.md), [collector guide](docs/COLLECTORS.md) and [asset inventory guide](docs/ASSET-INVENTORY.md) and [local deployment guide](docs/DEPLOYMENT.md) and [Phase 2 security review](docs/SECURITY-REVIEW.md) and [Phase 3 OT visibility guide](docs/OT-VISIBILITY.md).
