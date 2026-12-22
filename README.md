# Mini SOC Center

A lightweight, local-first defensive Security Operations Center for small IT and OT environments.

**Scope:** security event ingestion, normalization, detection, correlation, asset visibility, incident management, evidence and reporting. This project is not a web penetration-testing framework; that scope belongs to NexusAI.

## Safety principles
- Passive-by-default OT visibility. No PLC writes, active OT scans, or production control actions.
- Deterministic detections are authoritative; AI explanations are advisory and evidence-linked.
- Human approval is required for consequential response actions.
- Preserve source events and record provenance for investigations.
- No secrets, model weights, customer logs, or environment files in source control.

## Initial architecture
- FastAPI service and versioned API
- Normalized event model and validation
- SQLite for development/single-node deployments; PostgreSQL for shared deployments
- Detection rules and correlation services
- Incident and evidence lifecycle
- Pluggable collectors (Syslog, Windows, Linux, Suricata, optional Wazuh)
- React/TypeScript dashboard (planned)
- Optional local Ollama analyst (planned; never required for detection)

## Development
Python 3.11+ is recommended.

```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
pytest
uvicorn minisoc.api:app --reload
```

## Current status
This repository is being initialized as a safe, testable foundation. Integrations and production claims are not considered complete until implemented and verified with reproducible tests.

## Roadmap
See [docs/ROADMAP.md](docs/ROADMAP.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
