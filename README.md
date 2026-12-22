# Mini SOC Center

A local-first defensive security operations platform for small IT environments, with an OT-aware inventory model and passive-by-default design.

**Product boundary:** Mini SOC handles telemetry ingestion, inventory, detections, investigations and reporting. NexusAI remains a separate authorized web-application testing project; it is not a dependency or feature set of this SOC.

## What exists today

### API foundation
- FastAPI service with validated, versioned event ingestion and bounded event queries.
- SQLite single-node event persistence with idempotent event IDs.
- Small-environment asset inventory with IT/OT classification, criticality, hostname and IP metadata.
- Deterministic failed-authentication burst detection with supporting event IDs.
- Health endpoint and isolated test app/store factory.

### Existing CSV analyst prototype
The `mini-ai-soc/` directory retains the earlier Streamlit analyst interface and sample CSV fixtures. Its ingestion and normalization pipeline has been hardened, detection rules now exclude invalid timestamps and only count failed web requests, CSV exports neutralize formula-leading cells, and the optional Ollama advisory is loopback-only and evidence-bounded.

The Streamlit prototype still uses session-state triage and is not yet a persistent multi-user SOC console. It must not be described as real-time monitoring.

## Safety and deployment boundary
- OT asset records are descriptive only. No PLC writes, active OT scans, or control actions are implemented.
- Deterministic rules are authoritative; optional AI text is advisory and must be analyst-validated.
- The current API has **no authentication or authorization**. Bind it to loopback for local development only; do not expose it to a LAN or the internet.
- SQLite is for local single-node use. Shared/multi-site deployments require a separately tested PostgreSQL profile.
- Do not upload customer logs, secrets, model weights or environment files to source control.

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

Run the local development API:

```bash
uvicorn minisoc.api:app --host 127.0.0.1 --port 8765
```

Run the legacy CSV dashboard from its own directory:

```bash
cd mini-ai-soc
python -m streamlit run app.py
```

## Delivery status

**Phase 1 local foundation is complete.** The GitHub Actions matrix passed on Python 3.11, 3.12 and 3.13, including API, CSV pipeline, local-AI boundary and headless dashboard smoke tests. This is a development foundation, not a production/industrial deployment certification: authentication, live collectors, persistent incident workflows and live environment validation remain future work.

See [Phase definitions](docs/PHASES.md), [roadmap](docs/ROADMAP.md) and [architecture](docs/ARCHITECTURE.md).
