# Mini SOC Center — CSV Analyst Console

This directory contains the original Streamlit analyst prototype. Its branding and scope are now aligned with Mini SOC Center and kept distinct from NexusAI.

## Run locally

From this directory:

```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m streamlit run app.py
```

The original dashboard starts in CSV analysis mode. Load one of the bundled sample fixtures or upload a UTF-8 CSV file.

For the persistent API-backed analyst console, start the root API in a separate terminal with API keys configured, then run:

    python -m streamlit run console.py

The console connects to the API, displays persisted events/assets/alerts/incidents/rules, supports alert and incident updates, and imports/evaluates the supported Sigma-style rule subset. It requires an API key with viewer or analyst permissions. Refresh is manual; it is not a live telemetry feed.

## CSV contract

Required columns:

`timestamp,event_id,source_type,event_type,source_ip,username,host,action,result,raw_message`

Ingestion limits are 5 MiB and 100,000 rows by default. Headers are trimmed and lowercased; malformed CSV, duplicate normalized headers, missing required columns and oversized inputs are rejected.

Invalid timestamps are retained as unknown-time evidence and excluded from time-window detections. Invalid IP addresses are normalized to `unknown`. Missing or duplicate event IDs are replaced so evidence rows remain uniquely addressable.

## Starter detections

- **AUTH-001:** at least five failed authentication events for one known account within five minutes.
- **WEB-001:** at least three failed/error HTTP requests from one known source IP within five minutes.

These are demonstration rules, not a complete detection catalogue. Findings require analyst validation.

## Optional local AI

The advisory feature calls Ollama only on `localhost` or a loopback IP. It sends at most 20 supporting rows, treats alert metadata and logs as untrusted input, and does not affect deterministic detections. Install and start Ollama separately, then make the `minisoc-ai` model available. If Ollama is offline, deterministic analysis continues.

## Limitations

This prototype does not collect live endpoint/network telemetry, does not connect to PLCs, does not persist triage notes across sessions and is not a multi-user SOC. Use the root API foundation for the next development stage. Do not expose the unauthenticated API or upload sensitive production logs.
