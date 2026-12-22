# CSV Analyst Prototype Architecture

`app.py` provides the Streamlit user interface. The `src/` modules provide bounded CSV ingestion, normalization, deterministic rules, evidence correlation, export helpers and optional local Ollama advice.

The UI stores loaded data, triage state and notes in Streamlit session state. This prototype does not persist those workflows to the root FastAPI/SQLite service. The API and the legacy dashboard are separate runtime paths until Phase 2 integration.

For the current platform architecture and trust boundaries, see [the repository architecture](../../docs/ARCHITECTURE.md).
