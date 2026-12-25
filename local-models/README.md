# Local model workspace

This directory contains operator-managed, task-specific local AI profiles. **Model weights are not stored in GitHub.** They can be large, have separate licence terms, and may contain custom training data.

## Task-specific directories

| Directory | Intended task | Integration status |
|---|---|---|
| `alert-triage/` | Explain one selected alert using minimized evidence | Implemented through the optional analyst-triggered Ollama advisory |
| `incident-summaries/` | Summarize an incident timeline and evidence references | Reserved; no API endpoint yet |
| `log-analysis/` | Explain normalized host/syslog records and collection gaps | Reserved; no API endpoint yet |
| `detection-review/` | Review detection logic and false-positive cases | Reserved; cannot publish rules |
| `ot-telemetry/` | Explain passive OT flow metadata and protocol uncertainty | Reserved; cannot issue controller commands |

Place only operator-approved Modelfiles, profile notes or local model artifacts in the relevant directory. Keep weights in local storage; common model formats and task-local weight/cache directories are ignored by Git. Do not store customer telemetry, evidence, secrets or API keys here.

## Current Ollama integration

The active alert-advisory endpoint uses the local Ollama service only when `MINISOC_AI_ENABLED=1`. It defaults to `http://127.0.0.1:11434` and uses `MINISOC_OLLAMA_MODEL` (default `minisoc-ai`). Ollama manages the actual model store; placing a GGUF or other weight file in this workspace does not automatically import or activate it.

Use separate Ollama model tags for other task profiles only when their corresponding endpoints are implemented and tested. AI output remains advisory, evidence-bounded and analyst-reviewed; it cannot create or close incidents, modify detections, execute commands or control OT equipment.

See [the local AI advisory safety guide](../docs/LOCAL-AI-ADVISORY.md).
