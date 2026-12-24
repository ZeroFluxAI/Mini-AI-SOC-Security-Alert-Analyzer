# Local model workspace

This directory is reserved for operator-managed local AI model artifacts and task profiles. Model weights are intentionally not committed to GitHub: they can be large, licensed differently, and may contain custom fine-tuning data.

## Task-specific layout

| Directory | Intended work | Current status |
|---|---|---|
| \`alert-triage/\` | Explain a selected alert from minimized evidence | Implemented through the optional Phase 5 Ollama advisory endpoint |
| \`incident-summaries/\` | Summarize an incident timeline and evidence references | Reserved; not wired to an API endpoint |
| \`log-analysis/\` | Explain normalized host/syslog records and identify data gaps | Reserved; not wired to an API endpoint |
| \`detection-review/\` | Help analysts review proposed detection logic and false-positive cases | Reserved; must never auto-publish rules |
| \`ot-telemetry/\` | Explain passive OT flow metadata and protocol uncertainty | Reserved; must never issue controller commands |

Put operator-approved model files or Ollama Modelfiles in the relevant task directory. Keep model files local; the repository ignores common weight formats such as GGUF and Safetensors. Do not place customer logs, credentials, API keys or other evidence in this directory.

## Current integration

The active alert-advisory endpoint calls a locally managed Ollama service only when \`MINISOC_AI_ENABLED=1\`. It defaults to loopback \`http://127.0.0.1:11434\`, uses the model tag from \`MINISOC_OLLAMA_MODEL\` (default \`minisoc-ai\`), and remains disabled by default. Ollama manages its own model store; this workspace organizes optional source artifacts and task-specific Modelfiles. Placing a weight file here does not automatically load or activate it.

Use separate local Ollama model tags per task when those future task endpoints are implemented. AI output remains advisory, evidence-bounded and analyst-reviewed; it cannot create or close incidents, modify detections, execute commands, or control OT equipment.

See [the local AI advisory safety guide](../docs/LOCAL-AI-ADVISORY.md) for the existing endpoint's trust and privacy boundaries.
