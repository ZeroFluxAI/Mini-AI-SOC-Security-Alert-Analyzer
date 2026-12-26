# Alert triage model workspace

This directory is wired to the alert-advisory endpoint. Incident summaries use the separate `incident-summaries/` workspace; analyst questions use `analyst-queries/`. The optional analyst-triggered advisory uses the local Ollama model tag configured by \`MINISOC_OLLAMA_MODEL\` (default: \`minisoc-ai\`). It is disabled unless \`MINISOC_AI_ENABLED=1\`.

Keep any operator-managed GGUF file, Ollama Modelfile or model notes in this directory. Do not commit model weights. AI text is advisory and must be checked against the original event evidence.
