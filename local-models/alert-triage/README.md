# Alert triage model workspace

This is the only task directory currently wired to the SOC API. The optional analyst-triggered advisory uses the local Ollama model tag configured by \`MINISOC_OLLAMA_MODEL\` (default: \`minisoc-ai\`). It is disabled unless \`MINISOC_AI_ENABLED=1\`.

Keep any operator-managed GGUF file, Ollama Modelfile or model notes in this directory. Do not commit model weights. AI text is advisory and must be checked against the original event evidence.
