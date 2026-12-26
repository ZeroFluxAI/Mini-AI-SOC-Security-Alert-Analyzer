# Local model workspace

This directory contains operator-managed, task-specific local AI profiles. **Model weights are not stored in GitHub.** They can be large, have separate licence terms, and may contain custom training data.

## Task-specific directories

| Directory | Intended task | Integration status |
|---|---|---|
| `alert-triage/` | Explain one selected alert using minimized evidence | Implemented through the optional analyst-triggered Ollama advisory |
| `incident-summaries/` | Summarize an incident timeline and linked evidence | Implemented through analyst-triggered `POST /api/v1/incidents/{id}/ai-summary` |
| `analyst-queries/` | Ask a bounded question about explicitly selected events | Implemented through analyst-triggered `POST /api/v1/ai/analyst-query` |
| `log-analysis/` | Explain normalized host/syslog records and collection gaps | Reserved; no API endpoint yet |
| `detection-review/` | Review detection logic and false-positive cases | Reserved; cannot publish rules |
| `ot-telemetry/` | Explain passive OT flow metadata and protocol uncertainty | Reserved; cannot issue controller commands |

Place only operator-approved Modelfiles, profile notes or local model artifacts in the relevant directory. Keep weights in local storage; common model formats and task-local weight/cache directories are ignored by Git. Do not store customer telemetry, evidence, secrets or API keys here.

## Current Ollama integration

The alert-advisory and incident-summary endpoints use local Ollama only when `MINISOC_AI_ENABLED=1`. They default to `http://127.0.0.1:11434`; alert triage uses `MINISOC_OLLAMA_MODEL` and incident summaries use `MINISOC_OLLAMA_INCIDENT_MODEL`, both defaulting to `minisoc-ai`. The evidence-scoped analyst query uses `MINISOC_OLLAMA_QUERY_MODEL`, also defaulting to `minisoc-ai`. Ollama manages the actual model store; placing a GGUF or other weight file in this workspace does not automatically import or activate it.

Use separate Ollama model tags for other task profiles only when their corresponding endpoints are implemented and tested. AI output remains advisory, evidence-bounded and analyst-reviewed; it cannot create or close incidents, modify detections, execute commands or control OT equipment.

See [the local AI advisory safety guide](../docs/LOCAL-AI-ADVISORY.md).


## Small local-model evaluation candidate

The operator has a local copy of **`Llama-3.2-1B-Instruct-BF16`** and intends to evaluate small instruction models for local SOC assistance. This is a candidate for local testing only; it has **not** been verified against this repository's live API workflows or accepted as a production model.

- Keep the model weights in the local runtime's model store or an ignored local directory. Do not commit BF16 weights, GGUF files, tokenizer assets, caches or downloaded model snapshots.
- Record the exact upstream model repository, immutable revision, model-file SHA-256, model licence and runtime/version in the local test report before using it.
- Use synthetic alerts and fabricated IT/OT events for initial prompt-injection, evidence-grounding, malformed-output, timeout and offline tests. Do not use customer logs or secrets.
- Compare the model output against the original evidence. A small model may omit context, invent explanations or fail to follow the structured output contract; model size alone is not a quality or safety guarantee.
- If this is an abliterated/uncensored derivative, treat that as an additional risk factor: do not assume refusal behavior or safety alignment. Keep it isolated, advisory-only and unable to execute tools or change SOC state.
- The existing Mini SOC integration currently targets a loopback Ollama HTTP endpoint. A model file downloaded for a different runtime is not automatically compatible; convert/import it only through that runtime's documented process and only after checking the model's licence.

The local acceptance script and the three API workflows must be run against the actual installed model before claiming live model acceptance. CI protocol-stub tests are not a substitute for that run.
