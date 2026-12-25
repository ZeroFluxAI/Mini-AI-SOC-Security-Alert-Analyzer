# Analyst query model workspace

Status: implemented for bounded, analyst-triggered evidence questions.

API: `POST /api/v1/ai/analyst-query`

The analyst submits one question (8–500 characters) and 1–20 unique event IDs. The API rejects missing events, applies per-principal rate/concurrency limits, sends only selected normalized evidence to loopback Ollama, and validates that model claims cite the supplied event IDs. The generated response is advisory-only and is not persisted. Audit records store the model and evidence count, not the question text.

Model selection: `MINISOC_OLLAMA_QUERY_MODEL` (falls back to `MINISOC_OLLAMA_MODEL`, then `minisoc-ai`).

The question and event content are untrusted prompt data. This workflow does not execute queries, SQL, commands, playbooks or OT actions.
