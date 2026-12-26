# Incident summaries

Status: implemented for analyst-triggered, local-only summaries.

API: `POST /api/v1/incidents/{incident_id}/ai-summary`

The endpoint loads only the incident's linked event IDs and linked alert evidence, bounds the evidence to 20 events, redacts sensitive fields through the shared advisory prompt builder, and sends the request to the configured loopback Ollama service. It requires the analyst role and `MINISOC_AI_ENABLED=1`. The output is validated against the same evidence-ID contract as alert triage, returned as advisory-only JSON, and is not persisted. An audit record captures the model and evidence count without storing the generated text.

Model selection: `MINISOC_OLLAMA_INCIDENT_MODEL` (falls back to `MINISOC_OLLAMA_MODEL`, then `minisoc-ai`).

This workflow does not change incident status, assignment, notes, evidence links or playbook approvals. It cannot perform response actions.
