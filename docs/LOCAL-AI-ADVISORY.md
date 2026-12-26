# Optional Local AI Analyst Advisory

Mini SOC Center can request an optional alert explanation from a locally running Ollama service. Deterministic detections remain authoritative; AI output is advisory text only.

## Enablement

AI is disabled unless `MINISOC_AI_ENABLED=1` is set in the API service environment. Configure:

- `MINISOC_OLLAMA_URL`: loopback endpoint only; default `http://127.0.0.1:11434`.
- `MINISOC_OLLAMA_MODEL`: local model name; default `minisoc-ai`.
- `MINISOC_OLLAMA_INCIDENT_MODEL`: optional incident-summary model tag; falls back to `MINISOC_OLLAMA_MODEL`.
- `MINISOC_OLLAMA_QUERY_MODEL`: optional analyst-query model tag; falls back to `MINISOC_OLLAMA_MODEL`.
- `MINISOC_AI_TIMEOUT_SECONDS`: integer from 1 to 30; default 20.

The API accepts only plain HTTP localhost or loopback IP endpoints. It bypasses environment HTTP proxies for this request. Remote Ollama hosts and HTTPS URLs are rejected; expose no Ollama listener to an untrusted network.

## Analyst workflow

An authenticated analyst selects an alert in the console and explicitly requests an advisory. The API retrieves only that alert's linked evidence, limits the context to 20 events, includes selected normalized fields and message excerpts, and excludes the raw event payload. The request is not made during ingestion or detection evaluation.

The endpoint is `POST /api/v1/alerts/{alert_id}/ai-advisory` and requires the analyst role. The response is not persisted. A successful request records an audit event with the model name and evidence count.

Two additional analyst-triggered workflows use the same evidence contract and loopback Ollama boundary:
- `POST /api/v1/incidents/{incident_id}/ai-summary` summarizes up to 20 event records linked directly to the incident or its linked alerts. It uses `MINISOC_OLLAMA_INCIDENT_MODEL` when set.
- `POST /api/v1/ai/analyst-query` accepts a question (8–500 characters) and 1–20 unique event IDs. It uses `MINISOC_OLLAMA_QUERY_MODEL` when set. Only the selected events are sent; missing IDs are rejected. The question is treated as untrusted prompt data, and raw question text is not stored in the audit record.

## Safety and privacy

- The local service must be under the operator's control. "Loopback" limits the network destination but does not prove the model process is trustworthy.
- Event fields are untrusted prompt data. The prompt explicitly tells the model to ignore instructions embedded in events.
- Only bounded evidence excerpts are sent; raw payload dictionaries are not included.
- Model output can be wrong, manipulated or incomplete. Analysts must validate every statement against the original evidence timeline.
- AI cannot modify alerts/incidents, change detection rules, run commands, scan OT devices or perform containment.
- When disabled or unavailable, normal deterministic SOC functions remain available.

## Validation boundary

Automated tests cover endpoint restrictions, evidence minimization, analyst authorization, disabled-by-default behavior, advisory-only response semantics and audit logging. They also cover incident-summary evidence linkage/read-only behavior, bounded analyst queries, viewer denial, missing/duplicate event rejection and console submission. A loopback HTTP test server exercises the Ollama request/response protocol, request bounds and oversized-response rejection; it is a protocol stub, not an Ollama model. A live local-model acceptance test is still required on an operator-controlled machine before claiming end-to-end model validation.
