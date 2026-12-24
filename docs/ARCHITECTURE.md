# Architecture

## Current service boundaries

1. `src/minisoc/`: typed FastAPI service with SQLite event, asset, alert, incident and passive OT-flow persistence; API-key role checks; syslog/host/OT sensor normalization; deterministic detections.
2. `mini-ai-soc/app.py`: legacy Streamlit CSV analysis prototype with normalization, starter rules, evidence correlation, reports and optional local Ollama advice.
3. `mini-ai-soc/console.py`: API-backed Streamlit analyst console for persistent events, assets, alerts, incidents and Sigma-style rules. It uses a session-entered API key and manual refresh.

The legacy CSV prototype does not use the API's persistent store; its uploaded data and analyst triage remain session-scoped. The separate API-backed console reads and updates persistent API records.

## Authentication and authorization

Protected API routes require an `X-SOC-Token` key configured through `MINISOC_API_TOKENS`. Roles are viewer, analyst, collector and admin. Keys can include a stable subject suffix, for example `collector:edge-gateway-01`. Admin has all role permissions. Collectors are restricted to ingestion and cannot read global event or asset inventory endpoints.

Keys are held in process memory after startup and are not persisted in the database. This is a small local deployment control, not a complete identity platform. There is no password login, SSO, user lifecycle, per-site/tenant authorization or in-application key revocation. Update environment configuration and restart to rotate keys.

## Trust boundaries

- Event and asset API payloads are untrusted. Pydantic schemas reject unknown fields, constrain field lengths and validate timestamps, IP addresses and raw event JSON size.
- CSV ingestion applies file-size and row-count limits, normalizes headers, rejects malformed structures and checks required fields.
- Syslog input is bounded and parsed as message text. Collector identity comes from the authenticated API key, not a client-supplied source field.
- Raw event text is evidence, not executable instruction. Optional AI receives a small evidence excerpt and is restricted to loopback Ollama endpoints.
- AI output is untrusted advisory text. It cannot create detections or execute response actions.
- Kali tool orchestration uses fixed, named profiles with shell-free subprocess execution, evidence-root path validation, execution timeouts and bounded output. It is a local operator-triggered tool runner, not an autonomous agent.
- OT visibility accepts bounded metadata from a separate passive network sensor. It does not capture packets, probe OT endpoints, issue protocol commands or write to PLCs. Sensor identity comes from the authenticated collector credential.
- API TLS termination, rate limiting, tenant/site isolation and a full user identity lifecycle are not implemented. Keep the API on loopback or behind a hardened TLS reverse proxy and firewall.

## Storage and workflows

SQLite provides local single-node persistence for events, assets, alerts, incidents, Sigma rules, passive OT flow observations and audit records. Asset updates use expected-version checks and transactional audit records. Unique IDs support idempotent ingestion and detection persistence. Incident and alert updates use expected-version checks to reject stale writes. Incident and alert mutations and their audit entries are written in one transaction. Audit entries form a SHA-256 hash chain with an administrator integrity-verification endpoint; the chain is tamper-evident but not externally anchored or tamper-proof against a database administrator. SQLite is not a multi-node storage design.

The administrator-only /metrics endpoint exposes aggregate event, asset, alert, incident, rule, passive OT-flow and audit-chain counts without event content. Backups and non-destructive restore use SQLite's online backup API and verify database integrity plus the audit chain. Retention enforcement, automated backup scheduling, encryption-at-rest key management and production restore drills remain open work.

## Detection and collectors

The initial API rule evaluates repeated authentication failures grouped by host/asset/source and returns evidence IDs. Alert records can be acknowledged, suppressed or closed. The legacy CSV pipeline has separate account-based authentication and failed-web-request burst rules.

The syslog adapter parses RFC5424 and RFC3164 message text and provides an authenticated HTTP ingestion route. The passive OT pipeline accepts bounded flow summaries, identifies supported industrial protocols from sensor labels/service ports, creates evidence-linked zone-crossing review alerts and enriches service-endpoint inventory without overwriting analyst-managed classifications. Fixture-tested adapters normalize Zeek conn.log and Suricata EVE flow records; a one-shot JSONL forwarder sends those records to the authenticated API. Unknown-protocol flows remain available for zone topology but do not create OT-specific alerts or assets. A bounded Sigma-style YAML subset parser supports exact, contains/starts/ends, CIDR, exists and all-value modifiers, safe boolean/negation/parenthesized expressions and numeric one-of/all-of thresholds, rule versioning, enable/disable state and evidence-linked alert creation. It does not claim full official Sigma specification compatibility. It does not claim full official Sigma specification compatibility. It does not open UDP/TCP sockets or run a daemon. RFC3164 timestamps lack year/timezone information, so the adapter preserves the raw timestamp and uses receive time rather than inventing a timezone.

## Next architecture work

- Collector enrollment, key provisioning/revocation and host telemetry adapters.
- Sigma rule import, validation, versioning, suppression and regression fixtures.
- Persistent analyst dashboard over the API, with safe session handling.
- Live sensor lab integration and representative OT capacity/failure-mode benchmarks; code-level Zeek/Suricata adapters are fixture-tested only.
- Metrics, rate limits, retention, backup scheduling, recovery drills and deployment hardening.

## Tool orchestration and AI scale tiers

The optional PowerShell bridge in `powershell/MiniSOC` connects to a Kali VM over SSH or a Kali WSL distribution. The Python runner exposes named host-audit, filesystem-audit and offline-PCAP profiles; it does not accept arbitrary command strings or perform active network/OT probing. Tool output is preserved as local JSON, Markdown and bounded stdout/stderr evidence artifacts. Analysts must validate tool output before importing findings.

Small installations use deterministic detections and reports without AI. Larger local installations may enable the loopback-only Ollama advisor. Industrial deployments can opt into a dual local-plus-remote advisory through the HTTPS allowlisted, OpenAI-compatible gateway in `src/minisoc/ai_gateway.py`; remote transfer requires both a server-side enable flag and explicit operator consent. This callable layer is not yet exposed as a multi-tenant API/dashboard workflow, and production tenant isolation, central retention policy and enterprise audit administration remain open.
