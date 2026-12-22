# Mini SOC Prototype Threat Model

## Assets to protect

- Raw event records and identifiers.
- Asset inventory metadata.
- Analyst notes and exported incident reports.
- Local Ollama endpoint and model configuration.
- SQLite event and asset database.

## Trust boundaries and controls

| Boundary | Risk | Current control |
|---|---|---|
| CSV upload | Oversized or malformed input | 5 MiB and 100,000-row limits, UTF-8 parsing, required-column and duplicate-header validation |
| Event normalization | Invalid timestamps and addresses | Invalid times excluded from time-window rules; IP values parsed and normalized |
| Detection | False positives or fabricated context | Deterministic rules, explicit thresholds and evidence IDs |
| CSV export | Spreadsheet formula injection | Formula-leading values are prefixed with an apostrophe, including whitespace-prefixed values |
| AI advisory | Prompt injection and log disclosure | Loopback-only Ollama, 20-row evidence excerpt, untrusted-input framing; output is advisory only |
| API | Unauthorized event and asset access | No auth exists yet; bind to loopback only and do not expose to a network |
| OT | Disruption of industrial control | Asset metadata only; no active probing or control writes |

## Known gaps

Authentication, authorization, audit history, encryption at rest, collector identity, rate limiting, tenant/site isolation, retention, secure backup handling and a hardened network deployment are not implemented. These are release blockers before production or remote access.

## Safe operating rule

Treat every event field, hostname, username, IP address and raw message as untrusted. Never execute commands or take response actions based solely on event text or AI-generated recommendations.
