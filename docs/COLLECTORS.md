# Collector Integration Guide

## Current syslog HTTP adapter

The API accepts one syslog message per authenticated HTTP request:

- Method: POST
- Path: /api/v1/collectors/syslog
- Header: X-SOC-Token: <collector key>
- JSON body: {"message":"<RFC5424 or RFC3164 syslog line>"}

The source identity is taken from the configured collector API key subject. For example, an environment entry ending in collector:edge-gateway-01 produces events with source edge-gateway-01. The client cannot choose a different source identity.

RFC5424 timestamps with an explicit timezone are preserved. RFC3164 timestamps omit year and timezone; the adapter preserves the original timestamp in raw evidence, marks the ambiguity and uses receive time for the canonical event timestamp. It does not guess a timezone.

The parser enforces a 16 KiB message bound and rejects NUL bytes and invalid PRI values. It recognizes common failed/successful SSH authentication forms and PAM `user=` fields, stores an explicit normalized `user_identity`, and leaves the identity absent when the source message does not provide one. The correlation rule requires matching account identity rather than mixing multiple users on a shared host. It does not listen on UDP/TCP, implement TLS, provide buffering/retry, or manage collector enrollment. Use an upstream trusted forwarder and a TLS reverse proxy for any remote ingestion design.

## Normalized Windows/Linux host events

The authenticated host adapter accepts normalized JSON from a trusted upstream agent or forwarder:

- Method: POST
- Path: /api/v1/collectors/host
- Header: X-SOC-Token: <collector key>
- Required fields: platform (windows or linux), host, event_code
- Optional fields: event_type, observed_at, severity, message, asset_id, raw and tags

The initial event-code mapping includes Windows 4624/4625/1102/4720 and common Linux authentication/process/privilege event codes. An explicit event_type may be supplied by the trusted upstream adapter. The collector source identity still comes from its API key subject. The normalized `user_identity` field may carry the target account from a Windows event or the account parsed from a Linux authentication message; correlation requires a matching normalized identity and does not infer accounts when the field is absent.

If the upstream payload omits event_id, the adapter derives a stable identifier from the collector identity and event content so repeated delivery of the same source record is idempotent. Include a stable upstream record identifier in raw metadata to distinguish otherwise identical events.

This is a normalized HTTP ingestion contract, not an installed Windows Event Log or Linux journald agent. Native endpoint agents, event subscription, heartbeat, enrollment and retry queues remain future work.

## Example request

    $headers = @{ "X-SOC-Token" = $env:MINISOC_COLLECTOR_KEY }
    $body = @{ message = '<34>1 2026-12-22T08:30:00Z linux-01 sshd 123 ID47 - Failed password' } | ConvertTo-Json
    Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:8765/api/v1/collectors/syslog' -Headers $headers -ContentType 'application/json' -Body $body

## Optional one-shot forwarder examples

- Linux journald: install the optional client dependency from the repository root with python -m pip install -e ".[agents]", then run agents/linux_journald_forwarder.py on a systemd host with MINISOC_API_URL and MINISOC_API_TOKEN configured. It reads a bounded recent journal window and forwards normalized host records.
- Windows Security log: run agents/windows_eventlog_forwarder.ps1 from a PowerShell session whose account can read the Security log. It forwards a bounded lookback of selected authentication/audit event IDs.

Both examples use HTTPS for non-loopback endpoints and deterministic event IDs for replay deduplication. They are one-shot examples, not installed services. Linux fixture tests cover authentication account extraction. CI runs on Windows and validates the XML-to-account normalizer plus PowerShell script syntax; it does not read a real Windows Security log or validate service-account permissions, so test permissions, event mappings and scheduling in a controlled Windows environment before use.

## Not yet implemented

- Native UDP/TCP syslog listener and durable queue.
- Collector enrollment, heartbeat, health and key revocation.
- Managed Windows/Linux service installation and endpoint telemetry agents beyond the supplied one-shot forwarders.
- Collector-to-site mapping and per-site authorization.
- Backpressure, retry, dead-letter handling and load testing.

Do not use this prototype endpoint as a production industrial telemetry gateway before those controls are implemented and validated.