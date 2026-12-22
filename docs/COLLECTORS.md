# Collector Integration Guide

## Current syslog HTTP adapter

The API accepts one syslog message per authenticated HTTP request:

- Method: POST
- Path: /api/v1/collectors/syslog
- Header: X-SOC-Token: <collector key>
- JSON body: {"message":"<RFC5424 or RFC3164 syslog line>"}

The source identity is taken from the configured collector API key subject. For example, an environment entry ending in collector:edge-gateway-01 produces events with source edge-gateway-01. The client cannot choose a different source identity.

RFC5424 timestamps with an explicit timezone are preserved. RFC3164 timestamps omit year and timezone; the adapter preserves the original timestamp in raw evidence, marks the ambiguity and uses receive time for the canonical event timestamp. It does not guess a timezone.

The parser enforces a 16 KiB message bound and rejects NUL bytes and invalid PRI values. It does not listen on UDP/TCP, implement TLS, provide buffering/retry, or manage collector enrollment. Use an upstream trusted forwarder and a TLS reverse proxy for any remote ingestion design.

## Normalized Windows/Linux host events

The authenticated host adapter accepts normalized JSON from a trusted upstream agent or forwarder:

- Method: POST
- Path: /api/v1/collectors/host
- Header: X-SOC-Token: <collector key>
- Required fields: platform (windows or linux), host, event_code
- Optional fields: event_type, observed_at, severity, message, asset_id, raw and tags

The initial event-code mapping includes Windows 4624/4625/1102/4720 and common Linux authentication/process/privilege event codes. An explicit event_type may be supplied by the trusted upstream adapter. The collector source identity still comes from its API key subject.

If the upstream payload omits event_id, the adapter derives a stable identifier from the collector identity and event content so repeated delivery of the same source record is idempotent. Include a stable upstream record identifier in raw metadata to distinguish otherwise identical events.

This is a normalized HTTP ingestion contract, not an installed Windows Event Log or Linux journald agent. Native endpoint agents, event subscription, heartbeat, enrollment and retry queues remain future work.

## Example request

    $headers = @{ "X-SOC-Token" = $env:MINISOC_COLLECTOR_KEY }
    $body = @{ message = '<34>1 2026-12-22T08:30:00Z linux-01 sshd 123 ID47 - Failed password' } | ConvertTo-Json
    Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:8765/api/v1/collectors/syslog' -Headers $headers -ContentType 'application/json' -Body $body

## Not yet implemented

- Native UDP/TCP syslog listener and durable queue.
- Collector enrollment, heartbeat, health and key revocation.
- Windows Event Log, journald and endpoint telemetry adapters.
- Collector-to-site mapping and per-site authorization.
- Backpressure, retry, dead-letter handling and load testing.

Do not use this prototype endpoint as a production industrial telemetry gateway before those controls are implemented and validated.