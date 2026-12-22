# Starter Detection Rules

## AUTH-001 — Repeated failed logins

- Source type: `auth`
- Event types: `login_failure`, `authentication.failed`, `auth.failure`
- Grouping: known username
- Threshold: 5 failed events
- Window: 5 minutes
- Severity: Medium
- Evidence: supporting event IDs and source IPs

Events with invalid timestamps or unknown usernames are excluded. The sliding window is inclusive at the five-minute boundary.

## WEB-001 — Failed HTTP request burst

- Source type: `web`
- Grouping: known source IP
- Accepted result values: `failure`, `failed`, `error`, `blocked`, `denied`
- Threshold: 3 failed events
- Window: 5 minutes
- Severity: Low
- Evidence: supporting event IDs

Successful HTTP requests are not counted. A request burst alone is not evidence of exploitation.

## Operational notes

Rules are deterministic and produce candidate alerts for analyst validation. Thresholds are fixed in this prototype; rule configuration, suppression, persistence, versioning and ATT&CK mapping are Phase 2 work.
