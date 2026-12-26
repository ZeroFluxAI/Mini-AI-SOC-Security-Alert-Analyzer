# Independent penetration test — scope and rules of engagement

**Status: NOT PERFORMED.** This document prepares an independent assessment; it is not a test report or a security certification.

## Independence and assessor

The assessor must be a qualified external party that did not implement the tested controls and has no conflict that would compromise independence. Record organization, lead tester, relevant qualifications, test dates, report identifier and signed authorization.

## Target

- Repository: `ZeroFluxAI/Mini-AI-SOC-Security-Alert-Analyzer`
- Candidate branch: `hardening/reaudit-20261225`
- Candidate commit: record the exact SHA immediately before testing.
- Target: isolated staging deployment built from that exact SHA.
- Architecture: single-node FastAPI + SQLite, API-key RBAC, Streamlit console, local Ollama optional, collectors/forwarders, Nginx example.
- Scope exclusions: production networks, customer data, live OT control systems, PLC writes, active OT scans, packet injection and denial-of-service.

## Required test areas

1. Authentication: missing/invalid/rotated/revoked keys, role separation, collector enrollment, replay and credential handling.
2. Authorization: viewer/analyst/admin/collector boundaries, IDOR/BOLA, evidence access, incident/alert lifecycle and export authorization.
3. API robustness: schema validation, oversized/chunked requests, ambiguous HTTP framing, rate/concurrency limits, error leakage and resource exhaustion within agreed safe limits.
4. Data integrity: SQLite transaction boundaries, audit-chain tampering detection, optimistic concurrency, backup/restore, symlink/path traversal and import parsing.
5. AI boundary: prompt injection through event fields, evidence minimization, hallucinated IDs/IOCs, model timeout/unavailability, response size, local endpoint restrictions, proxy/redirect bypass and advisory-only behavior.
6. OT and collector boundary: malformed sensor records, replay/duplicate handling, acknowledgement validation, spool path permissions, collector identity and safe passive-only operation. No active probing or control actions.
7. Web console: CSRF/session/token storage, XSS/Markdown rendering, CSP, security headers, CORS, dependency/browser behavior and sensitive response exposure.
8. Deployment: loopback binding, TLS proxy assumptions, forwarded-header trust, firewall/egress, systemd privileges, filesystem permissions, secrets and operational logs.
9. Dependency/supply chain: lockfile integrity, pinned VCS dependency provenance, build artifact contents, SBOM completeness and third-party licence obligations.

## Rules of engagement

- Written authorization, fixed time window, named source IPs and emergency contacts are mandatory.
- Use synthetic telemetry and non-production credentials only.
- No testing against production, public third-party targets, or real OT control networks.
- No PLC/SCADA writes, packet injection, active OT discovery, destructive fuzzing, stress/DoS or persistence.
- Rate-limit tests and destructive tests must be explicitly approved and performed against disposable staging data.
- Stop on unexpected service instability, data loss, production reachability or safety boundary failure.
- Store evidence encrypted; redact tokens, customer data, personal data and sensitive topology.

## Deliverables and closure

The assessor must provide:
- signed executive summary and methodology;
- tested commit SHA, environment and scope;
- findings with severity, affected component, impact, reproducible steps and sanitized evidence;
- exploitability/limitations and false-positive rationale;
- remediation recommendations and retest results;
- residual risk and explicit assessor conclusion.

Release owner must map each finding to a tracked issue, fix critical/high findings, review medium findings, document accepted residual risks, and obtain a retest/closure statement. A clean report does not guarantee absence of vulnerabilities; it records the assessor's scope and results.
