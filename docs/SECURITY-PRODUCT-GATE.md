# Security Product Gate — December 2026

**Reviewed candidate branch:** `hardening/reaudit-20261225`

**Base branch:** `hardening/security-product-gate-20261224`

**Release decision:** pilot-only / conditional ship. Do not mark this branch production-certified and do not publish a stable v1 release solely on the basis of CI.

This document records the code changes made in this branch and the controls that remain deployment-owner or release-engineering work. A passing test suite is evidence that specific checks passed; it is not proof that no vulnerabilities exist.

## Applied code changes

### API evidence access
- Viewer event-list, alert-timeline and OT-log responses use `SecurityEventSummary`, which deliberately omits host, user identity, message, raw payload and collector-supplied tags.
- Analyst/admin access to one full event is available through `GET /api/v1/events/{event_id}/evidence`.
- The raw-evidence endpoint appends an `event.evidence.read` audit entry.
- Regression tests verify viewer denial and analyst/admin access.

### Authentication and inference abuse
- Collector token digests have an indexed lookup path instead of scanning all active collectors on every authentication.
- Duplicate entries in `MINISOC_API_TOKENS` are rejected during startup.
- AI advisory requests have a per-principal sliding-window quota and bounded global/per-principal concurrency. Defaults are five requests per minute, two concurrent requests process-wide and one in-flight request per principal. These limits are in-process and must be complemented by reverse-proxy/API-gateway controls in multi-worker deployments.

### AI trust boundary
- Alert explanations, incident summaries and analyst evidence queries share the same loopback-only, disabled-by-default advisory path, per-principal rate/concurrency limiter and evidence-ID validation. Incident/query output is not persisted; audit records retain model and evidence counts, not question text.
- Local and remote model responses must satisfy a strict Pydantic JSON contract.
- Every factual claim must cite event IDs from the transmitted evidence.
- Every IOC must identify its declared type, pass syntax validation and occur in the cited event's message or host.
- Model-generated ATT&CK technique IDs are rejected; the deterministic detection catalogue remains authoritative.
- Event messages, alert fields and host fields are redacted for common credentials, private keys, tokens, emails and private IP ranges before prompt construction.
- Raw security-tool output is withheld from remote AI; the remote model receives only a generic notice for security-tool events.
- Remote AI remains disabled unless the deployment enables it and the operator explicitly opts in. The destination must be HTTPS and an exact configured hostname. DNS answers are checked for public routability, one validated address is pinned for the HTTPS connection, redirects are rejected, and normal TLS certificate/hostname verification remains enabled.
- The Windows forwarder extracts target/subject identity from event XML through a separately testable PowerShell module. CI runs the parser and syntax checks on Windows; real Security-log access/permissions remain a deployment test.

Redaction is best-effort, not a formal data-loss-prevention guarantee. Review all telemetry fields and provider contracts before enabling remote inference. Prompt-injection resistance is not guaranteed by prompt text alone; schema and evidence validation reduce, but do not eliminate, hallucination risk.

### OT ingestion and alert behavior
- OT network-flow batches and OT device-log batches are prepared before persistence and committed in one SQLite transaction. An unexpected audit/database error rolls back each batch.
- Batch limits remain 250 observations.
- API responses carry a server-generated request ID. Structured access logs and `/metrics` expose low-cardinality method/status counts and request-duration aggregates; request bodies, headers, query strings, peer addresses and exception messages are excluded from access logs. These metrics are process-local; distributed tracing and queue-lag metrics remain unimplemented.
- Replayed flow/log IDs are idempotent.
- New detections for the same rule and host/asset merge evidence into a recent open alert for a ten-minute window. Evidence IDs are unioned, versions increment, the highest severity is retained, and an audit entry records the merge. Closed/suppressed alerts are not reopened.
- Authentication correlation now requires the same normalized `user_identity` and host/source context. Events without an explicit normalized account are not cross-event correlated; this avoids combining several users' failures on a shared workstation. Host telemetry, syslog, Linux journald and Windows event XML adapters populate this field when the source record contains an explicit account; events without one are left uncorrelated.

### Storage capacity guard
- SQLite database growth is bounded by `MINISOC_MAX_DB_BYTES`, defaulting to 5 GiB.
- Set it to `0` only to explicitly disable the cap.
- Negative values are rejected.
- When the page limit or disk capacity is reached, the API returns a sanitized HTTP 507 response rather than exposing SQLite internals.
- This is a hard database-size ceiling, not a retention policy, per-collector quota, backup quota or storage alerting system. Do not treat it as a substitute for retention, disk monitoring or queue backpressure.

## Automated validation

This branch adds or updates regression tests for:
- viewer/raw-evidence role separation and audit recording;
- duplicate API-key configuration;
- IOC schema, evidence IDs, type syntax and unsupported ATT&CK identifiers;
- credential and private-network redaction;
- private DNS answers, DNS pinning and remote redirect rejection;
- omission of raw security-tool artifacts from remote requests;
- AI quota and concurrency handling;
- atomic OT flow and OT device-log batches;
- alert evidence merging, severity escalation, case isolation and closed-alert behavior;
- SQLite storage-budget enforcement and HTTP 507 behavior;
- account-aware authentication correlation.

The final candidate branch head `6954025e456730a1f7fcc8d1e95af405f3d30ecd` passed CI run 51776062854 (run 1255): 357 tests on each of Python 3.11, 3.12 and 3.13; Ruff, package build/clean-wheel smoke checks, read-only native Linux tool discovery, offline replay CLI validation, controlled OT software-lab validation, synthetic detection/storage benchmark, Windows PowerShell 5.1/7 Kali bridge tests, analyst-only alert/incident/query AI API and console tests, deployment environment-template assertions, and dependency/static security audit. `pip-audit` reported no known vulnerabilities in the audited installed PyPI dependencies; Bandit reported no medium/high findings. CodeQL run 51776062774 (run 314) completed successfully; alert counts are not available through this interface. Candidate full-history TruffleHog run 51776062773 (run 150) and all-ref aggregate scan run 51774287199 (run 116) completed successfully. The preceding detailed aggregate report run 51773275988 (run 99) recorded zero verified secrets and four unverified findings matching exact documented test-fixture exceptions. This is not a claim of zero CodeQL alerts or a substitute for manual provenance review. CI emits a CycloneDX dependency SBOM artifact. The VCS-pinned Pillow source dependency is not covered by the PyPI advisory database audit or that generated dependency SBOM; its ImageMath overflow behavior is tested separately. Do not claim that `pip-audit` audited or that the SBOM inventories that source-built dependency.

## Explicit product and deployment boundaries

- This release line is **single-customer / single-site / single-node**. Do not host multiple customers in one shared instance. There is no tenant identifier in the principal or database schema and no cross-tenant isolation guarantee.
- The SQLite store is for a single-node deployment. Multi-process/shared storage and multi-site operation require a separately tested PostgreSQL architecture.
- API keys are not SSO/MFA. There is no human account lifecycle or centralized identity provider integration.
- Database and backup payloads are not application-encrypted. Use encrypted host/backup storage and controlled backup access.
- Audit hash chaining is tamper-evident, not tamper-proof against a privileged database operator. Independent hash anchoring is not implemented.
- There is no durable broker/queue, dead-letter queue, scheduled retention enforcement, tenant quota system or per-collector byte quota.
- Detection evaluation still uses a bounded recent-event page; persisted alert merging reduces duplicates but is not a complete watermark-based streaming detection engine.
- The API exposes basic aggregate metrics, not full distributed tracing, per-stage ingest latency or queue-lag instrumentation.
- No Dockerfile, Compose deployment or Kubernetes profile is introduced by this branch. The documented deployment remains the single-host systemd example.
- The remote AI DNS check and pinning happen in the application process; outbound firewall/egress restrictions are still required.
- The Windows forwarder has a Windows-runner PowerShell syntax and XML-normalizer test, but it has not been exercised against a real Windows Security Event Log with the intended service account.
- CI's OT harness is a controlled software lab. It does not validate physical PLC/SCADA equipment, live Zeek/Suricata daemons, production sensor placement, failure recovery on target hardware or sustained production capacity.
- No automated containment, PLC writes or other OT control-plane actions are implemented.

## Live acceptance tooling added on the re-audit branch

- `tools/live_ollama_acceptance.py` tests a real, already-installed local Ollama model using synthetic evidence, validates the expected JSON/no-action contract and reports inference time. It never pulls model weights. This is a model-runtime probe, not full product endpoint acceptance.
- `tools/linux_host_acceptance.py` runs the platform discovery module and real Zeek/Suricata offline replay against an operator-supplied benign PCAP. It performs no package installation or live capture.
- `.github/workflows/live-host-acceptance.yml` is a manual-only workflow for a dedicated self-hosted runner labelled `minisoc-acceptance`. It requires both sensors and Ollama already installed. It has not been run as part of this code change.
- `docs/FINAL-ACCEPTANCE-PLAYBOOK.md` documents the actual model, supported Linux host, target deployment recovery, retention approval and independent assessment procedures.
- `docs/RETENTION-OWNER-APPROVAL.md` is an unfilled approval record. Automatic deletion remains intentionally disabled; no retention values were guessed.
- `docs/PENETRATION-TEST-SCOPE.md` defines independent assessor scope and safe rules of engagement. It is not a penetration-test report.
- No root `LICENSE` was added because the repository owner has not selected/approved a licence or copyright holder.

## Remaining release gates

1. Perform a target-host backup/restore, upgrade/rollback and service recovery drill.
2. Validate TLS, proxy configuration, firewall allowlists and outbound egress rules on the actual deployment host.
3. Complete a live isolated OT lab with Zeek/Suricata, representative controller/SCADA endpoints, sensor outage/recovery and measured event-loss/capacity results.
4. Complete independent penetration testing and production security sign-off.

Completed checks: latest branch-head CI, CodeQL execution, candidate secret-history scan, all-ref aggregate secret-history scan, Windows PowerShell 5.1/7 bridge tests, and hash-pinned dependency-lock generation/verification. CodeQL alert counts are not available through this interface; manual source/provenance review remains separate.

5. Run the live Ollama model probe for every intended model and test the Mini SOC API workflows against the real local service.
6. Run native Zeek/Suricata replay on each supported Kali, Parrot and BlackArch target host.
7. Obtain signed retention-policy approval, then implement and independently review deletion/hold enforcement; preserve the hash-chained audit log until a checkpoint/archive design is approved.
8. Obtain owner licence approval, add the exact canonical LICENSE text and complete source/dependency provenance review.
9. Complete independent penetration testing and remediation/retest.

Until these gates are complete, the accurate release status remains **pilot-only / conditional ship**, not production certification.
