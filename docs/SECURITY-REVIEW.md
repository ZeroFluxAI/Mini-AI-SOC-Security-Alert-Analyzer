# Phase 2–9 Code-Level Security Review

**Review scope:** repository code and automated tests for the Phase 2–9 implementation.
This is a code-level review, not an independent penetration test, production security
certification or physical OT assessment.

## Controls reviewed

| Area | Code-level result |
|---|---|
| API authentication | Protected routes require configured API keys; missing configuration fails closed. Keys are compared using constant-time comparison. |
| Authorization | Viewer, analyst, collector and admin roles are enforced per route. Collector keys are source-bound and restricted to authorized ingestion/heartbeat operations. |
| Event ingestion | Validated event models, bounded raw payloads and messages, timestamp handling and replay controls. |
| Asset inventory | API-generated identifiers/timestamps/versions, IP parsing, OT metadata, optimistic version checks and audited updates. |
| Host and syslog adapters | Bounded normalized payloads, collector source binding and replay deduplication. |
| Passive OT flow pipeline | Bounded batches, authenticated collector identity, stable flow IDs, idempotent persistence and no packet/control payload fields. |
| OT sensor adapters | Zeek conn.log and Suricata EVE format adapters; remote API endpoints require HTTPS. Adapters are fixture/software-harness validated, not live-daemon validated. |
| PLC/SCADA/engineering logs | Strict event schemas, stable event IDs, collector identity binding and read-only review visibility. |
| Sigma rules | Safe YAML loader, duplicate-key rejection, alias rejection, maximum nesting depth, hashable scalar mapping keys, bounded rule documents/conditions and explicit condition parsing; supported scope is a documented subset. |
| Incident/alert workflows | Optimistic concurrency, evidence-reference checks and transactional audit entries. |
| Audit | SHA-256 hash chain and administrator verification endpoint. This is tamper-evident, not tamper-proof against a privileged database operator. |
| Storage | SQLite parameterized statements, busy timeout, WAL, full synchronous setting, schema migration tests, streaming audit-chain verification, private file permissions, online backup and verified atomic no-clobber restore. |
| Local database confidentiality | File-backed SQLite databases are created owner-only (`0600`) on POSIX; symlink and non-regular database paths are rejected before SQLite opens them. Existing database permissions are tightened at startup. |
| Backup/restore path integrity | Backup/restore validates Mini SOC schema before migration-capable access; restore rejects existing destinations and symlinks, verifies a private temporary snapshot, then publishes with an atomic no-clobber link. |
| OT spool integrity | Durable forwarder spool and its parent directory are owner-only on POSIX, reject symlink/non-regular targets, validate acknowledgement shape/counts, and report per-call deletion counts. |
| Finding import consistency | JSON, CSV and SARIF batches validate asset references and persist all findings plus audit records in one SQLite transaction. SARIF parser rejects excessive JSON nesting. |
| Analyst report rendering | Markdown incident exports HTML-escape and Markdown-escape untrusted alert/evidence values, cap individual field lengths and render at most 1,000 evidence rows. |
| Local AI data boundary | Both maintained and legacy Ollama clients disable environment proxies and reject HTTP redirects; responses and timeouts are bounded. Evidence is not forwarded to redirected hosts. |
| Console/forwarders | API key sent in a header, redirects disabled, bounded response reads and remote HTTPS requirement. Python console, Linux/OT forwarders and Ollama clients disable ambient proxy environment settings; the Windows forwarder uses a direct `HttpClientHandler` with proxy and auto-redirect disabled. Collector acknowledgements are validated before spool deletion. |
| API request boundary | ASGI middleware rejects declared or streamed request bodies above 8 MiB and invalid/ambiguous request framing. |
| Browser response hardening | API responses add no-store, nosniff, frame-denial, restrictive CSP, referrer, permissions and same-origin resource policy headers. |
| Dependency maintenance | Dependabot checks Python dependencies and GitHub Actions weekly; updates still require review and CI. |
| Reverse-proxy deployment example | Nginx template includes TLS 1.2/1.3, request-body, request-rate and connection limits, loopback upstream and replacement of client-supplied forwarded-IP headers. CI runs `nginx -t`, a temporary-certificate HTTPS proxy smoke test and a 413 body-limit check; production certificates, firewall/allowlists and target-host validation remain open. |
| Rate limiting | Optional bounded in-process token bucket can be enabled with MINISOC_RATE_LIMIT_PER_MINUTE and MINISOC_RATE_LIMIT_BURST. It is disabled by default and is not distributed across workers. |
| CI | Ruff and automated API, CSV, dashboard, host/OT forwarder, OT flow/log, backup, audit, asset, incident and Sigma tests run across Python 3.11–3.13. |
| Tool execution boundary | Fixed allowlisted commands run without a shell, with bounded output/time, process-group termination on timeout, child environments stripped of Mini SOC/API/AI secrets, and owner-only output files that reject symlink redirection. |
| Automated security analysis | CI runs a separate isolated regression test for the VCS-pinned Pillow ImageMath overflow fix, then excludes that unindexed VCS build from the PyPI audit environment and runs `pip-audit --local` against the remaining installed dependencies. Bandit and scheduled/pull-request CodeQL `security-extended` analyze Python source. Findings are reviewed from actual run results, not assumed absent. |

## Residual risks and release boundaries

This follow-up review is recorded against `hardening/security-product-gate-20261224` at commit `744ae37840737ccf3bf35db3b90f212bbe87dcf6`. Its latest push-triggered CI, CodeQL and secret-history workflows completed successfully. The push-triggered secret scan does not replace the first scheduled/manual full-history TruffleHog review across all reachable refs. GitHub code-scanning alert details were not available through the connected interface, so repository alert counts are not asserted.

1. **Network security:** the API does not terminate TLS. Keep it on loopback or use
   a hardened HTTPS reverse proxy with firewall restrictions. The Nginx example is a
   starting point only; validate certificates, Nginx syntax, ingress allowlists and
   proxy limits on the target host before remote exposure.
2. **Request abuse:** the application body cap and optional in-process limiter do
   not replace proxy/API-gateway request-size, connection, concurrency and rate
   controls. Configure those controls before remote exposure.
3. **Secrets and identity:** API keys are environment credentials. There is no SSO,
   MFA or human-user lifecycle system. Protect and rotate credentials operationally.
4. **Storage confidentiality:** SQLite data and backups are not encrypted by the
   application. Use encrypted host and backup storage with restrictive permissions.
5. **Audit anchoring:** a privileged operator able to rewrite the database may
   recompute the hash chain. Export/anchor hashes independently for stronger assurance.
6. **Recovery operations:** backup/restore commands are tested at code level;
   managed scheduling, alerting, encryption automation and operational restore drills
   remain operator responsibilities or future work.
7. **Collector operations:** forwarders are not managed endpoint services. Durable
   OT spool/replay is local and is not a replicated queue.
8. **Identity scope:** API keys provide role-based access for a single-site deployment;
   there is no SSO or per-site/tenant isolation.
9. **Detection coverage:** the Sigma evaluator is a documented subset. Validate
   custom rules against representative local telemetry.
10. **Industrial safety:** no PLC writes, active OT probing, packet injection,
    automated containment or control actions are implemented. Live Zeek/Suricata
    integration, representative controller validation, physical failure/recovery
    drills and target-hardware capacity tests remain open isolated-lab gates.

## Review outcome

Branch-head CI run 51630628470 completed successfully on Python 3.11, 3.12 and 3.13: wheel/build smoke tests, lint, API/CSV tests, controlled OT software-lab validation and synthetic detection/SQLite benchmarks all passed. The dependency audit and Bandit security job also passed. CodeQL run 51630628461 completed successfully; this confirms scan execution and result publication, not a zero-alert result. The VCS-pinned Pillow build is excluded from the PyPI dependency audit because it is not published on PyPI, but its ImageMath overflow operation is tested separately in an isolated subprocess. This review does not claim zero vulnerabilities, independent security certification or production readiness. The residual risks above must be considered before any network-exposed or operational industrial deployment.
