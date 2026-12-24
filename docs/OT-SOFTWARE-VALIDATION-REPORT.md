# OT Software-Lab Validation Report

**Latest successful full matrix:** [GitHub Actions run 51302782566 (run 385)](https://github.com/ZeroFluxAI/Mini-AI-SOC-Security-Alert-Analyzer/actions/runs/51302782566)  
**Matrix commit:** `ba6cf61e3bf71b22fc4fc1b8b87ab3664e5f5aa9`  
**Date:** 2026-12-23  
**Earlier baseline:** [run 51089754676](https://github.com/ZeroFluxAI/Mini-AI-SOC-Security-Alert-Analyzer/actions/runs/51089754676)  
**Scope:** controlled in-process FastAPI + SQLite software lab; not a physical OT lab.

## Automated verification

| Python | Ruff | Pytest |
|---|---|---:|
| 3.11 | Passed | 155 passed |
| 3.12 | Passed | 155 passed |
| 3.13 | Passed | 155 passed |

All three matrix jobs completed successfully. Each retrieved job log reports 155 passing tests and one non-failing test-client deprecation warning.

## Sensor-format workload

The harness ran 1,000 generated observations for each maintained adapter path (Zeek conn.log-shaped and Suricata EVE flow-shaped). For each format:
- 500 records were ingested in the normal path.
- 500 records were held during the simulated outage and ingested after recovery.
- All 1,000 records were replayed to verify idempotent duplicate handling.
- The persisted count was 1,000 and unexplained loss was 0.

This is controlled API/persistence evidence, not evidence that a live Zeek or Suricata daemon was installed or connected.

## In-process benchmark observations

Throughput is measured only for the first 500 normal-path records, using 20 API batches of 25 records. Latencies are batch-request measurements from GitHub-hosted runners. They are regression observations, not production capacity promises.

| Python | Sensor-format path | Ingest records/s | Batch p50 | Batch p95 |
|---|---|---:|---:|---:|
| 3.11 | Zeek-shaped | 4,343.74 | 5.605 ms | 5.982 ms |
| 3.11 | Suricata-shaped | 4,330.77 | 5.587 ms | 6.219 ms |
| 3.12 | Zeek-shaped | 2,225.31 | 11.051 ms | 12.307 ms |
| 3.12 | Suricata-shaped | 2,233.85 | 11.108 ms | 11.633 ms |
| 3.13 | Zeek-shaped | 2,999.05 | 8.288 ms | 10.905 ms |
| 3.13 | Suricata-shaped | 3,538.50 | 6.990 ms | 7.188 ms |

The variation between hosted runners illustrates why these numbers must not be used as deployment sizing. Repeat the harness on the target host and then perform a separate networked load test against the actual deployment profile.

## Failure and recovery coverage

- Durable SQLite spool commits records before transmission.
- Collector connection failure leaves records queued.
- A simulated API commit followed by lost acknowledgement leaves the record queued.
- Replay after recovery is accepted as an idempotent duplicate, not a second persisted event.
- An incomplete acknowledgement does not clear the spool.
- Repeated source-file input is deduplicated by stable flow ID.

The tests prove local spool/API replay behavior under the modeled failure cases. They do not cover host loss, disk-full behavior, storage corruption, power loss, network partition duration limits or multi-node failover.

## Remaining physical OT validation gates

These items remain open because this repository workflow has no access to an approved isolated OT lab or physical industrial controllers:

1. Run actual Zeek and Suricata daemons on a passive mirror/TAP feed and validate emitted records end-to-end.
2. Validate approved vendor/controller event mappings against representative PLC/SCADA and engineering-workstation endpoints.
3. Run sensor process restart, host restart, disk-full, prolonged disconnect, reconnect and spool recovery drills.
4. Benchmark the actual target hardware, network, storage, event mix and retention settings at agreed rates and durations.

No production OT network was accessed. No PLC writes, active probes, packet injection or control changes were performed.


## Latest rerun results (2026-12-23)

The current head passed the complete Python 3.11/3.12/3.13 CI matrix, including Ruff, API/CSV test suite and the controlled OT software-lab harness. The retrieved 3.11 and 3.12 logs each report 155 passing tests. For each of the Zeek-shaped and Suricata-shaped workloads, the harness completed the simulated outage/recovery and duplicate replay checks with zero unexplained loss. Example in-process throughput observations from the retrieved logs were 1,643.27 / 1,641.52 records/s on Python 3.11 and 2,322.70 / 2,351.78 records/s on Python 3.12 (Zeek-shaped / Suricata-shaped respectively). These remain hosted-runner regression measurements, not deployment capacity guarantees.


## Evidence-size hardening

Authentication correlation retains only the latest configured threshold of failure event IDs plus the success event ID in each alert. The description still reports the total failures observed in the active window. This keeps the alert timeline bounded during unusually noisy bursts while preserving enough linked events to demonstrate the detection sequence. A regression test exercises a 5,000-failure burst.


## Latest full verification — 2026-12-24

**CI:** [GitHub Actions run 51509063558 (run 467)](https://github.com/ZeroFluxAI/Mini-AI-SOC-Security-Alert-Analyzer/actions/runs/51509063558)  
**Commit:** `b7b0c83e657d0eb0c82e1590b8043258dae50f36`

| Python | Ruff | Pytest |
|---|---|---:|
| 3.11 | Passed | 169 passed |
| 3.12 | Passed | 169 passed |
| 3.13 | Passed | 169 passed |

The controlled OT software-lab harness completed for both generated sensor formats in every matrix job. Each format reported zero unexplained loss. Observed in-process ingestion rates (Zeek-shaped / Suricata-shaped) were 2,498.75 / 2,450.68 records/s on Python 3.11, 2,777.42 / 2,898.67 records/s on Python 3.12, and 2,762.31 / 2,665.43 records/s on Python 3.13. These are measurements from GitHub-hosted runners, not live sensor throughput or production capacity.

The synthetic detection/storage benchmark inserted 2,100 events per job and verified that the persisted count matched. Event insertion observations were 501.83 records/s (3.11), 601.38 records/s (3.12), and 1,412.59 records/s (3.13); correlation processing observations were 652,593.23, 616,658.95, and 666,556.84 events/s respectively. The 3.13 runner used a different hosted platform from the 3.11/3.12 runners, so these results are not directly comparable. No event-retention deletion was exercised.

The same verified commit includes bounded OT spool capacity (100,000 pending records by default), transactional all-or-nothing enqueue at capacity, owner-only POSIX database-file permissions, SQLite busy timeout, primary-key-authoritative replay identity, and graceful reporting of SQLite open/storage errors. Regression coverage verifies capacity rollback, invalid identities, replay identity integrity, file permissions and database-open failure handling.


## API request-framing hardening verification — 2026-12-24

**CI:** [GitHub Actions run 51509394632 (run 480)](https://github.com/ZeroFluxAI/Mini-AI-SOC-Security-Alert-Analyzer/actions/runs/51509394632)  
**Verified commit:** `ba12b7ce19761ce5fec376ded4ddbc4bb76be6de`

| Python | Ruff | Pytest |
|---|---|---:|
| 3.11 | Passed | 170 passed |
| 3.12 | Passed | 170 passed |
| 3.13 | Passed | 170 passed |

The added ASGI request-framing tests passed in all three versions. The middleware rejects duplicate Content-Length fields, requests combining Content-Length with Transfer-Encoding, and non-decimal Content-Length values before route parsing. Existing declared-size and streamed-body limits also passed. The controlled OT software-lab harness continued to report zero unexplained loss for both generated sensor formats in all three matrix jobs.

This validates application middleware behavior in CI; it does not replace request-smuggling defenses and request-size limits at the reverse proxy and ASGI server.


## Optional API rate-limiter verification — 2026-12-24

**CI:** [GitHub Actions run 51509939383 (run 497)](https://github.com/ZeroFluxAI/Mini-AI-SOC-Security-Alert-Analyzer/actions/runs/51509939383)  
**Verified commit:** `91077723fe737432ce8dcce6d5d8146fec541d14`

| Python | Ruff | Pytest |
|---|---|---:|
| 3.11 | Passed | 175 passed |
| 3.12 | Passed | 175 passed |
| 3.13 | Passed | 175 passed |

The optional in-process token-bucket rate limiter is disabled by default and can be enabled with `MINISOC_RATE_LIMIT_PER_MINUTE` and `MINISOC_RATE_LIMIT_BURST`. Regression tests verify token exhaustion and refill, HTTP 429 with Retry-After, per-peer separation, disregard of untrusted X-Forwarded-For, bounded in-memory client state, non-HTTP ASGI passthrough, environment configuration and the disabled-by-default behavior.

This limiter is a single-process guardrail. It is not distributed across multiple workers and does not replace a trusted reverse proxy or API gateway for remote deployments. The full test matrix also reran the controlled OT software-lab harness: both generated sensor-format workloads reported zero unexplained loss in all three Python environments.


## Backup-path and private-artifact verification — 2026-12-24

**CI:** [GitHub Actions run 51510537781 (run 523)](https://github.com/ZeroFluxAI/Mini-AI-SOC-Security-Alert-Analyzer/actions/runs/51510537781)  
**Verified commit:** `750027af279417944cc1036a5ff7c4eb384bbf80`

| Python | Ruff | Pytest |
|---|---|---:|
| 3.11 | Passed | 177 passed |
| 3.12 | Passed | 177 passed |
| 3.13 | Passed | 177 passed |

The API database path can now be selected at startup with `MINISOC_DB_PATH`, enabling an operator to point the service at a separately verified restore target. Backup creation and restore now pre-create SQLite files with owner-only POSIX permissions (0600) where supported; regression tests verify both snapshot and restored file modes. The backup command still validates SQLite integrity and the audit hash chain and refuses to overwrite a non-empty restore destination.

The backup runbook documents operator-managed scheduling, external encryption, off-host storage, restore drills and safe service cutover. Automated scheduling, encryption at the application layer and retention deletion remain unimplemented. Both controlled OT sensor-format workloads continued to report zero unexplained loss in all three CI environments.


## Read-only deployment preflight verification — 2026-12-24

**CI:** [GitHub Actions run 51511144223 (run 557)](https://github.com/ZeroFluxAI/Mini-AI-SOC-Security-Alert-Analyzer/actions/runs/51511144223)  
**Verified commit:** `7a816c0134d9b945732c71ea570692c3bdc8c0de`

| Python | Ruff | Pytest |
|---|---|---:|
| 3.11 | Passed | 181 passed |
| 3.12 | Passed | 181 passed |
| 3.13 | Passed | 181 passed |

The new `python -m minisoc.preflight` command runs read-only checks for Python compatibility, database directory access, SQLite integrity, audit hash-chain validity, API credential configuration, and rate-limit environment settings. Tests verify it does not create a missing database, detects a tampered audit chain, and reports missing credentials or invalid rate settings. It is an operator preflight, not a production certification or live service/proxy test.

The controlled OT software-lab harness also completed in all three matrix jobs with zero unexplained loss for both generated sensor formats. No physical OT equipment or production network was involved.


## Latest branch-head confirmation — 2026-12-24

**CI:** [GitHub Actions run 51511409867 (run 563)](https://github.com/ZeroFluxAI/Mini-AI-SOC-Security-Alert-Analyzer/actions/runs/51511409867)  
**Verified branch head:** `e972a70f7f8b0d794cb86ac09f874d85b3e69e8e`

All three Python matrix jobs completed successfully again: Ruff passed and 181 tests passed on Python 3.11, 3.12 and 3.13. Both generated OT sensor-format software-lab workloads reported zero unexplained loss. This run also includes the read-only preflight module and its tests. The branch-head README command documentation is included in this run.


## Documentation-head CI confirmation — 2026-12-24

**CI:** [GitHub Actions run 51511607248 (run 565)](https://github.com/ZeroFluxAI/Mini-AI-SOC-Security-Alert-Analyzer/actions/runs/51511607248)  
**Verified commit:** `966ddb446ed40a34d3e5c3dcb1868d43db691f0f`

The full matrix passed again after the latest documentation updates: Ruff passed and 181 tests passed on Python 3.11, 3.12 and 3.13. Both generated OT sensor-format software-lab workloads reported zero unexplained loss in every matrix job.


## Latest branch-head verification — 2026-12-24

**CI:** [GitHub Actions run 51596385311 (run 830)](https://github.com/ZeroFluxAI/Mini-AI-SOC-Security-Alert-Analyzer/actions/runs/51596385311)  
**Verified commit:** `91ddb09aa257d5dbc470b2776cd293a74430c788`

| Python | Ruff | Pytest |
|---|---|---:|
| 3.11 | Passed | 222 passed |
| 3.12 | Passed | 222 passed |
| 3.13 | Passed | 222 passed |

All matrix jobs passed source/wheel build, clean-wheel API startup/health/authenticated-read smoke checks, the controlled Zeek-shaped and Suricata-shaped software-lab harness, and the synthetic detection/storage benchmark. The benchmark now reports peak Python-traced allocations of approximately 3.58 MB in these CI jobs. This is `tracemalloc` output, not process RSS and not target-hardware capacity evidence.

The dashboard regression suite includes representative OT flow/zone data, a stale active collector warning, and bounded flow-window filtering. This is UI/software validation only; it does not establish live sensor-daemon or physical PLC/SCADA coverage.


## Latest reviewed branch-head verification — 2026-12-24

**CI:** [GitHub Actions PR run 51598003682 (run 859)](https://github.com/ZeroFluxAI/Mini-AI-SOC-Security-Alert-Analyzer/actions/runs/51598003682)  
**Verified commit:** `fa2b80532f58b6adc1af7406413f9cc84df57ae1`

| Python | Ruff | Pytest |
|---|---|---:|
| 3.11 | Passed | 222 passed |
| 3.12 | Passed | 222 passed |
| 3.13 | Passed | 222 passed |

The full matrix passed the clean-wheel API smoke test, controlled OT software-lab validation and synthetic detection/storage benchmark. On the Python 3.13 job, CI also verified the systemd unit with `systemd-analyze verify`, installed Nginx, passed `nginx -t`, exercised an authenticated HTTPS reverse-proxy request using a temporary certificate and confirmed the 8 MiB proxy request-body limit returned HTTP 413.

These checks run on an ephemeral Ubuntu runner. They do not establish production certificate trust, firewall/allowlist correctness, target-host systemd service start/stop, physical OT sensor operation or target-hardware capacity.
