# OT Software-Lab Validation Report

**Workflow:** [GitHub Actions run 51089754676](https://github.com/ZeroFluxAI/Mini-AI-SOC-Security-Alert-Analyzer/actions/runs/51089754676)  
**Commit:** `59a2f7460e9aa38f357cbd85027c3c5795ee8013`  
**Date:** 2026-12-22  
**Scope:** controlled in-process FastAPI + SQLite software lab; not a physical OT lab.

## Automated verification

| Python | Ruff | Pytest |
|---|---|---:|
| 3.11 | Passed | 148 passed |
| 3.12 | Passed | 148 passed |
| 3.13 | Passed | 148 passed |

One non-failing dependency deprecation warning was reported by the test client stack in each matrix job.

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
| 3.11 | Zeek-shaped | 4,302.87 | 5.644 ms | 6.279 ms |
| 3.11 | Suricata-shaped | 4,419.77 | 5.584 ms | 5.878 ms |
| 3.12 | Zeek-shaped | 2,285.39 | 10.736 ms | 11.559 ms |
| 3.12 | Suricata-shaped | 2,307.83 | 10.815 ms | 11.220 ms |
| 3.13 | Zeek-shaped | 4,017.72 | 6.092 ms | 6.523 ms |
| 3.13 | Suricata-shaped | 4,158.20 | 5.928 ms | 6.464 ms |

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
