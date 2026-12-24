# Detection and storage benchmark

## Purpose

`tools/detection_benchmark.py` is a repeatable synthetic microbenchmark for the maintained SQLite event store and deterministic authentication correlation rule. It records observations without enforcing hardware-independent pass/fail throughput thresholds.

## Run

From the repository root, after installing the project and development dependencies:

```bash
python tools/detection_benchmark.py --events 2000
```

The command generates synthetic failed-authentication events and a smaller set of subsequent successful-authentication events, inserts them into a temporary SQLite database, evaluates the correlation rule, creates a consistent SQLite backup, and checks the backup with `PRAGMA integrity_check` plus an event-row count comparison.

## Reported measurements

- Event insert records/second and elapsed time.
- Correlation events/second and elapsed time.
- Number of evidence-linked alerts.
- Persisted event count.
- SQLite database/WAL footprint and backup size.
- Backup duration, integrity result and copied event count.
- Peak Python-traced memory allocation across synthetic event generation and the benchmark workload. This uses `tracemalloc`; it is not process RSS and excludes native allocations.

The CI matrix runs this benchmark on Python 3.11, 3.12 and 3.13. Results are specific to the ephemeral GitHub-hosted runner and should be used for regression comparison only. Do not treat them as production sizing or service-level objectives.


## Latest CI observations

Workflow [51362368220](https://github.com/ZeroFluxAI/Mini-AI-SOC-Security-Alert-Analyzer/actions/runs/51362368220) completed successfully on all three Python versions. Each job ran Ruff, 163 tests, the OT software-lab harness and this benchmark with `--events 2000`.

The benchmark generated 2,100 events (2,000 failures followed by 100 successes). All 2,100 were inserted and present in the backup. Every backup returned `PRAGMA integrity_check = ok`.

| Python | Insert records/s | Correlation events/s | Backup time | DB + WAL | Backup size |
|---|---:|---:|---:|---:|---:|
| 3.11 | 593.16 | 618,891.58 | 8.7 ms | 1,433,600 bytes | 1,433,600 bytes |
| 3.12 | 714.46 | 427,902.94 | 5.5 ms | 1,433,600 bytes | 1,433,600 bytes |
| 3.13 | 593.02 | 518,709.48 | 8.9 ms | 1,433,600 bytes | 1,433,600 bytes |

These are single-run observations on GitHub-hosted CI runners. The differences across runner/Python environments demonstrate why they are not a capacity guarantee. The new `peak_traced_memory_bytes` field measures Python allocations with `tracemalloc`, including generated event objects; it is not an operating-system RSS measurement and excludes native allocations. The event insert metric includes one SQLite connection/transaction per event, matching the current `EventStore.add` API call pattern. Correlation throughput measures the in-memory rule over the generated event list; it excludes ingestion and API overhead.

## Retention boundary

This benchmark intentionally does not delete or age out events. The current event store does not expose an approved event-retention policy or deletion workflow. A retention policy must define evidence preservation, alert/incident references, legal or operational hold, backup behavior, deletion auditability and recovery before any pruning implementation is considered.

## Deployment acceptance

For deployment capacity certification, rerun the same benchmark and a separate sustained-load test on the actual target host, storage medium and deployment configuration. Record hardware, filesystem, SQLite settings, event payload distribution, concurrency, workload duration, database size, backup duration and recovery behavior. Agree capacity targets before interpreting the results.
