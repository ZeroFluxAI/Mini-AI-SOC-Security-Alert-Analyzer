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

The CI matrix runs this benchmark on Python 3.11, 3.12 and 3.13. Results are specific to the ephemeral GitHub-hosted runner and should be used for regression comparison only. Do not treat them as production sizing or service-level objectives.

## Retention boundary

This benchmark intentionally does not delete or age out events. The current event store does not expose an approved event-retention policy or deletion workflow. A retention policy must define evidence preservation, alert/incident references, legal or operational hold, backup behavior, deletion auditability and recovery before any pruning implementation is considered.

## Deployment acceptance

For deployment capacity certification, rerun the same benchmark and a separate sustained-load test on the actual target host, storage medium and deployment configuration. Record hardware, filesystem, SQLite settings, event payload distribution, concurrency, workload duration, database size, backup duration and recovery behavior. Agree capacity targets before interpreting the results.
