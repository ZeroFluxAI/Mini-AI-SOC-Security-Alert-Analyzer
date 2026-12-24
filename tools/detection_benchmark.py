"""Reproducible local SQLite and detection microbenchmark (synthetic data only)."""
from __future__ import annotations

import argparse
import json
import platform
import sqlite3
import tempfile
import time
import tracemalloc
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import NAMESPACE_URL, uuid5

from minisoc.correlation import FailedThenSuccessfulAuthenticationRule
from minisoc.models import SecurityEvent
from minisoc.store import EventStore


def build_events(count: int) -> list[SecurityEvent]:
    """Create deterministic synthetic authentication events."""
    start = datetime(2026, 12, 1, tzinfo=UTC)
    failures = [
        SecurityEvent(
            event_id=uuid5(NAMESPACE_URL, f"mini-soc-benchmark:failure:{index}"),
            observed_at=start + timedelta(seconds=index),
            source="benchmark-collector",
            source_type="syslog",
            event_type="authentication.failed",
            host="benchmark-host",
            user_identity="benchmark-user",
            message="Synthetic authentication failure",
        )
        for index in range(count)
    ]
    successes = [
        SecurityEvent(
            event_id=uuid5(NAMESPACE_URL, f"mini-soc-benchmark:success:{index}"),
            observed_at=start + timedelta(seconds=count + index),
            source="benchmark-collector",
            source_type="syslog",
            event_type="authentication.succeeded",
            host="benchmark-host",
            user_identity="benchmark-user",
            message="Synthetic authentication success",
        )
        for index in range(max(1, min(count // 20, 100)))
    ]
    return failures + successes


def _database_bytes(database: Path) -> int:
    return sum(
        candidate.stat().st_size
        for candidate in (
            database,
            Path(f"{database}-wal"),
            Path(f"{database}-shm"),
        )
        if candidate.exists()
    )


def run_benchmark(event_count: int = 2000) -> dict[str, object]:
    """Measure insert, correlation, SQLite footprint and backup integrity."""
    if not 10 <= event_count <= 20_000:
        raise ValueError("event_count must be between 10 and 20000")

    trace_started = not tracemalloc.is_tracing()
    if trace_started:
        tracemalloc.start()
    try:
        events = build_events(event_count)
        return _run_storage_benchmark(events, trace_started)
    finally:
        if trace_started:
            tracemalloc.stop()


def _run_storage_benchmark(
    events: list[SecurityEvent], measure_memory: bool
) -> dict[str, object]:
    """Run the storage/detection workload; report Python-traced peak if available."""
    with tempfile.TemporaryDirectory(prefix="minisoc-benchmark-") as directory:
        root = Path(directory)
        database = root / "minisoc-benchmark.sqlite3"
        backup = root / "minisoc-benchmark-backup.sqlite3"
        store = EventStore(database)

        insert_started = time.perf_counter()
        inserted = sum(1 for event in events if store.add(event))
        insert_seconds = max(time.perf_counter() - insert_started, 1e-9)

        detection_started = time.perf_counter()
        alerts = FailedThenSuccessfulAuthenticationRule().evaluate(events)
        detection_seconds = max(time.perf_counter() - detection_started, 1e-9)

        snapshot = store.metrics_snapshot()
        backup_started = time.perf_counter()
        store.backup_to(backup)
        backup_seconds = max(time.perf_counter() - backup_started, 1e-9)

        with sqlite3.connect(backup) as connection:
            integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
            backup_event_count = connection.execute(
                "SELECT COUNT(*) FROM events"
            ).fetchone()[0]

        database_bytes = _database_bytes(database)
        backup_bytes = backup.stat().st_size
        peak_traced_memory_bytes = (
            tracemalloc.get_traced_memory()[1] if measure_memory else None
        )
        expected_events = len(events)
        if inserted != expected_events or snapshot["events"] != expected_events:
            raise AssertionError("event ingestion count mismatch")
        if backup_event_count != expected_events or integrity != "ok":
            raise AssertionError("SQLite backup integrity/count check failed")

        return {
            "benchmark": "mini-soc-synthetic-detection-storage",
            "python": platform.python_version(),
            "platform": platform.platform(),
            "synthetic_events": expected_events,
            "inserted_events": inserted,
            "event_insert_records_per_second": round(inserted / insert_seconds, 2),
            "event_insert_seconds": round(insert_seconds, 4),
            "correlation_alerts": len(alerts),
            "correlation_events_per_second": round(
                len(events) / detection_seconds, 2
            ),
            "correlation_seconds": round(detection_seconds, 4),
            "persisted_event_count": snapshot["events"],
            "sqlite_database_and_wal_bytes": database_bytes,
            "sqlite_backup_bytes": backup_bytes,
            "backup_seconds": round(backup_seconds, 4),
            "backup_integrity": integrity,
            "backup_event_count": backup_event_count,
            "peak_traced_memory_bytes": peak_traced_memory_bytes,
            "memory_measurement_scope": (
                "Python tracemalloc peak; excludes native allocations and process RSS"
                if measure_memory else "not measured because tracing was already active"
            ),
            "retention_policy": "not exercised; no event deletion performed",
        }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=int, default=2000)
    args = parser.parse_args()
    print(json.dumps(run_benchmark(args.events), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
