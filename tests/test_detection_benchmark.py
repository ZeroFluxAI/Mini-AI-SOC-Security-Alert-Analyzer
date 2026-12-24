import importlib.util
from pathlib import Path

import pytest


SCRIPT = Path(__file__).resolve().parents[1] / "tools" / "detection_benchmark.py"
SPEC = importlib.util.spec_from_file_location("detection_benchmark", SCRIPT)
benchmark = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(benchmark)
run_benchmark = benchmark.run_benchmark


def test_synthetic_benchmark_verifies_ingest_correlation_and_backup():
    result = run_benchmark(event_count=40)
    assert result["synthetic_events"] == 42
    assert result["inserted_events"] == 42
    assert result["persisted_event_count"] == 42
    assert result["correlation_alerts"] == 2
    assert result["backup_event_count"] == 42
    assert result["backup_integrity"] == "ok"
    assert result["sqlite_database_and_wal_bytes"] > 0
    assert result["sqlite_backup_bytes"] > 0
    assert result["peak_traced_memory_bytes"] > 0
    assert "tracemalloc" in result["memory_measurement_scope"]
    assert result["retention_policy"].startswith("not exercised")


def test_synthetic_benchmark_rejects_unbounded_workload():
    with pytest.raises(ValueError, match="between 10 and 20000"):
        run_benchmark(event_count=9)
