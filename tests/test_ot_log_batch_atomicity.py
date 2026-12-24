from datetime import UTC, datetime
from uuid import uuid4

import pytest

from minisoc.ot_logs import OTDeviceLog, OTDeviceLogRecord
from minisoc.store import EventStore


def _record(index: int) -> OTDeviceLogRecord:
    return OTDeviceLogRecord(
        sensor_id="ot-sensor-batch",
        observation=OTDeviceLog(
            event_id=uuid4(),
            observed_at=datetime.now(UTC),
            host=f"PLC-CELL-{index:02d}",
            device_role="plc",
            event_code="program_download",
            severity="medium",
            message="Controller logic download completed",
        ),
    )


def test_ot_device_log_batch_rolls_back_on_audit_failure(monkeypatch):
    store = EventStore(":memory:")
    records = [_record(1), _record(2), _record(3)]
    original = EventStore._insert_audit
    calls = 0

    def fail_on_second_audit(connection, audit_record):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise RuntimeError("simulated audit write failure")
        original(connection, audit_record)

    monkeypatch.setattr(
        EventStore, "_insert_audit", staticmethod(fail_on_second_audit)
    )
    with pytest.raises(RuntimeError, match="simulated audit"):
        store.ingest_ot_device_logs_batch(records)

    with store._connect() as connection:
        assert connection.execute(
            "SELECT COUNT(*) FROM events WHERE json_extract(payload, '$.source_type')='ot-device-log'"
        ).fetchone()[0] == 0
        assert connection.execute(
            "SELECT COUNT(*) FROM alerts WHERE rule_id='MINISOC-OT-LOG-001'"
        ).fetchone()[0] == 0
        assert connection.execute(
            "SELECT COUNT(*) FROM audit_log WHERE action='ot.device_log_ingested'"
        ).fetchone()[0] == 0
    store.close()


def test_ot_device_log_batch_is_idempotent_and_bounded():
    store = EventStore(":memory:")
    records = [_record(1), _record(2)]
    result = store.ingest_ot_device_logs_batch(records)
    assert result == [(True, True), (True, True)]
    replay = store.ingest_ot_device_logs_batch(records)
    assert replay == [(False, False), (False, False)]

    with store._connect() as connection:
        assert connection.execute(
            "SELECT COUNT(*) FROM events WHERE json_extract(payload, '$.source_type')='ot-device-log'"
        ).fetchone()[0] == 2
        assert connection.execute(
            "SELECT COUNT(*) FROM alerts WHERE rule_id='MINISOC-OT-LOG-001'"
        ).fetchone()[0] == 2
        assert connection.execute(
            "SELECT COUNT(*) FROM audit_log WHERE action='ot.device_log_ingested'"
        ).fetchone()[0] == 2

    with pytest.raises(ValueError, match="not be empty"):
        store.ingest_ot_device_logs_batch([])
    with pytest.raises(ValueError, match="250"):
        store.ingest_ot_device_logs_batch([_record(i) for i in range(251)])
    store.close()
