from datetime import UTC, datetime
from uuid import uuid4

import pytest

from minisoc.ot_visibility import (
    OTFlowObservation,
    OTFlowRecord,
    OTProtocol,
    identify_protocol,
)
from minisoc.store import EventStore


def _record(index: int) -> OTFlowRecord:
    observation = OTFlowObservation(
        flow_id=uuid4(),
        observed_at=datetime.now(UTC),
        source_ip="192.0.2.10",
        destination_ip="192.0.2.20",
        source_port=51000 + index,
        destination_port=502,
        transport="tcp",
        source_zone="IT-OT-DMZ",
        destination_zone="OT-CELL-1",
        packet_count=2,
        byte_count=128,
    )
    return OTFlowRecord(
        flow=observation,
        sensor_id="sensor-atomic",
        protocol=identify_protocol(observation),
    )


def test_ot_flow_batch_is_atomic_when_an_audit_write_fails(monkeypatch):
    store = EventStore(":memory:")
    records = [_record(1), _record(2), _record(3)]
    original = EventStore._insert_audit
    calls = 0

    def fail_during_second_audit(connection, audit_record):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise RuntimeError("simulated audit persistence failure")
        original(connection, audit_record)

    monkeypatch.setattr(
        EventStore, "_insert_audit", staticmethod(fail_during_second_audit)
    )

    with pytest.raises(RuntimeError, match="simulated audit"):
        store.ingest_ot_flows_batch(records)

    connection = store._connect()
    try:
        assert connection.execute("SELECT COUNT(*) FROM ot_flows").fetchone()[0] == 0
        assert connection.execute(
            "SELECT COUNT(*) FROM events WHERE event_type='ot.network.flow'"
        ).fetchone()[0] == 0
        assert connection.execute(
            "SELECT COUNT(*) FROM audit_log WHERE action='ot.flow_ingested'"
        ).fetchone()[0] == 0
    finally:
        connection.close()
    store.close()


def test_ot_flow_batch_reports_duplicates_without_duplicate_events_or_audits():
    store = EventStore(":memory:")
    first = _record(10)
    second = _record(11)

    outcomes = store.ingest_ot_flows_batch([first, second])
    assert [inserted for inserted, _ in outcomes] == [True, True]

    replay = store.ingest_ot_flows_batch([first, second])
    assert replay == [(False, False), (False, False)]

    connection = store._connect()
    try:
        assert connection.execute("SELECT COUNT(*) FROM ot_flows").fetchone()[0] == 2
        assert connection.execute(
            "SELECT COUNT(*) FROM events WHERE event_type='ot.network.flow'"
        ).fetchone()[0] == 2
        assert connection.execute(
            "SELECT COUNT(*) FROM audit_log WHERE action='ot.flow_ingested'"
        ).fetchone()[0] == 2
    finally:
        connection.close()
    store.close()


def test_ot_flow_batch_rejects_empty_and_oversized_input():
    store = EventStore(":memory:")
    with pytest.raises(ValueError, match="not be empty"):
        store.ingest_ot_flows_batch([])
    with pytest.raises(ValueError, match="250"):
        store.ingest_ot_flows_batch([_record(i) for i in range(251)])
    store.close()
