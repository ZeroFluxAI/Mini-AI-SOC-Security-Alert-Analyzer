from uuid import UUID, uuid4

from minisoc.detection import Alert
from minisoc.models import Severity
from minisoc.store import EventStore
from minisoc.workflows import AlertStatus, AlertStatusUpdate


def _alert(host: str, *, rule_id: str = "TEST-DEDUP-001",
           severity: Severity = Severity.HIGH) -> Alert:
    return Alert(
        rule_id=rule_id,
        title="Repeated suspicious activity",
        severity=severity,
        description="Deterministic test alert.",
        event_ids=[uuid4()],
        host=host,
    )


def test_recent_open_alert_merges_new_evidence_for_same_rule_and_host():
    store = EventStore(":memory:")
    first = _alert("workstation-01")
    second = _alert("workstation-01")

    assert store.save_alert(first) is True
    assert store.save_alert(second) is False

    records = store.list_alerts(limit=20)
    assert len(records) == 1
    record = records[0]
    assert record.alert.alert_id == first.alert_id
    assert set(record.alert.event_ids) == set(first.event_ids + second.event_ids)
    assert all(isinstance(item, UUID) for item in record.alert.event_ids)
    assert record.version == 2
    assert any(
        item.action == "alert.evidence_merged"
        and item.entity_id == str(first.alert_id)
        for item in store.list_audit(limit=20)
    )
    store.close()


def test_alert_merge_escalates_severity_but_never_downgrades():
    store = EventStore(":memory:")
    first = _alert("workstation-02", severity=Severity.MEDIUM)
    second = _alert("workstation-02", severity=Severity.CRITICAL)
    third = _alert("workstation-02", severity=Severity.LOW)

    assert store.save_alert(first) is True
    assert store.save_alert(second) is False
    assert store.save_alert(third) is False

    records = store.list_alerts(limit=20)
    assert len(records) == 1
    assert records[0].alert.severity == Severity.CRITICAL

    with store._connect() as connection:
        indexed_severity = connection.execute(
            "SELECT severity FROM alerts WHERE alert_id=?",
            (str(first.alert_id),),
        ).fetchone()[0]
    assert indexed_severity == "critical"
    store.close()


def test_alerts_from_different_hosts_or_rules_are_not_merged():
    store = EventStore(":memory:")
    first = _alert("workstation-a")
    other_host = _alert("workstation-b")
    other_rule = _alert("workstation-a", rule_id="TEST-DEDUP-002")

    assert store.save_alert(first) is True
    assert store.save_alert(other_host) is True
    assert store.save_alert(other_rule) is True
    assert len(store.list_alerts(limit=20)) == 3
    store.close()


def test_closed_alert_is_not_reopened_or_merged():
    store = EventStore(":memory:")
    first = _alert("workstation-closed")
    second = _alert("workstation-closed")
    assert store.save_alert(first) is True
    updated = store.update_alert_status(
        first.alert_id,
        AlertStatusUpdate(status=AlertStatus.CLOSED, expected_version=1),
        "analyst-1",
    )
    assert updated is not None
    assert store.save_alert(second) is True
    records = store.list_alerts(limit=20)
    assert len(records) == 2
    assert {record.status for record in records} == {
        AlertStatus.CLOSED,
        AlertStatus.NEW,
    }
    store.close()
