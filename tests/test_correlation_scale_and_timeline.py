from datetime import UTC, datetime, timedelta
from uuid import uuid4

from fastapi.testclient import TestClient

from minisoc.api import create_app
from minisoc.correlation import FailedThenSuccessfulAuthenticationRule
from minisoc.detection import Alert
from minisoc.models import SecurityEvent
from minisoc.store import EventStore


TOKEN = "test-analyst-token-with-32-bytes-minimum"


def make_event(kind: str, second: int, host: str = "it-host-01",
               source_type: str = "syslog") -> SecurityEvent:
    return SecurityEvent(
        source="test-collector",
        source_type=source_type,
        event_type=kind,
        host=host,
        observed_at=datetime(2026, 12, 22, tzinfo=UTC) + timedelta(seconds=second),
    )


def test_regression_corpus_covers_it_auth_synonyms_and_ignores_non_auth_families():
    events = [
        make_event("auth.failure", 0),
        make_event("login.failed", 10),
        make_event("authentication.failed", 20),
        make_event("auth.success", 30),
        make_event("ot.modbus.flow", 31, source_type="ot-flow"),
        make_event("ot.plc.event", 32, source_type="ot-device-log"),
        make_event("dns.query", 33, source_type="syslog"),
        make_event("process.started", 34, source_type="windows"),
    ]
    alerts = FailedThenSuccessfulAuthenticationRule().evaluate(events)
    assert len(alerts) == 1
    assert alerts[0].event_ids == [item.event_id for item in events[:4]]


def test_same_timestamp_failure_does_not_precede_success():
    events = [
        make_event("authentication.failed", 0),
        make_event("authentication.failed", 1),
        make_event("authentication.succeeded", 2),
        make_event("authentication.failed", 2),
    ]
    assert FailedThenSuccessfulAuthenticationRule(threshold=3).evaluate(events) == []


def test_sliding_window_handles_large_unmatched_corpus_without_quadratic_scan():
    events = [make_event("authentication.failed", index) for index in range(10_000)]
    events.extend(
        make_event("dns.query", index, source_type="dns")
        for index in range(10_000)
    )
    assert FailedThenSuccessfulAuthenticationRule().evaluate(events) == []


def test_alert_timeline_api_returns_only_linked_events_in_time_order():
    store = EventStore(":memory:")
    events = [make_event("authentication.failed", 2),
              make_event("authentication.failed", 1),
              make_event("authentication.succeeded", 3)]
    for event in events:
        store.add(event)
    alert = Alert(
        alert_id=uuid4(),
        rule_id="MINISOC-AUTH-002",
        title="Authentication correlation",
        severity="high",
        description="Test evidence",
        event_ids=[events[0].event_id, events[2].event_id],
        host="it-host-01",
    )
    store.save_alert(alert)
    app = create_app(event_store=store, api_tokens={TOKEN: "analyst:test-analyst"})
    client = TestClient(app)
    response = client.get(
        f"/api/v1/alerts/{alert.alert_id}/timeline",
        headers={"X-SOC-Token": TOKEN},
    )
    assert response.status_code == 200
    body = response.json()
    assert [item["event_id"] for item in body] == [
        str(events[0].event_id), str(events[2].event_id)
    ]
    assert [item["observed_at"] for item in body] == sorted(
        item["observed_at"] for item in body
    )


def test_alert_timeline_is_authorized_and_returns_404_for_unknown_alert():
    store = EventStore(":memory:")
    app = create_app(event_store=store, api_tokens={
        TOKEN: "viewer:read-only-viewer",
    })
    client = TestClient(app)
    response = client.get(
        f"/api/v1/alerts/{uuid4()}/timeline",
        headers={"X-SOC-Token": TOKEN},
    )
    assert response.status_code == 404


def test_alert_evidence_stays_bounded_during_large_authentication_burst():
    failures = [make_event("authentication.failed", index) for index in range(5_000)]
    success = make_event("authentication.succeeded", 5_001)
    alerts = FailedThenSuccessfulAuthenticationRule().evaluate(failures + [success])
    assert len(alerts) == 1
    assert len(alerts[0].event_ids) == 4
    assert alerts[0].event_ids[-1] == success.event_id
    assert "599 failed authentication events" in alerts[0].description


def test_many_successes_reuse_bounded_recent_failure_evidence():
    failures = [make_event("authentication.failed", index) for index in range(250)]
    successes = [
        make_event("authentication.succeeded", 250 + index)
        for index in range(250)
    ]
    alerts = FailedThenSuccessfulAuthenticationRule().evaluate(failures + successes)
    assert len(alerts) == 250
    assert alerts[-1].event_ids == [
        failures[-3].event_id,
        failures[-2].event_id,
        failures[-1].event_id,
        successes[-1].event_id,
    ]
    assert "250 failed authentication events" in alerts[-1].description


def test_event_evidence_order_is_deterministic_for_equal_timestamps():
    store = EventStore(":memory:")
    events = [make_event("authentication.failed", 7) for _ in range(5)]
    for event in events:
        store.add(event)
    result = store.get_events_by_ids([event.event_id for event in reversed(events)])
    assert [str(event.event_id) for event in result] == sorted(
        str(event.event_id) for event in events
    )


def test_authentication_correlation_accepts_same_host_across_source_types():
    events = [
        make_event("authentication.failed", 0, source_type="syslog"),
        make_event("authentication.failed", 1, source_type="windows"),
        make_event("authentication.failed", 2, source_type="syslog"),
        make_event("authentication.succeeded", 3, source_type="windows"),
    ]
    alerts = FailedThenSuccessfulAuthenticationRule().evaluate(events)
    assert len(alerts) == 1
    assert alerts[0].event_ids == [event.event_id for event in events]
