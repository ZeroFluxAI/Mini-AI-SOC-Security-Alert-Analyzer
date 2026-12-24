from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from minisoc.api import create_app
from minisoc.detection import FailedAuthenticationBurstRule
from minisoc.models import SecurityEvent
from minisoc.store import EventStore


ADMIN = "a" * 32
TOKENS = {ADMIN: "admin"}
HEADERS = {"X-SOC-Token": ADMIN}


def event(host, seconds, kind="authentication.failed"):
    return SecurityEvent(
        source="test", source_type="unit", event_type=kind, host=host,
        user_identity="alice",
        observed_at=datetime(2026, 12, 1, tzinfo=UTC) + timedelta(seconds=seconds),
    )


def test_failed_auth_burst_generates_evidence_linked_alert():
    events = [event("workstation-7", n) for n in range(5)]
    alerts = FailedAuthenticationBurstRule(threshold=5, window_seconds=60).evaluate(events)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "MINISOC-AUTH-001"
    assert len(alerts[0].event_ids) == 5


def test_non_auth_events_do_not_trigger_rule():
    events = [event("host-a", n, "process.started") for n in range(10)]
    assert FailedAuthenticationBurstRule().evaluate(events) == []


def test_hosts_are_correlated_separately():
    events = [event("host-a", n) for n in range(3)] + [event("host-b", n) for n in range(3)]
    assert FailedAuthenticationBurstRule(threshold=5).evaluate(events) == []


def test_rule_rejects_invalid_configuration():
    with pytest.raises(ValueError):
        FailedAuthenticationBurstRule(threshold=1)


def test_detection_api_returns_only_its_store_events():
    with TestClient(create_app(EventStore(":memory:"), TOKENS)) as client:
        for second in range(5):
            item = event("api-detection-host", second)
            response = client.post("/api/v1/events", json=item.model_dump(mode="json"), headers=HEADERS)
            assert response.status_code == 202
        response = client.post("/api/v1/detections/evaluate", headers=HEADERS)
        assert response.status_code == 200
        alerts = response.json()
        assert len(alerts) == 1
        assert alerts[0]["host"] == "api-detection-host"
        assert len(alerts[0]["event_ids"]) == 5



def test_detection_alerts_are_persisted_and_idempotent():
    store = EventStore(":memory:")
    items = [event("repeat-host", n) for n in range(5)]
    for item in items:
        store.add(item)
    first = FailedAuthenticationBurstRule().evaluate(store.list_events())
    second = FailedAuthenticationBurstRule().evaluate(store.list_events())
    assert first[0].alert_id == second[0].alert_id
    assert store.save_alert(first[0]) is True
    assert store.save_alert(second[0]) is False
    assert [record.alert for record in store.list_alerts()] == first
    store.close()


def test_detection_api_persists_alerts_for_analyst_review():
    store = EventStore(":memory:")
    with TestClient(create_app(store, TOKENS)) as client:
        for second in range(5):
            item = event("persisted-host", second)
            assert client.post(
                "/api/v1/events", json=item.model_dump(mode="json"), headers=HEADERS
            ).status_code == 202
        assert client.post("/api/v1/detections/evaluate", headers=HEADERS).status_code == 200
        response = client.get("/api/v1/alerts", headers=HEADERS)
        assert response.status_code == 200
        assert len(response.json()) == 1
        assert client.get("/api/v1/audit", headers=HEADERS).status_code == 200


def test_detection_api_catalog_and_failed_then_successful_correlation():
    store = EventStore(":memory:")
    for second, kind in enumerate([
        "authentication.failed", "authentication.failed",
        "authentication.failed", "authentication.succeeded",
    ]):
        store.add(event("sequence-host", second, kind))
    with TestClient(create_app(store, TOKENS)) as client:
        catalog = client.get("/api/v1/detections/catalog", headers=HEADERS)
        assert catalog.status_code == 200
        assert {item["rule_id"] for item in catalog.json()} >= {
            "MINISOC-AUTH-001", "MINISOC-AUTH-002"
        }
        response = client.post("/api/v1/detections/evaluate", headers=HEADERS)
        assert response.status_code == 200
        alerts = response.json()
        correlated = [item for item in alerts if item["rule_id"] == "MINISOC-AUTH-002"]
        assert len(correlated) == 1
        assert len(correlated[0]["event_ids"]) == 4
