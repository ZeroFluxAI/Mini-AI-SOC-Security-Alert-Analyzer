from datetime import UTC, datetime
from uuid import uuid4

from fastapi.testclient import TestClient

from minisoc.api import create_app
from minisoc.detection import Alert
from minisoc.models import SecurityEvent, Severity
from minisoc.store import EventStore


ADMIN = "a" * 32
ANALYST = "n" * 32
VIEWER = "v" * 32
TOKENS = {
    ADMIN: "admin:primary-admin",
    ANALYST: "analyst:incident-responder",
    VIEWER: "viewer:read-only",
}


def _seed_store():
    store = EventStore(":memory:")
    event = SecurityEvent(
        event_id=uuid4(),
        observed_at=datetime.now(UTC),
        source="collector:edge-01",
        source_type="linux",
        event_type="authentication.failed",
        severity=Severity.HIGH,
        host="finance-db.internal",
        message="login failed for analyst@example.invalid",
        raw={"command_line": "tool --password=do-not-disclose"},
        tags=["authentication", "sensitive-user=alice@example.invalid"],
    )
    store.add(event)
    alert = Alert(
        rule_id="TEST-AUTH-001",
        title="Authentication failure",
        severity=Severity.HIGH,
        description="A login failure was observed.",
        event_ids=[event.event_id],
        host=event.host,
    )
    store.save_alert(alert)
    return store, event, alert


def test_viewer_event_list_and_timeline_do_not_expose_raw_evidence():
    store, event, alert = _seed_store()
    with TestClient(create_app(store, TOKENS)) as client:
        headers = {"X-SOC-Token": VIEWER}
        events = client.get("/api/v1/events?limit=10", headers=headers)
        assert events.status_code == 200
        assert len(events.json()) == 1
        summary = events.json()[0]
        assert summary["event_id"] == str(event.event_id)
        assert "raw" not in summary
        assert "message" not in summary
        assert "host" not in summary
        assert "tags" not in summary
        assert "sensitive-user" not in events.text
        assert "finance-db.internal" not in events.text
        assert "do-not-disclose" not in events.text

        timeline = client.get(
            f"/api/v1/alerts/{alert.alert_id}/timeline",
            headers=headers,
        )
        assert timeline.status_code == 200
        assert "raw" not in timeline.json()[0]
        assert "message" not in timeline.json()[0]

        evidence = client.get(
            f"/api/v1/events/{event.event_id}/evidence",
            headers=headers,
        )
        assert evidence.status_code == 403
    store.close()


def test_analyst_can_read_and_audit_raw_event_evidence():
    store, event, _alert = _seed_store()
    with TestClient(create_app(store, TOKENS)) as client:
        headers = {"X-SOC-Token": ANALYST}
        events = client.get("/api/v1/events?limit=10", headers=headers)
        assert events.status_code == 200
        assert events.json()[0]["raw"]["command_line"] == "tool --password=do-not-disclose"

        evidence = client.get(
            f"/api/v1/events/{event.event_id}/evidence",
            headers=headers,
        )
        assert evidence.status_code == 200
        assert evidence.json()["raw"]["command_line"] == "tool --password=do-not-disclose"

        audit = store.list_audit(limit=10)
        assert any(
            item.action == "event.evidence.read"
            and item.entity_id == str(event.event_id)
            for item in audit
        )
    store.close()


def test_admin_can_read_raw_event_evidence():
    store, event, _alert = _seed_store()
    with TestClient(create_app(store, TOKENS)) as client:
        response = client.get(
            f"/api/v1/events/{event.event_id}/evidence",
            headers={"X-SOC-Token": ADMIN},
        )
        assert response.status_code == 200
        assert response.json()["event_id"] == str(event.event_id)
    store.close()
