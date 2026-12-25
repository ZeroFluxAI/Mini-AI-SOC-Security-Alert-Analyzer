from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from fastapi.testclient import TestClient

from minisoc.detection import Alert
from minisoc.models import SecurityEvent, Severity
from minisoc.api import create_app
from minisoc.store import EventStore


ANALYST = "a" * 32
VIEWER = "v" * 32


def make_event(message: str = "Repeated authentication failure") -> SecurityEvent:
    return SecurityEvent(
        source="test-sensor",
        source_type="host",
        event_type="authentication.failed",
        observed_at=datetime.now(UTC),
        message=message,
        host="workstation-01",
        raw={"fixture_secret": "must-not-be-sent-to-the-model"},
    )


def make_alert(event: SecurityEvent) -> Alert:
    return Alert(
        rule_id="TEST-AUTH-001",
        title="Repeated authentication failures",
        severity=Severity.HIGH,
        description="Several authentication failures were observed.",
        event_ids=[event.event_id],
        host=event.host,
    )


def make_client(store: EventStore) -> TestClient:
    return TestClient(create_app(store, {
        ANALYST: "analyst:analyst-01",
        VIEWER: "viewer:viewer-01",
    }))


def test_incident_ai_summary_is_analyst_only_disabled_by_default_and_read_only(monkeypatch):
    monkeypatch.delenv("MINISOC_AI_ENABLED", raising=False)
    store = EventStore(":memory:")
    event = make_event()
    store.add(event)
    alert = make_alert(event)
    store.save_alert(alert)
    client = make_client(store)
    headers = {"X-SOC-Token": ANALYST}
    incident_response = client.post(
        "/api/v1/incidents",
        headers=headers,
        json={
            "title": "Authentication investigation",
            "description": "Review the linked authentication events.",
            "severity": "high",
            "event_ids": [],
            "alert_ids": [str(alert.alert_id)],
        },
    )
    assert incident_response.status_code == 201
    incident_id = incident_response.json()["incident_id"]

    viewer = client.post(
        f"/api/v1/incidents/{incident_id}/ai-summary",
        headers={"X-SOC-Token": VIEWER},
    )
    assert viewer.status_code == 403
    disabled = client.post(
        f"/api/v1/incidents/{incident_id}/ai-summary",
        headers=headers,
    )
    assert disabled.status_code == 503
    incident_before = store.get_incident(incident_id)
    assert incident_before is not None
    assert incident_before.status.value == "open"
    store.close()


def test_incident_ai_summary_uses_only_linked_events_and_records_audit(monkeypatch):
    import json

    monkeypatch.setenv("MINISOC_AI_ENABLED", "1")
    store = EventStore(":memory:")
    first = make_event("Failed login from workstation-01")
    unrelated = make_event("Unrelated DNS lookup")
    store.add(first)
    store.add(unrelated)
    linked_alert = make_alert(first)
    store.save_alert(linked_alert)
    captured = {}

    def fake_advisory(alert, events, **kwargs):
        captured["alert"] = alert
        captured["events"] = events
        captured["kwargs"] = kwargs
        return json.dumps({"schema_version": 1, "summary": "Linked evidence summary"})

    monkeypatch.setattr("minisoc.api.request_local_advisory", fake_advisory)
    client = make_client(store)
    created = client.post(
        "/api/v1/incidents",
        headers={"X-SOC-Token": ANALYST},
        json={
            "title": "Authentication investigation",
            "description": "Summarize the evidence and uncertainty.",
            "severity": "high",
            "alert_ids": [str(linked_alert.alert_id)],
        },
    )
    assert created.status_code == 201
    incident_id = created.json()["incident_id"]
    response = client.post(
        f"/api/v1/incidents/{incident_id}/ai-summary",
        headers={"X-SOC-Token": ANALYST},
    )

    assert response.status_code == 200
    result = response.json()
    assert result["incident_id"] == incident_id
    assert result["model"] == "minisoc-ai"
    assert result["advisory_only"] is True
    assert result["evidence_event_count"] == 1
    assert captured["alert"].rule_id == "MINISOC-INCIDENT-SUMMARY"
    assert captured["alert"].title == "Authentication investigation"
    assert [item.event_id for item in captured["events"]] == [first.event_id]
    assert captured["kwargs"]["timeout"] == 20
    incident_after = store.get_incident(incident_id)
    assert incident_after is not None
    assert incident_after.status.value == "open"
    assert incident_after.version == created.json()["version"]
    audit = store.list_audit(limit=20, entity_type="incident", entity_id=incident_id)
    assert any(item.action == "ai.incident_summary.generated" for item in audit)
    store.close()


def test_incident_ai_summary_rejects_cases_without_available_evidence(monkeypatch):
    monkeypatch.setenv("MINISOC_AI_ENABLED", "1")
    store = EventStore(":memory:")
    client = make_client(store)
    created = client.post(
        "/api/v1/incidents",
        headers={"X-SOC-Token": ANALYST},
        json={"title": "Empty evidence case", "severity": "low"},
    )
    assert created.status_code == 201
    response = client.post(
        f"/api/v1/incidents/{created.json()['incident_id']}/ai-summary",
        headers={"X-SOC-Token": ANALYST},
    )
    assert response.status_code == 422
    store.close()


def test_analyst_query_is_evidence_scoped_and_does_not_audit_question_text(monkeypatch):
    import json

    monkeypatch.setenv("MINISOC_AI_ENABLED", "1")
    store = EventStore(":memory:")
    event = make_event("Failed login from workstation-01")
    store.add(event)
    captured = {}

    def fake_advisory(alert, events, **kwargs):
        captured["alert"] = alert
        captured["events"] = events
        return json.dumps({"schema_version": 1, "summary": "Evidence-grounded answer"})

    monkeypatch.setattr("minisoc.api.request_local_advisory", fake_advisory)
    client = make_client(store)
    question = "Explain the sequence and identify what evidence is missing."
    response = client.post(
        "/api/v1/ai/analyst-query",
        headers={"X-SOC-Token": ANALYST},
        json={"question": question, "event_ids": [str(event.event_id)]},
    )

    assert response.status_code == 200
    result = response.json()
    assert result["advisory_only"] is True
    assert result["evidence_event_count"] == 1
    assert captured["alert"].rule_id == "MINISOC-ANALYST-QUERY"
    assert captured["alert"].description == question
    assert [item.event_id for item in captured["events"]] == [event.event_id]
    audit = store.list_audit(limit=10, entity_type="ai_query")
    query_audit = next(item for item in audit if item.action == "ai.analyst_query.generated")
    assert question not in str(query_audit.details)
    store.close()


def test_analyst_query_rejects_viewers_missing_events_and_duplicate_ids(monkeypatch):
    monkeypatch.setenv("MINISOC_AI_ENABLED", "1")
    store = EventStore(":memory:")
    event = make_event()
    store.add(event)
    client = make_client(store)

    viewer = client.post(
        "/api/v1/ai/analyst-query",
        headers={"X-SOC-Token": VIEWER},
        json={"question": "Explain this event sequence.", "event_ids": [str(event.event_id)]},
    )
    assert viewer.status_code == 403

    missing = client.post(
        "/api/v1/ai/analyst-query",
        headers={"X-SOC-Token": ANALYST},
        json={"question": "Explain this event sequence.", "event_ids": [str(uuid4())]},
    )
    assert missing.status_code == 422

    duplicate = client.post(
        "/api/v1/ai/analyst-query",
        headers={"X-SOC-Token": ANALYST},
        json={
            "question": "Explain this event sequence.",
            "event_ids": [str(event.event_id), str(event.event_id)],
        },
    )
    assert duplicate.status_code == 422
    store.close()
