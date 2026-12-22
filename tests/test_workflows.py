from fastapi.testclient import TestClient

from minisoc.api import create_app
from minisoc.store import EventStore
from minisoc.workflows import IncidentCreate, IncidentStatus, IncidentUpdate


ADMIN = "a" * 32
VIEWER = "v" * 32
ANALYST = "n" * 32
TOKENS = {ADMIN: "admin", VIEWER: "viewer", ANALYST: "analyst"}
HEADERS = {
    "admin": {"X-SOC-Token": ADMIN},
    "viewer": {"X-SOC-Token": VIEWER},
    "analyst": {"X-SOC-Token": ANALYST},
}


def test_incident_lifecycle_persists_and_audits():
    store = EventStore(":memory:")
    with TestClient(create_app(store, TOKENS)) as client:
        created = client.post(
            "/api/v1/incidents",
            json=IncidentCreate(
                title="Repeated authentication failures",
                description="Review workstation login activity.",
                severity="high",
            ).model_dump(mode="json"),
            headers=HEADERS["analyst"],
        )
        assert created.status_code == 201
        incident = created.json()
        assert incident["status"] == "open"
        assert incident["version"] == 1

        updated = client.patch(
            f"/api/v1/incidents/{incident['incident_id']}",
            json=IncidentUpdate(
                status=IncidentStatus.INVESTIGATING,
                assigned_to="soc-analyst",
                expected_version=1,
            ).model_dump(mode="json"),
            headers=HEADERS["analyst"],
        )
        assert updated.status_code == 200
        assert updated.json()["status"] == "investigating"
        assert updated.json()["version"] == 2

        stale = client.patch(
            f"/api/v1/incidents/{incident['incident_id']}",
            json={"status": "resolved", "expected_version": 1},
            headers=HEADERS["analyst"],
        )
        assert stale.status_code == 409

        read = client.get(
            f"/api/v1/incidents/{incident['incident_id']}", headers=HEADERS["viewer"]
        )
        assert read.status_code == 200
        assert read.json()["assigned_to"] == "soc-analyst"

        audit = client.get("/api/v1/audit", headers=HEADERS["admin"])
        assert audit.status_code == 200
        actions = [entry["action"] for entry in audit.json()]
        assert "incident.created" in actions
        assert "incident.updated" in actions


def test_viewer_cannot_change_incident_state():
    with TestClient(create_app(EventStore(":memory:"), TOKENS)) as client:
        created = client.post(
            "/api/v1/incidents",
            json={"title": "Review endpoint event"},
            headers=HEADERS["analyst"],
        )
        incident_id = created.json()["incident_id"]
        response = client.patch(
            f"/api/v1/incidents/{incident_id}",
            json={"status": "resolved", "expected_version": 1},
            headers=HEADERS["viewer"],
        )
        assert response.status_code == 403


def test_incident_status_filter_and_missing_resource():
    with TestClient(create_app(EventStore(":memory:"), TOKENS)) as client:
        client.post(
            "/api/v1/incidents",
            json={"title": "Suspicious authentication activity"},
            headers=HEADERS["analyst"],
        )
        assert len(client.get(
            "/api/v1/incidents?status=open", headers=HEADERS["viewer"]
        ).json()) == 1
        assert client.get(
            "/api/v1/incidents?status=invalid", headers=HEADERS["viewer"]
        ).status_code == 422


def test_alert_acknowledgement_is_versioned_and_audited():
    from minisoc.detection import Alert
    from minisoc.models import Severity
    from minisoc.workflows import AlertStatus, AlertStatusUpdate

    store = EventStore(":memory:")
    alert = Alert(
        rule_id="MINISOC-AUTH-001",
        title="Repeated failed authentication attempts",
        severity=Severity.HIGH,
        description="Five failures in a short period.",
        event_ids=[],
    )
    assert store.save_alert(alert) is True
    assert store.save_alert(alert) is False
    first = store.list_alerts()[0]
    assert first.status == AlertStatus.NEW
    updated = store.update_alert_status(
        alert.alert_id,
        AlertStatusUpdate(status=AlertStatus.ACKNOWLEDGED, expected_version=1),
        "analyst-1",
    )
    assert updated is not None
    assert updated.status == AlertStatus.ACKNOWLEDGED
    assert updated.version == 2
    assert store.update_alert_status(
        alert.alert_id,
        AlertStatusUpdate(status=AlertStatus.CLOSED, expected_version=1),
        "analyst-1",
    ) is None
    assert store.list_alerts(status=AlertStatus.ACKNOWLEDGED)[0].alert.alert_id == alert.alert_id
    assert any(item.action == "alert.status_changed" for item in store.list_audit())


def test_alert_status_api_enforces_analyst_role_and_version():
    from minisoc.detection import Alert
    from minisoc.models import Severity

    store = EventStore(":memory:")
    alert = Alert(
        rule_id="MINISOC-AUTH-001", title="Repeated failures",
        severity=Severity.HIGH, description="Evidence attached.", event_ids=[],
    )
    store.save_alert(alert)
    with TestClient(create_app(store, TOKENS)) as client:
        denied = client.patch(
            f"/api/v1/alerts/{alert.alert_id}",
            json={"status": "acknowledged", "expected_version": 1},
            headers=HEADERS["viewer"],
        )
        assert denied.status_code == 403
        accepted = client.patch(
            f"/api/v1/alerts/{alert.alert_id}",
            json={"status": "acknowledged", "expected_version": 1},
            headers=HEADERS["analyst"],
        )
        assert accepted.status_code == 200
        assert accepted.json()["status"] == "acknowledged"
        stale = client.patch(
            f"/api/v1/alerts/{alert.alert_id}",
            json={"status": "closed", "expected_version": 1},
            headers=HEADERS["analyst"],
        )
        assert stale.status_code == 409


def test_incident_creation_rejects_missing_evidence_references():
    from uuid import uuid4

    import pytest

    store = EventStore(":memory:")
    with pytest.raises(ValueError, match="unknown event ID"):
        store.create_incident(
            IncidentCreate(
                title="Evidence integrity check",
                event_ids=[uuid4()],
            ),
            "analyst-1",
        )


def test_incident_api_rejects_unknown_evidence_reference():
    from uuid import uuid4

    with TestClient(create_app(EventStore(":memory:"), TOKENS)) as client:
        response = client.post(
            "/api/v1/incidents",
            json={
                "title": "Incident with unknown event",
                "event_ids": [str(uuid4())],
            },
            headers=HEADERS["analyst"],
        )
        assert response.status_code == 422
        assert "unknown event ID" in response.json()["detail"]


def test_audit_hash_chain_detects_database_tampering(tmp_path):
    import sqlite3

    store = EventStore(tmp_path / "audit.db")
    store.record_audit("admin-1", "test.created", "test", "item-1", {"value": "safe"})
    store.record_audit("admin-1", "test.updated", "test", "item-1", {"value": "changed"})
    valid = store.verify_audit_chain()
    assert valid.valid is True
    assert valid.entries == 2
    with sqlite3.connect(store.path) as connection:
        connection.execute(
            "UPDATE audit_log SET payload=? WHERE rowid=(SELECT MIN(rowid) FROM audit_log)",
            ('{"tampered":true}',),
        )
    assert store.verify_audit_chain().valid is False


def test_audit_integrity_endpoint_is_admin_only():
    store = EventStore(":memory:")
    store.record_audit("admin-1", "test.created", "test", "item-1", {})
    with TestClient(create_app(store, TOKENS)) as client:
        assert client.get(
            "/api/v1/audit/integrity", headers=HEADERS["viewer"]
        ).status_code == 403
        result = client.get(
            "/api/v1/audit/integrity", headers=HEADERS["admin"]
        )
        assert result.status_code == 200
        assert result.json()["valid"] is True


def test_audit_hash_chain_migrates_legacy_records(tmp_path):
    import json
    import sqlite3

    from minisoc.workflows import AuditRecord

    path = tmp_path / "legacy-audit.db"
    legacy = AuditRecord(
        actor="admin-legacy", action="legacy.imported",
        entity_type="migration", entity_id="legacy-1",
    )
    with sqlite3.connect(path) as connection:
        connection.execute(
            """CREATE TABLE audit_log (
                audit_id TEXT PRIMARY KEY, actor TEXT NOT NULL, action TEXT NOT NULL,
                entity_type TEXT NOT NULL, entity_id TEXT NOT NULL,
                occurred_at TEXT NOT NULL, payload TEXT NOT NULL
            )"""
        )
        connection.execute(
            "INSERT INTO audit_log VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                str(legacy.audit_id), legacy.actor, legacy.action, legacy.entity_type,
                legacy.entity_id, legacy.occurred_at.isoformat(),
                json.dumps(legacy.model_dump(mode="json"), separators=(",", ":"), sort_keys=True),
            ),
        )
    store = EventStore(path)
    assert store.verify_audit_chain().valid is True
    assert store.verify_audit_chain().entries == 1
    store.record_audit("admin-1", "test.created", "test", "new-1", {})
    assert store.verify_audit_chain().valid is True
    assert store.verify_audit_chain().entries == 2


def test_prometheus_metrics_are_aggregate_and_admin_only():
    from datetime import UTC, datetime

    from minisoc.models import SecurityEvent

    store = EventStore(":memory:")
    store.add(SecurityEvent(
        source="metrics-agent", source_type="test", event_type="host.event",
        observed_at=datetime.now(UTC),
    ))
    store.record_audit("admin-1", "metrics.test", "test", "one", {})
    with TestClient(create_app(store, TOKENS)) as client:
        denied = client.get("/metrics", headers=HEADERS["viewer"])
        assert denied.status_code == 403
        response = client.get("/metrics", headers=HEADERS["admin"])
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/plain")
        assert "minisoc_events_total 1" in response.text
        assert "minisoc_audit_chain_valid 1" in response.text
