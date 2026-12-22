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
