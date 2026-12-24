from fastapi.testclient import TestClient

from minisoc.api import create_app
from minisoc.store import EventStore


ANALYST = "n" * 32
VIEWER = "v" * 32
TOKENS = {ANALYST: "analyst:case-analyst", VIEWER: "viewer:case-viewer"}


def create_case(client):
    response = client.post(
        "/api/v1/incidents",
        headers={"X-SOC-Token": ANALYST},
        json={
            "title": "Suspicious authentication activity",
            "description": "Review repeated failed logins.",
            "severity": "high",
            "asset_ids": [],
            "event_ids": [],
            "alert_ids": [],
        },
    )
    assert response.status_code == 201
    return response.json()["incident_id"]


def test_incident_notes_are_append_only_audited_and_role_restricted():
    store = EventStore(":memory:")
    with TestClient(create_app(store, TOKENS)) as client:
        incident_id = create_case(client)
        path = f"/api/v1/incidents/{incident_id}"

        denied = client.post(
            f"{path}/notes",
            headers={"X-SOC-Token": VIEWER},
            json={"body": "Viewer must not add a note."},
        )
        assert denied.status_code == 403

        blank = client.post(
            f"{path}/notes",
            headers={"X-SOC-Token": ANALYST},
            json={"body": "   "},
        )
        assert blank.status_code == 422

        created = client.post(
            f"{path}/notes",
            headers={"X-SOC-Token": ANALYST},
            json={"body": "Validated the source host with the system owner."},
        )
        assert created.status_code == 201
        assert created.json()["action"] == "incident.note_added"
        assert created.json()["details"]["note"] == (
            "Validated the source host with the system owner."
        )

        activity = client.get(f"{path}/activity", headers={"X-SOC-Token": VIEWER})
        assert activity.status_code == 200
        actions = [item["action"] for item in activity.json()]
        assert "incident.created" in actions
        assert "incident.note_added" in actions

        report = client.get(f"{path}/report", headers={"X-SOC-Token": VIEWER})
        assert report.status_code == 200
        assert report.json()["incident"]["incident_id"] == incident_id
        assert any(
            item["details"].get("note") == "Validated the source host with the system owner."
            for item in report.json()["activity"]
        )
    store.close()


def test_incident_activity_rejects_unknown_incident():
    store = EventStore(":memory:")
    with TestClient(create_app(store, TOKENS)) as client:
        response = client.get(
            "/api/v1/incidents/11111111-1111-4111-8111-111111111111/activity",
            headers={"X-SOC-Token": VIEWER},
        )
        assert response.status_code == 404
    store.close()


def test_manual_playbooks_require_explicit_audited_approval():
    store = EventStore(":memory:")
    with TestClient(create_app(store, TOKENS)) as client:
        catalog = client.get("/api/v1/playbooks", headers={"X-SOC-Token": VIEWER})
        assert catalog.status_code == 200
        ot_playbook = next(
            item for item in catalog.json() if item["playbook_id"] == "ot-anomaly-review"
        )
        assert all(step["manual_only"] for step in ot_playbook["steps"])
        assert any(step["approval_required"] for step in ot_playbook["steps"])

        incident_id = create_case(client)
        approval_path = f"/api/v1/incidents/{incident_id}/playbook-approvals"
        payload = {
            "playbook_id": "ot-anomaly-review",
            "step_id": "ot-change-approval",
            "decision": "approved",
            "rationale": "Approved only for authorized OT engineering staff to review the site's change process.",
        }
        denied = client.post(
            approval_path, headers={"X-SOC-Token": VIEWER}, json=payload
        )
        assert denied.status_code == 403

        invalid_step = client.post(
            approval_path,
            headers={"X-SOC-Token": ANALYST},
            json={**payload, "step_id": "confirm-asset"},
        )
        assert invalid_step.status_code == 422

        approved = client.post(
            approval_path, headers={"X-SOC-Token": ANALYST}, json=payload
        )
        assert approved.status_code == 201
        assert approved.json()["action"] == "incident.playbook_approval_recorded"
        assert approved.json()["details"]["execution"] == "not_performed"
        assert approved.json()["details"]["decision"] == "approved"
    store.close()
