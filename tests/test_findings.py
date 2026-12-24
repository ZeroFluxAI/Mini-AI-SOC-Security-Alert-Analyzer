from fastapi.testclient import TestClient

from minisoc.api import create_app
from minisoc.store import EventStore


ADMIN = "a" * 32
ANALYST = "n" * 32
VIEWER = "v" * 32
TOKENS = {
    ADMIN: "admin:findings-admin",
    ANALYST: "analyst:findings-analyst",
    VIEWER: "viewer:findings-viewer",
}


def create_asset(client):
    response = client.post(
        "/api/v1/assets",
        headers={"X-SOC-Token": ANALYST},
        json={"name": "Linux application server", "asset_type": "server", "environment": "it"},
    )
    assert response.status_code == 201
    return response.json()["asset_id"]


def sample_batch(asset_id):
    return {
        "findings": [
            {
                "asset_id": asset_id,
                "category": "vulnerability",
                "source": "approved-scanner-import",
                "external_id": "CVE-2026-12345",
                "title": "Example vulnerable package",
                "severity": "high",
                "description": "Imported finding from an approved external assessment.",
                "remediation": "Review vendor guidance and plan an approved update.",
            },
            {
                "asset_id": asset_id,
                "category": "configuration",
                "source": "configuration-baseline-import",
                "external_id": "CFG-SSH-001",
                "title": "SSH baseline deviation",
                "severity": "medium",
                "description": "Imported configuration deviation.",
                "remediation": "Review the approved host baseline.",
            },
        ]
    }


def test_asset_findings_import_deduplication_and_remediation_lifecycle():
    store = EventStore(":memory:")
    with TestClient(create_app(store, TOKENS)) as client:
        asset_id = create_asset(client)
        payload = sample_batch(asset_id)
        imported = client.post(
            "/api/v1/findings/import",
            headers={"X-SOC-Token": ANALYST},
            json=payload,
        )
        assert imported.status_code == 202
        assert imported.json()["accepted"] == 2
        assert imported.json()["duplicates"] == 0

        repeated = client.post(
            "/api/v1/findings/import",
            headers={"X-SOC-Token": ANALYST},
            json=payload,
        )
        assert repeated.status_code == 202
        assert repeated.json()["accepted"] == 0
        assert repeated.json()["duplicates"] == 2
        assert repeated.json()["finding_ids"] == imported.json()["finding_ids"]

        listed = client.get("/api/v1/findings", headers={"X-SOC-Token": VIEWER})
        assert listed.status_code == 200
        assert len(listed.json()) == 2
        assert {item["category"] for item in listed.json()} == {"vulnerability", "configuration"}

        finding_id = imported.json()["finding_ids"][0]
        updated = client.patch(
            f"/api/v1/findings/{finding_id}",
            headers={"X-SOC-Token": ANALYST},
            json={
                "status": "remediation_in_progress",
                "assigned_to": "security-analyst",
                "expected_version": 1,
            },
        )
        assert updated.status_code == 200
        assert updated.json()["version"] == 2
        assert updated.json()["status"] == "remediation_in_progress"
        assert updated.json()["assigned_to"] == "security-analyst"

        stale = client.patch(
            f"/api/v1/findings/{finding_id}",
            headers={"X-SOC-Token": ANALYST},
            json={"status": "remediated", "expected_version": 1},
        )
        assert stale.status_code == 409

        audit = client.get("/api/v1/audit", headers={"X-SOC-Token": ADMIN})
        actions = [item["action"] for item in audit.json()]
        assert "finding.imported" in actions
        assert "finding.updated" in actions
    store.close()


def test_findings_import_rejects_viewers_and_unknown_assets_without_partial_write():
    store = EventStore(":memory:")
    with TestClient(create_app(store, TOKENS)) as client:
        asset_id = create_asset(client)
        payload = sample_batch(asset_id)
        denied = client.post(
            "/api/v1/findings/import",
            headers={"X-SOC-Token": VIEWER},
            json=payload,
        )
        assert denied.status_code == 403

        payload["findings"][1]["asset_id"] = "99999999-9999-4999-8999-999999999999"
        invalid = client.post(
            "/api/v1/findings/import",
            headers={"X-SOC-Token": ANALYST},
            json=payload,
        )
        assert invalid.status_code == 422
        assert client.get("/api/v1/findings", headers={"X-SOC-Token": VIEWER}).json() == []
    store.close()


def test_findings_import_rejects_duplicate_batch_identity():
    store = EventStore(":memory:")
    with TestClient(create_app(store, TOKENS)) as client:
        asset_id = create_asset(client)
        item = sample_batch(asset_id)["findings"][0]
        response = client.post(
            "/api/v1/findings/import",
            headers={"X-SOC-Token": ANALYST},
            json={"findings": [item, item]},
        )
        assert response.status_code == 422
    store.close()
