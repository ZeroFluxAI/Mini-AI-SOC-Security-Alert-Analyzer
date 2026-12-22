from fastapi.testclient import TestClient

from minisoc.api import create_app
from minisoc.collector_registry import CollectorCreate, CollectorRegistry
from minisoc.store import EventStore


ADMIN = "a" * 32
VIEWER = "v" * 32
TOKENS = {ADMIN: "admin:primary-admin", VIEWER: "viewer:read-only"}


def test_registry_stores_only_digest_and_revocation_invalidates_token(tmp_path):
    registry = CollectorRegistry(tmp_path / "collectors.db")
    enrolled = registry.enroll(CollectorCreate(name="edge gateway", site="plant-a"))
    assert len(enrolled.token) >= 40
    assert registry.authenticate(enrolled.token).subject == enrolled.collector.subject

    import sqlite3
    with sqlite3.connect(registry.database) as connection:
        stored = connection.execute(
            "SELECT token_hash FROM collectors WHERE collector_id=?",
            (str(enrolled.collector.collector_id),),
        ).fetchone()[0]
    assert stored != enrolled.token
    assert len(stored) == 64

    revoked = registry.revoke(enrolled.collector.collector_id)
    assert revoked.status == "revoked"
    assert registry.authenticate(enrolled.token) is None


def test_admin_can_enroll_list_revoke_and_collector_heartbeat():
    store = EventStore(":memory:")
    with TestClient(create_app(store, TOKENS)) as client:
        denied = client.post(
            "/api/v1/collectors", json={"name": "edge-01"},
            headers={"X-SOC-Token": VIEWER},
        )
        assert denied.status_code == 403

        created = client.post(
            "/api/v1/collectors",
            json={"name": "edge-01", "site": "plant-a"},
            headers={"X-SOC-Token": ADMIN},
        )
        assert created.status_code == 201
        body = created.json()
        token = body["token"]
        collector_id = body["collector"]["collector_id"]
        assert token not in str(client.get(
            "/api/v1/collectors", headers={"X-SOC-Token": ADMIN}
        ).json())

        heartbeat = client.post(
            "/api/v1/collectors/heartbeat", headers={"X-SOC-Token": token}
        )
        assert heartbeat.status_code == 200
        assert heartbeat.json()["status"] == "ok"

        # Collector credentials are ingestion-only, not inventory credentials.
        assert client.get(
            "/api/v1/assets", headers={"X-SOC-Token": token}
        ).status_code == 403

        listed = client.get("/api/v1/collectors", headers={"X-SOC-Token": ADMIN})
        assert listed.status_code == 200
        assert listed.json()[0]["status"] == "active"

        revoked = client.delete(
            f"/api/v1/collectors/{collector_id}",
            headers={"X-SOC-Token": ADMIN},
        )
        assert revoked.status_code == 200
        assert revoked.json()["status"] == "revoked"
        assert client.post(
            "/api/v1/collectors/heartbeat", headers={"X-SOC-Token": token}
        ).status_code == 401

        audit = client.get("/api/v1/audit", headers={"X-SOC-Token": ADMIN})
        actions = [entry["action"] for entry in audit.json()]
        assert "collector.enrolled" in actions
        assert "collector.revoked" in actions
