from datetime import UTC, datetime
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from minisoc.api import create_app
from minisoc.models import MAX_RAW_EVENT_BYTES, SecurityEvent
from minisoc.store import EventStore


ADMIN = "a" * 32
VIEWER = "v" * 32
COLLECTOR = "c" * 32
ANALYST = "n" * 32
TOKENS = {
    ADMIN: "admin:local-admin",
    VIEWER: "viewer:read-only",
    COLLECTOR: "collector:unit-test",
    ANALYST: "analyst:soc-analyst",
}
ADMIN_HEADERS = {"X-SOC-Token": ADMIN}
VIEWER_HEADERS = {"X-SOC-Token": VIEWER}
COLLECTOR_HEADERS = {"X-SOC-Token": COLLECTOR}
ANALYST_HEADERS = {"X-SOC-Token": ANALYST}


def make_event(event_id=None):
    return SecurityEvent(
        event_id=event_id or uuid4(), source="unit-test", source_type="test",
        event_type="authentication.failed", observed_at=datetime.now(UTC),
        message="Failed login",
    )


def test_event_requires_timezone():
    with pytest.raises(ValueError):
        SecurityEvent(source="x", source_type="test", event_type="test",
                      observed_at=datetime(2026, 1, 1))


def test_event_rejects_oversized_raw_payload():
    with pytest.raises(ValueError, match="raw payload exceeds"):
        SecurityEvent(
            source="x", source_type="test", event_type="test",
            raw={"blob": "x" * MAX_RAW_EVENT_BYTES},
        )


def test_event_rejects_non_finite_raw_values():
    with pytest.raises(ValueError, match="JSON serializable"):
        SecurityEvent(source="x", source_type="test", event_type="test", raw={"score": float("nan")})


def test_event_normalizes_identity_and_tags():
    item = SecurityEvent(
        source=" x ", source_type=" test ", event_type=" event ",
        host=" workstation ", tags=[" auth ", "linux"],
    )
    assert item.source == "x"
    assert item.host == "workstation"
    assert item.tags == ["auth", "linux"]


def test_store_is_idempotent(tmp_path):
    store = EventStore(tmp_path / "events.db")
    event = make_event()
    assert store.add(event) is True
    assert store.add(event) is False
    assert len(store.list_events()) == 1


def test_store_supports_in_memory_database():
    store = EventStore(":memory:")
    assert store.add(make_event()) is True
    assert len(store.list_events()) == 1
    store.close()


def test_store_rejects_invalid_limit(tmp_path):
    store = EventStore(tmp_path / "events.db")
    with pytest.raises(ValueError):
        store.list_events(0)


def test_health_endpoint():
    with TestClient(create_app(EventStore(":memory:"), TOKENS)) as client:
        response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_event_ingestion_endpoint_is_isolated():
    with TestClient(create_app(EventStore(":memory:"), TOKENS)) as client:
        event = make_event()
        response = client.post("/api/v1/events", json=event.model_dump(mode="json"), headers=COLLECTOR_HEADERS)
        assert response.status_code == 202
        assert response.json()["accepted"] is True
        duplicate = client.post(
            "/api/v1/events", json=event.model_dump(mode="json"), headers=COLLECTOR_HEADERS
        )
        assert duplicate.status_code == 202
        assert duplicate.json()["inserted"] is False
        listed = client.get("/api/v1/events", headers=VIEWER_HEADERS)
        assert listed.status_code == 200
        assert len(listed.json()) == 1


def test_asset_inventory_round_trip_and_duplicate_rejection():
    from minisoc.assets import Asset

    store = EventStore(":memory:")
    asset = Asset(
        name="Production file server", asset_type="server", environment="it",
        criticality="high", hostname="files-01", ip_addresses=["192.0.2.20"],
        zone="OT-DMZ", network_segment="VLAN-20", manufacturer="Example Vendor",
        model="Edge-500", protocols=["Modbus/TCP"],
    )
    assert store.add_asset(asset) is True
    assert store.add_asset(asset) is False
    assert store.get_asset(asset.asset_id) == asset
    assert store.list_assets() == [asset]
    store.close()


def test_asset_rejects_invalid_ip():
    from minisoc.assets import Asset

    with pytest.raises(ValueError):
        Asset(name="PLC", asset_type="controller", environment="ot",
              ip_addresses=["192.0.2.999"])


def test_asset_api_create_list_and_not_found():
    from minisoc.assets import AssetCreate

    with TestClient(create_app(EventStore(":memory:"), TOKENS)) as client:
        asset = AssetCreate(name="Historian", asset_type="server", environment="ot")
        created = client.post("/api/v1/assets", json=asset.model_dump(mode="json"), headers=ADMIN_HEADERS)
        assert created.status_code == 201
        second = client.post(
            "/api/v1/assets", json=asset.model_dump(mode="json"), headers=ADMIN_HEADERS
        )
        assert second.status_code == 201
        assert len(client.get("/api/v1/assets", headers=VIEWER_HEADERS).json()) == 2
        assert client.get("/api/v1/assets", headers=VIEWER_HEADERS).json()[0]["name"] == "Historian"
        assert client.get(f"/api/v1/assets/{created.json()['asset_id']}", headers=VIEWER_HEADERS).status_code == 200
        assert client.get(f"/api/v1/assets/{uuid4()}", headers=VIEWER_HEADERS).status_code == 404


def test_store_backup_restores_events_and_assets(tmp_path):
    from minisoc.assets import Asset

    source = EventStore(tmp_path / "source.db")
    event = make_event()
    asset = Asset(name="Edge switch", asset_type="network", environment="it")
    source.add(event)
    source.add_asset(asset)
    backup_path = source.backup_to(tmp_path / "backups" / "snapshot.db")
    restored = EventStore(backup_path)
    assert restored.list_events() == [event]
    assert restored.list_assets() == [asset]



def test_protected_api_rejects_missing_or_invalid_key():
    with TestClient(create_app(EventStore(":memory:"), TOKENS)) as client:
        assert client.get("/api/v1/events").status_code == 401
        assert client.get("/api/v1/events", headers={"X-SOC-Token": "z" * 32}).status_code == 401


def test_api_fails_closed_when_no_keys_are_configured():
    with TestClient(create_app(EventStore(":memory:"), {})) as client:
        assert client.get("/health").status_code == 200
        assert client.get("/api/v1/events", headers=ADMIN_HEADERS).status_code == 503


def test_viewer_cannot_ingest_or_create_assets():
    from minisoc.assets import AssetCreate

    with TestClient(create_app(EventStore(":memory:"), TOKENS)) as client:
        event_response = client.post(
            "/api/v1/events", json=make_event().model_dump(mode="json"),
            headers=VIEWER_HEADERS,
        )
        asset_response = client.post(
            "/api/v1/assets",
            json=AssetCreate(name="Switch", asset_type="network").model_dump(mode="json"),
            headers=VIEWER_HEADERS,
        )
        assert event_response.status_code == 403
        assert asset_response.status_code == 403


def test_collector_can_ingest_but_cannot_read_audit():
    with TestClient(create_app(EventStore(":memory:"), TOKENS)) as client:
        response = client.post(
            "/api/v1/events", json=make_event().model_dump(mode="json"),
            headers=COLLECTOR_HEADERS,
        )
        assert response.status_code == 202
        assert client.get("/api/v1/audit", headers=COLLECTOR_HEADERS).status_code == 403


def test_api_key_minimum_length_is_enforced():
    from minisoc.auth import ApiKeyAuthenticator

    with pytest.raises(ValueError, match="at least 24 characters"):
        ApiKeyAuthenticator({"short": "admin"})



def test_collector_cannot_spoof_source_or_read_global_events():
    with TestClient(create_app(EventStore(":memory:"), TOKENS)) as client:
        event = make_event().model_copy(update={"source": "other-collector"})
        response = client.post(
            "/api/v1/events", json=event.model_dump(mode="json"),
            headers=COLLECTOR_HEADERS,
        )
        assert response.status_code == 403
        assert client.get("/api/v1/events", headers=COLLECTOR_HEADERS).status_code == 403
        assert client.get("/api/v1/assets", headers=COLLECTOR_HEADERS).status_code == 403
        assert client.get(
            f"/api/v1/assets/{uuid4()}", headers=COLLECTOR_HEADERS
        ).status_code == 403



def test_authenticated_identity_endpoint_returns_role_and_subject():
    with TestClient(create_app(EventStore(":memory:"), TOKENS)) as client:
        response = client.get("/api/v1/me", headers=ANALYST_HEADERS)
        assert response.status_code == 200
        assert response.json() == {"subject": "soc-analyst", "role": "analyst"}


def test_asset_updates_are_versioned_and_audited():
    from minisoc.assets import Asset, AssetUpdate

    store = EventStore(":memory:")
    asset = Asset(name="Plant gateway", asset_type="gateway", environment="ot")
    assert store.add_asset(asset) is True
    updated = store.update_asset(
        asset.asset_id,
        AssetUpdate(criticality="critical", site="Plant A", expected_version=1),
        "soc-analyst",
    )
    assert updated is not None
    assert updated.criticality == "critical"
    assert updated.site == "Plant A"
    assert updated.version == 2
    assert store.update_asset(
        asset.asset_id,
        AssetUpdate(criticality="low", expected_version=1),
        "soc-analyst",
    ) is None
    assert any(entry.action == "asset.updated" for entry in store.list_audit())


def test_asset_update_api_enforces_analyst_role_and_version():
    from minisoc.assets import AssetCreate

    with TestClient(create_app(EventStore(":memory:"), TOKENS)) as client:
        asset = AssetCreate(name="OT switch", asset_type="network", environment="ot")
        created = client.post(
            "/api/v1/assets", json=asset.model_dump(mode="json"), headers=ADMIN_HEADERS
        )
        asset_id = created.json()["asset_id"]
        denied = client.patch(
            f"/api/v1/assets/{asset_id}",
            json={"criticality": "high", "expected_version": 1},
            headers=VIEWER_HEADERS,
        )
        assert denied.status_code == 403
        updated = client.patch(
            f"/api/v1/assets/{asset_id}",
            json={"criticality": "high", "expected_version": 1},
            headers=ANALYST_HEADERS,
        )
        assert updated.status_code == 200
        assert updated.json()["version"] == 2
        stale = client.patch(
            f"/api/v1/assets/{asset_id}",
            json={"criticality": "low", "expected_version": 1},
            headers=ANALYST_HEADERS,
        )
        assert stale.status_code == 409


def test_asset_schema_migrates_legacy_inventory_rows(tmp_path):
    import json
    import sqlite3

    from minisoc.assets import Asset

    path = tmp_path / "legacy-assets.db"
    asset = Asset(name="Legacy switch", asset_type="network")
    legacy_payload = asset.model_dump(mode="json")
    legacy_payload.pop("updated_at")
    legacy_payload.pop("version")
    with sqlite3.connect(path) as connection:
        connection.execute(
            """CREATE TABLE assets (
                asset_id TEXT PRIMARY KEY, name TEXT NOT NULL, hostname TEXT,
                environment TEXT NOT NULL, criticality TEXT NOT NULL, payload TEXT NOT NULL
            )"""
        )
        connection.execute(
            "INSERT INTO assets VALUES (?, ?, ?, ?, ?, ?)",
            (
                str(asset.asset_id), asset.name, asset.hostname, asset.environment,
                asset.criticality,
                json.dumps(legacy_payload, separators=(",", ":"), sort_keys=True),
            ),
        )
    store = EventStore(path)
    migrated = store.get_asset(asset.asset_id)
    assert migrated is not None
    assert migrated.version == 1
    assert migrated.updated_at == migrated.created_at


def test_asset_api_rejects_invalid_ip_metadata():
    from minisoc.assets import AssetCreate

    with TestClient(create_app(EventStore(":memory:"), TOKENS)) as client:
        response = client.post(
            "/api/v1/assets",
            json=AssetCreate(
                name="Invalid network device",
                asset_type="network",
                ip_addresses=["192.0.2.999"],
            ).model_dump(mode="json"),
            headers=ANALYST_HEADERS,
        )
        assert response.status_code == 422


def test_asset_protocol_metadata_is_normalized_and_validated():
    from minisoc.assets import Asset

    asset = Asset(
        name="PLC gateway", asset_type="gateway", environment="ot",
        protocols=[" Modbus/TCP ", "Modbus/TCP", "OPC UA"],
    )
    assert asset.protocols == ["Modbus/TCP", "OPC UA"]
    with pytest.raises(ValueError, match="protocols must be non-blank"):
        Asset(name="Gateway", asset_type="gateway", protocols=[" "])


def test_event_message_rejects_nul_bytes():
    with pytest.raises(ValueError, match="NUL"):
        SecurityEvent(
            source="x", source_type="test", event_type="test", message="bad\x00message"
        )


def test_event_api_sets_trusted_received_at_timestamp():
    store = EventStore(":memory:")
    with TestClient(create_app(store, TOKENS)) as client:
        event = SecurityEvent(
            source="unit-test", source_type="test", event_type="host.event",
            observed_at=datetime(2020, 1, 1, tzinfo=UTC),
            received_at=datetime(2000, 1, 1, tzinfo=UTC),
        )
        response = client.post(
            "/api/v1/events", json=event.model_dump(mode="json"), headers=COLLECTOR_HEADERS
        )
        assert response.status_code == 202
        stored = client.get("/api/v1/events", headers=VIEWER_HEADERS).json()[0]
        assert datetime.fromisoformat(stored["received_at"]) > datetime.fromisoformat(
            stored["observed_at"]
        )
        assert datetime.fromisoformat(stored["received_at"]).year != 2000


def test_file_backed_event_store_creates_owner_only_database_on_posix(tmp_path):
    import os
    import stat

    if os.name != "posix":
        pytest.skip("POSIX file permission semantics are unavailable")
    database = tmp_path / "private" / "minisoc.db"
    store = EventStore(database)
    try:
        assert stat.S_IMODE(database.stat().st_mode) == 0o600
    finally:
        store.close()


def test_file_backed_event_store_rejects_database_symlink_on_posix(tmp_path):
    import os

    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW"):
        pytest.skip("O_NOFOLLOW is unavailable")
    target = tmp_path / "real.db"
    EventStore(target).close()
    link = tmp_path / "linked.db"
    link.symlink_to(target)
    with pytest.raises(ValueError, match="must not be a symlink"):
        EventStore(link)
