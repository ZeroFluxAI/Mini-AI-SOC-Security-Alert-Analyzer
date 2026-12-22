from datetime import UTC, datetime
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from minisoc.api import create_app
from minisoc.models import MAX_RAW_EVENT_BYTES, SecurityEvent
from minisoc.store import EventStore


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
    with TestClient(create_app(EventStore(":memory:"))) as client:
        response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_event_ingestion_endpoint_is_isolated():
    with TestClient(create_app(EventStore(":memory:"))) as client:
        event = make_event()
        response = client.post("/api/v1/events", json=event.model_dump(mode="json"))
        assert response.status_code == 202
        assert response.json()["accepted"] is True
        duplicate = client.post("/api/v1/events", json=event.model_dump(mode="json"))
        assert duplicate.status_code == 202
        assert duplicate.json()["inserted"] is False
        listed = client.get("/api/v1/events")
        assert listed.status_code == 200
        assert len(listed.json()) == 1


def test_asset_inventory_round_trip_and_duplicate_rejection():
    from minisoc.assets import Asset

    store = EventStore(":memory:")
    asset = Asset(
        name="Production file server", asset_type="server", environment="it",
        criticality="high", hostname="files-01", ip_addresses=["192.0.2.20"],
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
    from minisoc.assets import Asset

    with TestClient(create_app(EventStore(":memory:"))) as client:
        asset = Asset(name="Historian", asset_type="server", environment="ot")
        created = client.post("/api/v1/assets", json=asset.model_dump(mode="json"))
        assert created.status_code == 201
        duplicate = client.post("/api/v1/assets", json=asset.model_dump(mode="json"))
        assert duplicate.status_code == 409
        assert client.get("/api/v1/assets").json()[0]["name"] == "Historian"
        assert client.get(f"/api/v1/assets/{asset.asset_id}").status_code == 200
        assert client.get(f"/api/v1/assets/{uuid4()}").status_code == 404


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
