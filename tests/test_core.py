from datetime import datetime, timezone
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from minisoc.api import app
from minisoc.models import SecurityEvent
from minisoc.store import EventStore


def make_event(event_id=None):
    return SecurityEvent(
        event_id=event_id or uuid4(), source="unit-test", source_type="test",
        event_type="authentication.failed", observed_at=datetime.now(timezone.utc),
        message="Failed login",
    )


def test_event_requires_timezone():
    with pytest.raises(ValueError):
        SecurityEvent(source="x", source_type="test", event_type="test",
                      observed_at=datetime(2026, 1, 1))


def test_store_is_idempotent(tmp_path):
    store = EventStore(tmp_path / "events.db")
    event = make_event()
    assert store.add(event) is True
    assert store.add(event) is False
    assert len(store.list_events()) == 1


def test_store_rejects_invalid_limit(tmp_path):
    store = EventStore(tmp_path / "events.db")
    with pytest.raises(ValueError):
        store.list_events(0)


def test_health_endpoint():
    client = TestClient(app)
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_event_ingestion_endpoint():
    client = TestClient(app)
    event = make_event()
    response = client.post("/api/v1/events", json=event.model_dump(mode="json"))
    assert response.status_code == 202
    assert response.json()["accepted"] is True
