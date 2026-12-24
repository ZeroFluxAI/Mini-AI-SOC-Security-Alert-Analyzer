import sqlite3
from datetime import UTC, datetime
from uuid import uuid4

from fastapi.testclient import TestClient

from minisoc.api import create_app
from minisoc.store import EventStore


COLLECTOR = "c" * 40


def test_api_returns_507_when_sqlite_page_budget_is_exhausted(tmp_path):
    store = EventStore(tmp_path / "quota.db")
    tokens = {COLLECTOR: "collector:quota-test"}
    app = create_app(store, tokens)
    connection = store._connect()
    try:
        page_size = connection.execute("PRAGMA page_size").fetchone()[0]
        page_count = connection.execute("PRAGMA page_count").fetchone()[0]
    finally:
        connection.close()

    # Freeze the permitted database size after all service tables are initialized.
    store.max_database_bytes = page_size * page_count
    event = {
        "event_id": str(uuid4()),
        "observed_at": datetime.now(UTC).isoformat(),
        "source": "quota-test",
        "source_type": "unit",
        "event_type": "quota.test",
        "message": "quota test event",
        "raw": {"padding": "x" * 60_000},
    }

    with TestClient(app) as client:
        response = client.post(
            "/api/v1/events",
            json=event,
            headers={"X-SOC-Token": COLLECTOR},
        )
        assert response.status_code == 507
        assert "storage capacity limit" in response.json()["detail"].casefold()

    store.close()


def test_storage_quota_can_be_explicitly_disabled(tmp_path, monkeypatch):
    monkeypatch.setenv("MINISOC_MAX_DB_BYTES", "0")
    store = EventStore(tmp_path / "unlimited.db")
    assert store.max_database_bytes == 0
    store.close()


def test_negative_storage_quota_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setenv("MINISOC_MAX_DB_BYTES", "-1")
    try:
        EventStore(tmp_path / "invalid.db")
    except ValueError as exc:
        assert "must not be negative" in str(exc)
    else:
        raise AssertionError("negative storage quota was accepted")
