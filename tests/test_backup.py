from datetime import UTC, datetime

import pytest

from minisoc.backup import create_verified_backup
from minisoc.models import SecurityEvent
from minisoc.store import EventStore


def test_verified_backup_preserves_events_and_audit_chain(tmp_path):
    database = tmp_path / "data" / "minisoc.db"
    store = EventStore(database)
    event = SecurityEvent(
        source="backup-agent",
        source_type="test",
        event_type="host.event",
        observed_at=datetime.now(UTC),
    )
    store.add(event)
    store.record_audit("admin-1", "backup.test", "test", "item-1", {})

    backup_path = create_verified_backup(database, tmp_path / "backups")
    assert backup_path.is_file()
    restored = EventStore(backup_path)
    assert restored.list_events() == [event]
    assert restored.verify_audit_chain().valid is True


def test_verified_backup_rejects_missing_database(tmp_path):
    with pytest.raises(FileNotFoundError, match="does not exist"):
        create_verified_backup(tmp_path / "missing.db", tmp_path / "backups")
