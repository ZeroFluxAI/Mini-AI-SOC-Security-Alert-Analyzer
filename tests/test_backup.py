from datetime import UTC, datetime

import pytest

from minisoc.backup import create_verified_backup, restore_verified_backup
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


def test_verified_restore_creates_new_database_without_overwriting(tmp_path):
    database = tmp_path / "source.db"
    store = EventStore(database)
    store.add(SecurityEvent(
        source="restore-agent", source_type="test", event_type="host.event",
        observed_at=datetime.now(UTC),
    ))
    store.record_audit("admin-1", "restore.test", "test", "one", {})
    backup = create_verified_backup(database, tmp_path / "backups")

    destination = restore_verified_backup(backup, tmp_path / "restored" / "restored.db")
    restored = EventStore(destination)
    assert len(restored.list_events()) == 1
    assert restored.verify_audit_chain().valid is True

    with pytest.raises(FileExistsError, match="already contains data"):
        restore_verified_backup(backup, destination)


def test_api_uses_configured_database_path_for_restore_cutover(tmp_path, monkeypatch):
    from minisoc.api import create_app

    database = tmp_path / "restored" / "minisoc.db"
    monkeypatch.setenv("MINISOC_DB_PATH", str(database))
    app = create_app(api_tokens={})
    assert app.state.store.path == str(database)
    assert database.is_file()


def test_verified_backup_and_restore_files_are_private_on_posix(tmp_path):
    import os
    import stat

    if os.name != "posix":
        pytest.skip("POSIX file mode semantics are not available")

    database = tmp_path / "source.db"
    store = EventStore(database)
    store.record_audit("admin-1", "backup.permissions", "test", "private", {})
    backup = create_verified_backup(database, tmp_path / "backups")
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600

    restored = restore_verified_backup(backup, tmp_path / "restored" / "restored.db")
    assert stat.S_IMODE(restored.stat().st_mode) == 0o600
    assert EventStore(restored).verify_audit_chain().valid is True


def test_verified_restore_rejects_symlink_destination_without_modifying_target(tmp_path):
    source_db = tmp_path / "source-symlink-test.db"
    EventStore(source_db).close()
    backup = create_verified_backup(source_db, tmp_path / "backups-symlink-test")

    unrelated = tmp_path / "unrelated-empty-file"
    unrelated.write_bytes(b"")
    destination = tmp_path / "restore-link.db"
    try:
        destination.symlink_to(unrelated)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is unavailable")
    with pytest.raises(FileExistsError, match="must not be a symlink"):
        restore_verified_backup(backup, destination)
    assert unrelated.read_bytes() == b""


def test_verified_restore_rejects_existing_empty_destination(tmp_path):
    source_db = tmp_path / "source-empty-target.db"
    EventStore(source_db).close()
    backup = create_verified_backup(source_db, tmp_path / "backups-empty-target")

    destination = tmp_path / "existing-empty.db"
    destination.write_bytes(b"")
    with pytest.raises(FileExistsError, match="already exists"):
        restore_verified_backup(backup, destination)
    assert destination.read_bytes() == b""


def test_backup_rejects_arbitrary_sqlite_database(tmp_path):
    import sqlite3

    unrelated = tmp_path / "unrelated.sqlite3"
    with sqlite3.connect(unrelated) as connection:
        connection.execute("CREATE TABLE unrelated (value TEXT)")
    with pytest.raises(RuntimeError, match="not a Mini SOC database"):
        create_verified_backup(unrelated, tmp_path / "unrelated-backups")


def test_restore_rejects_arbitrary_sqlite_file_without_modifying_it(tmp_path):
    import sqlite3

    unrelated = tmp_path / "unrelated-restore.sqlite3"
    with sqlite3.connect(unrelated) as connection:
        connection.execute("CREATE TABLE unrelated (value TEXT)")
        connection.execute("INSERT INTO unrelated VALUES ('preserve-me')")
    with pytest.raises(RuntimeError, match="not a Mini SOC database"):
        restore_verified_backup(unrelated, tmp_path / "should-not-exist.db")
    with sqlite3.connect(unrelated) as connection:
        assert connection.execute("SELECT value FROM unrelated").fetchone()[0] == "preserve-me"


def test_backup_rejects_symlink_source_database(tmp_path):
    source = tmp_path / "real.db"
    EventStore(source).close()
    link = tmp_path / "source-link.db"
    try:
        link.symlink_to(source)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is unavailable")
    with pytest.raises(ValueError, match="source must not be a symlink"):
        create_verified_backup(link, tmp_path / "backups")


def test_backup_rejects_symlink_output_directory(tmp_path):
    source = tmp_path / "source-directory-link.db"
    EventStore(source).close()
    real_directory = tmp_path / "real-backup-directory"
    real_directory.mkdir()
    link_directory = tmp_path / "backup-directory-link"
    try:
        link_directory.symlink_to(real_directory, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is unavailable")
    with pytest.raises(ValueError, match="output directory must not be a symlink"):
        create_verified_backup(source, link_directory)
    assert list(real_directory.iterdir()) == []


def test_backup_directory_is_owner_only_on_posix(tmp_path):
    import os
    import stat

    if os.name != "posix":
        pytest.skip("POSIX file mode semantics are not available")
    source = tmp_path / "source-directory-permissions.db"
    EventStore(source).close()
    output = tmp_path / "private-backups"
    create_verified_backup(source, output)
    assert stat.S_IMODE(output.stat().st_mode) == 0o700



def test_restore_rejects_symlink_backup_source(tmp_path):
    source = tmp_path / "real-restore-source.db"
    EventStore(source).close()
    backup = create_verified_backup(source, tmp_path / "real-restore-backups")
    link = tmp_path / "backup-source-link.db"
    try:
        link.symlink_to(backup)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is unavailable")
    with pytest.raises(ValueError, match="restore source must not be a symlink"):
        restore_verified_backup(link, tmp_path / "restored-from-link.db")
