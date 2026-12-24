"""Verified SQLite backup command for a local single-node Mini SOC deployment."""
from __future__ import annotations

import argparse
import os
import sqlite3
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from minisoc.store import EventStore


def _require_minisoc_database(database: str | Path) -> None:
    """Reject arbitrary SQLite files before EventStore migrations can modify them."""
    required_columns = {
        "events": {"event_id", "payload"},
        "assets": {"asset_id", "payload"},
        "audit_log": {"payload"},
    }
    try:
        with sqlite3.connect(database) as connection:
            tables = {
                row[0] for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            missing_tables = set(required_columns) - tables
            if missing_tables:
                raise RuntimeError(
                    "file is not a Mini SOC database; required tables are missing"
                )
            for table, expected in required_columns.items():
                columns = {
                    row[1] for row in connection.execute(
                        f"PRAGMA table_info({table})"
                    ).fetchall()
                }
                if not expected.issubset(columns):
                    raise RuntimeError(
                        f"file is not a valid Mini SOC database; {table} schema is incomplete"
                    )
    except sqlite3.Error as exc:
        raise RuntimeError("Mini SOC database schema validation failed") from exc


def create_verified_backup(database: str | Path, output_dir: str | Path) -> Path:
    source_path = Path(database)
    if source_path.is_symlink():
        raise ValueError("Mini SOC backup source must not be a symlink")
    if not source_path.is_file():
        raise FileNotFoundError(f"database file does not exist: {source_path}")
    _require_minisoc_database(source_path)
    destination_dir = Path(output_dir).expanduser()
    if destination_dir.is_symlink():
        raise ValueError("backup output directory must not be a symlink")
    destination_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not destination_dir.is_dir():
        raise ValueError("backup output path must be a directory")
    if os.name == "posix":
        destination_dir.chmod(0o700)
    timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    destination = destination_dir / f"minisoc-{timestamp}.sqlite3"

    try:
        flags = os.O_CREAT | os.O_EXCL | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(destination, flags, 0o600)
        try:
            if os.name == "posix":
                os.fchmod(descriptor, 0o600)
        finally:
            os.close(descriptor)
        source = EventStore(source_path)
        source.backup_to(destination)
        with sqlite3.connect(destination) as connection:
            integrity = connection.execute("PRAGMA integrity_check").fetchone()
        if not integrity or integrity[0] != "ok":
            raise RuntimeError("SQLite backup integrity check failed")

        restored = EventStore(destination)
        audit = restored.verify_audit_chain()
        if not audit.valid:
            raise RuntimeError("backup audit hash chain verification failed")
        if os.name == "posix":
            destination.chmod(0o600)
        return destination
    except Exception:
        destination.unlink(missing_ok=True)
        raise


def restore_verified_backup(backup_path: str | Path, destination: str | Path) -> Path:
    """Restore a verified snapshot to a new, absent path without following or replacing links."""
    source_path = Path(backup_path)
    target_path = Path(destination)
    if source_path.is_symlink():
        raise ValueError("restore source must not be a symlink")
    if not source_path.is_file():
        raise FileNotFoundError(f"backup file does not exist: {source_path}")
    if source_path.resolve() == target_path.resolve():
        raise ValueError("restore destination must differ from the backup file")
    # Never open an existing destination: even an empty symlink can redirect the
    # SQLite writer into an unrelated file. Publish a verified temp file atomically.
    if target_path.is_symlink():
        raise FileExistsError("restore destination must not be a symlink")
    if target_path.exists():
        if target_path.is_file() and target_path.stat().st_size > 0:
            raise FileExistsError("restore destination already contains data")
        raise FileExistsError("restore destination already exists; choose a new path")

    _require_minisoc_database(source_path)
    with sqlite3.connect(source_path) as connection:
        integrity = connection.execute("PRAGMA integrity_check").fetchone()
    if not integrity or integrity[0] != "ok":
        raise RuntimeError("source backup SQLite integrity check failed")
    source = EventStore(source_path)
    if not source.verify_audit_chain().valid:
        raise RuntimeError("source backup audit hash chain verification failed")

    if target_path.parent.is_symlink():
        raise ValueError("restore parent directory must not be a symlink")
    target_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{target_path.name}.restore-",
        suffix=".tmp",
        dir=target_path.parent,
    )
    temporary_path = Path(temporary_name)
    try:
        if os.name == "posix":
            os.fchmod(descriptor, 0o600)
    except Exception:
        os.close(descriptor)
        temporary_path.unlink(missing_ok=True)
        raise
    else:
        os.close(descriptor)

    try:
        source.backup_to(temporary_path)
        with sqlite3.connect(temporary_path) as connection:
            restored_integrity = connection.execute("PRAGMA integrity_check").fetchone()
        if not restored_integrity or restored_integrity[0] != "ok":
            raise RuntimeError("restored SQLite integrity check failed")
        restored = EventStore(temporary_path)
        if not restored.verify_audit_chain().valid:
            raise RuntimeError("restored audit hash chain verification failed")
        # os.link is an atomic no-clobber publish on the same filesystem. If an
        # attacker creates a destination entry after the initial check, this fails.
        os.link(temporary_path, target_path)
        return target_path
    finally:
        temporary_path.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", default="data/minisoc.db")
    parser.add_argument("--output-dir", default="backups")
    parser.add_argument("--restore-from", default=None)
    args = parser.parse_args()
    try:
        if args.restore_from:
            destination = restore_verified_backup(args.restore_from, args.database)
            print(f"Verified Mini SOC backup restored to new database: {destination}")
        else:
            destination = create_verified_backup(args.database, args.output_dir)
            print(f"Verified Mini SOC backup created: {destination}")
    except (OSError, RuntimeError, ValueError, sqlite3.Error) as exc:
        print(f"Mini SOC backup/restore failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
