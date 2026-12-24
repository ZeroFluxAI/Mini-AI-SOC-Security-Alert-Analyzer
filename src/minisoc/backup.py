"""Verified SQLite backup command for a local single-node Mini SOC deployment."""
from __future__ import annotations

import argparse
import os
import sqlite3
import sys
from datetime import UTC, datetime
from pathlib import Path

from minisoc.store import EventStore


def create_verified_backup(database: str | Path, output_dir: str | Path) -> Path:
    source_path = Path(database)
    if not source_path.is_file():
        raise FileNotFoundError(f"database file does not exist: {source_path}")
    destination_dir = Path(output_dir)
    destination_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    destination = destination_dir / f"minisoc-{timestamp}.sqlite3"

    descriptor = os.open(
        destination, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600
    )
    os.close(descriptor)
    try:
        try:
            destination.chmod(0o600)
        except OSError:
            pass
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
        try:
            destination.chmod(0o600)
        except OSError:
            pass
        return destination
    except Exception:
        destination.unlink(missing_ok=True)
        raise


def restore_verified_backup(backup_path: str | Path, destination: str | Path) -> Path:
    """Restore a verified snapshot to a new/empty database path without overwriting data."""
    source_path = Path(backup_path)
    target_path = Path(destination)
    if not source_path.is_file():
        raise FileNotFoundError(f"backup file does not exist: {source_path}")
    if source_path.resolve() == target_path.resolve():
        raise ValueError("restore destination must differ from the backup file")
    if target_path.exists() and target_path.stat().st_size > 0:
        raise FileExistsError("restore destination already contains data")
    with sqlite3.connect(source_path) as connection:
        integrity = connection.execute("PRAGMA integrity_check").fetchone()
    if not integrity or integrity[0] != "ok":
        raise RuntimeError("source backup SQLite integrity check failed")
    source = EventStore(source_path)
    if not source.verify_audit_chain().valid:
        raise RuntimeError("source backup audit hash chain verification failed")
    target_path.parent.mkdir(parents=True, exist_ok=True)
    created_target = not target_path.exists()
    if created_target:
        descriptor = os.open(
            target_path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600
        )
        os.close(descriptor)
    else:
        descriptor = os.open(target_path, os.O_RDWR)
        os.close(descriptor)
    try:
        try:
            target_path.chmod(0o600)
        except OSError:
            pass
        source.backup_to(target_path)
        with sqlite3.connect(target_path) as connection:
            restored_integrity = connection.execute("PRAGMA integrity_check").fetchone()
        if not restored_integrity or restored_integrity[0] != "ok":
            raise RuntimeError("restored SQLite integrity check failed")
        restored = EventStore(target_path)
        if not restored.verify_audit_chain().valid:
            raise RuntimeError("restored audit hash chain verification failed")
        try:
            target_path.chmod(0o600)
        except OSError:
            pass
        return target_path
    except Exception:
        if created_target:
            target_path.unlink(missing_ok=True)
        raise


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
