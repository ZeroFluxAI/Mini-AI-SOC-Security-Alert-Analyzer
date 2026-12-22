"""Verified SQLite backup command for a local single-node Mini SOC deployment."""
from __future__ import annotations

import argparse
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
    return destination


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", default="data/minisoc.db")
    parser.add_argument("--output-dir", default="backups")
    args = parser.parse_args()
    try:
        destination = create_verified_backup(args.database, args.output_dir)
    except (OSError, RuntimeError, sqlite3.Error) as exc:
        print(f"Mini SOC backup failed: {exc}", file=sys.stderr)
        return 1
    print(f"Verified Mini SOC backup created: {destination}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
