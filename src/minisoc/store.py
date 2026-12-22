"""Small, dependency-free SQLite event store for development and single-node use."""
import json
import sqlite3
from contextlib import closing
from pathlib import Path
from threading import RLock

from minisoc.models import SecurityEvent


class EventStore:
    def __init__(self, path: str | Path = "data/minisoc.db") -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = RLock()
        with closing(self._connect()) as conn, conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS events (
                event_id TEXT PRIMARY KEY,
                observed_at TEXT NOT NULL,
                received_at TEXT NOT NULL,
                source TEXT NOT NULL,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                payload TEXT NOT NULL
            )""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_observed ON events(observed_at)")

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    def add(self, event: SecurityEvent) -> bool:
        """Insert once by event_id. Return False for a duplicate (idempotent ingestion)."""
        payload = event.model_dump(mode="json")
        with self._lock, closing(self._connect()) as conn, conn:
            cursor = conn.execute(
                "INSERT OR IGNORE INTO events VALUES (?, ?, ?, ?, ?, ?, ?)",
                (str(event.event_id), event.observed_at.isoformat(), event.received_at.isoformat(),
                 event.source, event.event_type, event.severity.value,
                 json.dumps(payload, separators=(",", ":"), sort_keys=True)),
            )
            return cursor.rowcount == 1

    def list_events(self, limit: int = 100) -> list[SecurityEvent]:
        if not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT payload FROM events ORDER BY observed_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [SecurityEvent.model_validate(json.loads(row["payload"])) for row in rows]
