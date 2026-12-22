"""SQLite persistence for event evidence and a small-environment asset inventory."""
import json
import sqlite3
from contextlib import closing
from pathlib import Path
from threading import RLock
from uuid import UUID, uuid4

from minisoc.assets import Asset
from minisoc.models import SecurityEvent


class EventStore:
    """Single-node store; use PostgreSQL for multi-process or shared deployments."""

    def __init__(self, path: str | Path = "data/minisoc.db") -> None:
        self.path = str(path)
        self._lock = RLock()
        self._keeper: sqlite3.Connection | None = None
        if self.path == ":memory:":
            self.path = f"file:minisoc-{uuid4().hex}?mode=memory&cache=shared"
            self._keeper = sqlite3.connect(self.path, uri=True, timeout=10)
        else:
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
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
            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_source ON events(source)")
            conn.execute("""CREATE TABLE IF NOT EXISTS assets (
                asset_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                hostname TEXT,
                environment TEXT NOT NULL,
                criticality TEXT NOT NULL,
                payload TEXT NOT NULL
            )""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_assets_hostname ON assets(hostname)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_assets_environment ON assets(environment)")
            if self._keeper is None:
                conn.execute("PRAGMA journal_mode=WAL")

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=10, uri=self.path.startswith("file:"))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA synchronous=FULL")
        return conn

    def close(self) -> None:
        """Release the anchor connection for an in-memory database."""
        if self._keeper is not None:
            self._keeper.close()
            self._keeper = None

    def backup_to(self, destination: str | Path) -> Path:
        """Create a consistent SQLite backup at the requested destination."""
        target_path = Path(destination)
        if self._keeper is None and target_path.resolve() == Path(self.path).resolve():
            raise ValueError("backup destination must differ from the live database")
        target_path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock, closing(self._connect()) as source, closing(
            sqlite3.connect(target_path)
        ) as target:
            source.backup(target)
        return target_path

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
                "SELECT payload FROM events ORDER BY observed_at DESC, event_id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [SecurityEvent.model_validate(json.loads(row["payload"])) for row in rows]

    def add_asset(self, asset: Asset) -> bool:
        """Insert an asset once by stable asset_id."""
        payload = asset.model_dump(mode="json")
        with self._lock, closing(self._connect()) as conn, conn:
            cursor = conn.execute(
                "INSERT OR IGNORE INTO assets VALUES (?, ?, ?, ?, ?, ?)",
                (
                    str(asset.asset_id), asset.name, asset.hostname,
                    asset.environment, asset.criticality,
                    json.dumps(payload, separators=(",", ":"), sort_keys=True),
                ),
            )
            return cursor.rowcount == 1

    def get_asset(self, asset_id: UUID) -> Asset | None:
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT payload FROM assets WHERE asset_id = ?", (str(asset_id),)
            ).fetchone()
        return Asset.model_validate(json.loads(row["payload"])) if row else None

    def list_assets(self, limit: int = 500) -> list[Asset]:
        if not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT payload FROM assets ORDER BY name COLLATE NOCASE LIMIT ?", (limit,)
            ).fetchall()
        return [Asset.model_validate(json.loads(row["payload"])) for row in rows]
