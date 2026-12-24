"""Persistent collector enrollment, one-time credentials and revocation."""
import hashlib
import hmac
import secrets
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from threading import RLock
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from minisoc.auth import Principal, Role


class CollectorCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=160)
    site: str | None = Field(default=None, max_length=160)
    description: str | None = Field(default=None, max_length=500)

    @field_validator("name")
    @classmethod
    def normalize_name(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("collector name must not be blank")
        return normalized


class CollectorRecord(BaseModel):
    collector_id: UUID
    subject: str
    name: str
    site: str | None = None
    description: str | None = None
    status: str
    created_at: datetime
    last_seen_at: datetime | None = None


class CollectorEnrollment(BaseModel):
    collector: CollectorRecord
    token: str = Field(min_length=40, max_length=128)


class CollectorRegistry:
    """SQLite-backed registry; only SHA-256 credential digests are persisted."""

    def __init__(self, database: str | Path) -> None:
        self._lock = RLock()
        self._keeper: sqlite3.Connection | None = None
        if str(database) == ":memory:":
            self.database = f"file:minisoc-collectors-{uuid4().hex}?mode=memory&cache=shared"
            self._keeper = sqlite3.connect(self.database, uri=True, timeout=10)
        else:
            self.database = str(database)
        with closing(self._connect()) as conn, conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS collectors (
                collector_id TEXT PRIMARY KEY, subject TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL, site TEXT, description TEXT,
                token_hash TEXT NOT NULL, status TEXT NOT NULL,
                created_at TEXT NOT NULL, last_seen_at TEXT
            )""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_collectors_status ON collectors(status)")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_collectors_token_hash "
                "ON collectors(token_hash)"
            )

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            self.database, timeout=10, uri=self.database.startswith("file:")
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        return conn

    @staticmethod
    def _record(row: sqlite3.Row) -> CollectorRecord:
        return CollectorRecord(
            collector_id=UUID(row["collector_id"]), subject=row["subject"],
            name=row["name"], site=row["site"], description=row["description"],
            status=row["status"], created_at=datetime.fromisoformat(row["created_at"]),
            last_seen_at=datetime.fromisoformat(row["last_seen_at"])
            if row["last_seen_at"] else None,
        )

    def enroll(self, data: CollectorCreate) -> CollectorEnrollment:
        collector_id = uuid4()
        subject = f"collector:{collector_id}"
        token = secrets.token_urlsafe(48)
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        created = datetime.now(UTC)
        with self._lock, closing(self._connect()) as conn, conn:
            conn.execute(
                """INSERT INTO collectors
                   (collector_id, subject, name, site, description, token_hash,
                    status, created_at, last_seen_at)
                   VALUES (?, ?, ?, ?, ?, ?, 'active', ?, NULL)""",
                (str(collector_id), subject, data.name, data.site, data.description,
                 digest, created.isoformat()),
            )
            row = conn.execute(
                "SELECT * FROM collectors WHERE collector_id=?", (str(collector_id),)
            ).fetchone()
        return CollectorEnrollment(collector=self._record(row), token=token)

    def authenticate(self, token: str | None) -> Principal | None:
        if not token or len(token) > 256:
            return None
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute(
                """SELECT collector_id, subject, token_hash
                   FROM collectors
                   WHERE status='active' AND token_hash=?
                   LIMIT 1""",
                (digest,),
            ).fetchone()
        if row is None or not hmac.compare_digest(digest, row["token_hash"]):
            return None
        with self._lock, closing(self._connect()) as conn, conn:
            conn.execute(
                "UPDATE collectors SET last_seen_at=? WHERE collector_id=? AND status='active'",
                (datetime.now(UTC).isoformat(), row["collector_id"]),
            )
        return Principal(subject=row["subject"], role=Role.COLLECTOR)

    def rotate(self, collector_id: UUID) -> CollectorEnrollment | None:
        """Replace an active collector secret; the previous token stops working immediately."""
        token = secrets.token_urlsafe(48)
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with self._lock, closing(self._connect()) as conn, conn:
            cursor = conn.execute(
                "UPDATE collectors SET token_hash=? WHERE collector_id=? AND status='active'",
                (digest, str(collector_id)),
            )
            if cursor.rowcount != 1:
                return None
            row = conn.execute(
                "SELECT * FROM collectors WHERE collector_id=?", (str(collector_id),)
            ).fetchone()
        return CollectorEnrollment(collector=self._record(row), token=token)

    def revoke(self, collector_id: UUID) -> CollectorRecord | None:
        with self._lock, closing(self._connect()) as conn, conn:
            cursor = conn.execute(
                "UPDATE collectors SET status='revoked' WHERE collector_id=? AND status='active'",
                (str(collector_id),),
            )
            if cursor.rowcount != 1:
                row = conn.execute(
                    "SELECT * FROM collectors WHERE collector_id=?", (str(collector_id),)
                ).fetchone()
                return self._record(row) if row else None
            row = conn.execute(
                "SELECT * FROM collectors WHERE collector_id=?", (str(collector_id),)
            ).fetchone()
        return self._record(row)

    @property
    def configured(self) -> bool:
        with self._lock, closing(self._connect()) as conn:
            return conn.execute(
                "SELECT 1 FROM collectors WHERE status='active' LIMIT 1"
            ).fetchone() is not None

    def list_collectors(self, limit: int = 500) -> list[CollectorRecord]:
        if not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT * FROM collectors ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [self._record(row) for row in rows]
