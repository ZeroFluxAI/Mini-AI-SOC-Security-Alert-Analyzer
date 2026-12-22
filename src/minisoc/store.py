"""SQLite persistence for event evidence and a small-environment asset inventory."""
import hashlib
import hmac
import json
import sqlite3
from datetime import UTC, datetime
from contextlib import closing
from pathlib import Path
from threading import RLock
from uuid import UUID, uuid4

from minisoc.assets import Asset, AssetUpdate
from minisoc.detection import Alert
from minisoc.models import SecurityEvent
from minisoc.sigma import SigmaRule, SigmaRuleRecord, SigmaRuleStateUpdate
from minisoc.workflows import (
    AlertRecord, AlertStatus, AlertStatusUpdate, AuditIntegrity, AuditRecord, Incident,
    IncidentCreate, IncidentStatus, IncidentUpdate,
)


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
                payload TEXT NOT NULL,
                version INTEGER NOT NULL DEFAULT 1,
                updated_at TEXT NOT NULL DEFAULT ''
            )""")
            asset_columns = {
                row["name"] for row in conn.execute("PRAGMA table_info(assets)").fetchall()
            }
            if "version" not in asset_columns:
                conn.execute(
                    "ALTER TABLE assets ADD COLUMN version INTEGER NOT NULL DEFAULT 1"
                )
            if "updated_at" not in asset_columns:
                conn.execute(
                    "ALTER TABLE assets ADD COLUMN updated_at TEXT NOT NULL DEFAULT ''"
                )
            legacy_assets = conn.execute(
                "SELECT asset_id, payload, updated_at FROM assets"
            ).fetchall()
            for row in legacy_assets:
                if not row["updated_at"]:
                    payload = json.loads(row["payload"])
                    updated_at = payload.get("updated_at") or payload.get("created_at") or datetime.now(UTC).isoformat()
                    payload.setdefault("updated_at", updated_at)
                    payload.setdefault("version", 1)
                    conn.execute(
                        "UPDATE assets SET payload=?, version=1, updated_at=? WHERE asset_id=?",
                        (json.dumps(payload, separators=(",", ":"), sort_keys=True),
                         updated_at, row["asset_id"]),
                    )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_assets_hostname ON assets(hostname)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_assets_environment ON assets(environment)")
            conn.execute("""CREATE TABLE IF NOT EXISTS alerts (
                alert_id TEXT PRIMARY KEY,
                rule_id TEXT NOT NULL,
                severity TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'new',
                payload TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL DEFAULT '',
                updated_by TEXT NOT NULL DEFAULT '',
                version INTEGER NOT NULL DEFAULT 1
            )""")
            alert_columns = {
                row["name"] for row in conn.execute("PRAGMA table_info(alerts)").fetchall()
            }
            for column, definition in (
                ("updated_at", "TEXT NOT NULL DEFAULT ''"),
                ("updated_by", "TEXT NOT NULL DEFAULT ''"),
                ("version", "INTEGER NOT NULL DEFAULT 1"),
            ):
                if column not in alert_columns:
                    conn.execute(f"ALTER TABLE alerts ADD COLUMN {column} {definition}")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status)")
            conn.execute("""CREATE TABLE IF NOT EXISTS sigma_rules (
                rule_id TEXT PRIMARY KEY,
                enabled INTEGER NOT NULL DEFAULT 1,
                version INTEGER NOT NULL,
                updated_by TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                payload TEXT NOT NULL
            )""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_sigma_rules_enabled ON sigma_rules(enabled)")
            conn.execute("""CREATE TABLE IF NOT EXISTS incidents (
                incident_id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                severity TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                version INTEGER NOT NULL,
                payload TEXT NOT NULL
            )""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_incidents_updated ON incidents(updated_at)")
            conn.execute("""CREATE TABLE IF NOT EXISTS audit_log (
                audit_id TEXT PRIMARY KEY,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                entity_type TEXT NOT NULL,
                entity_id TEXT NOT NULL,
                occurred_at TEXT NOT NULL,
                payload TEXT NOT NULL,
                previous_hash TEXT NOT NULL DEFAULT '',
                record_hash TEXT NOT NULL DEFAULT ''
            )""")
            audit_columns = {
                row["name"] for row in conn.execute("PRAGMA table_info(audit_log)").fetchall()
            }
            if "previous_hash" not in audit_columns:
                conn.execute(
                    "ALTER TABLE audit_log ADD COLUMN previous_hash TEXT NOT NULL DEFAULT ''"
                )
            if "record_hash" not in audit_columns:
                conn.execute(
                    "ALTER TABLE audit_log ADD COLUMN record_hash TEXT NOT NULL DEFAULT ''"
                )
            legacy_rows = conn.execute(
                "SELECT rowid, payload, record_hash FROM audit_log ORDER BY rowid"
            ).fetchall()
            if legacy_rows and all(not row["record_hash"] for row in legacy_rows):
                previous_hash = ""
                for row in legacy_rows:
                    record_hash = hashlib.sha256(
                        (previous_hash + row["payload"]).encode("utf-8")
                    ).hexdigest()
                    conn.execute(
                        "UPDATE audit_log SET previous_hash=?, record_hash=? WHERE rowid=?",
                        (previous_hash, record_hash, row["rowid"]),
                    )
                    previous_hash = record_hash
            conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_entity ON audit_log(entity_type, entity_id)")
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

    def metrics_snapshot(self) -> dict[str, object]:
        """Return aggregate operational counts without exposing event content."""
        with self._lock, closing(self._connect()) as conn:
            counts: dict[str, object] = {
                "events": conn.execute("SELECT COUNT(*) FROM events").fetchone()[0],
                "assets": conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0],
                "audit_entries": conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0],
                "alerts": {
                    row["status"]: row["total"]
                    for row in conn.execute(
                        "SELECT status, COUNT(*) AS total FROM alerts GROUP BY status"
                    ).fetchall()
                },
                "incidents": {
                    row["status"]: row["total"]
                    for row in conn.execute(
                        "SELECT status, COUNT(*) AS total FROM incidents GROUP BY status"
                    ).fetchall()
                },
                "sigma_rules": {
                    "enabled": conn.execute(
                        "SELECT COUNT(*) FROM sigma_rules WHERE enabled = 1"
                    ).fetchone()[0],
                    "disabled": conn.execute(
                        "SELECT COUNT(*) FROM sigma_rules WHERE enabled = 0"
                    ).fetchone()[0],
                },
            }
        return counts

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

    def save_alert(self, alert: Alert) -> bool:
        """Persist a detection once; stable alert IDs make repeated evaluations idempotent."""
        payload = alert.model_dump(mode="json")
        with self._lock, closing(self._connect()) as conn, conn:
            cursor = conn.execute(
                """INSERT OR IGNORE INTO alerts
                   (alert_id, rule_id, severity, status, payload, created_at, updated_at,
                    updated_by, version) VALUES (?, ?, ?, 'new', ?, ?, ?, '', 1)""",
                (str(alert.alert_id), alert.rule_id, alert.severity.value,
                 json.dumps(payload, separators=(",", ":"), sort_keys=True),
                 datetime.now(UTC).isoformat(), datetime.now(UTC).isoformat()),
            )
            return cursor.rowcount == 1

    def list_alerts(
        self, limit: int = 200, status: AlertStatus | None = None
    ) -> list[AlertRecord]:
        if not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        with self._lock, closing(self._connect()) as conn:
            if status:
                rows = conn.execute(
                    """SELECT payload, status, created_at, updated_at, updated_by, version
                       FROM alerts WHERE status = ? ORDER BY created_at DESC LIMIT ?""",
                    (status.value, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """SELECT payload, status, created_at, updated_at, updated_by, version
                       FROM alerts ORDER BY created_at DESC LIMIT ?""", (limit,)
                ).fetchall()
        return [
            AlertRecord(
                alert=Alert.model_validate(json.loads(row["payload"])),
                status=AlertStatus(row["status"]),
                created_at=datetime.fromisoformat(row["created_at"]),
                updated_at=datetime.fromisoformat(row["updated_at"] or row["created_at"]),
                updated_by=row["updated_by"],
                version=row["version"],
            )
            for row in rows
        ]

    def update_alert_status(
        self, alert_id: UUID, update: AlertStatusUpdate, actor: str
    ) -> AlertRecord | None:
        with self._lock, closing(self._connect()) as conn, conn:
            row = conn.execute(
                """SELECT payload, status, created_at, updated_at, updated_by, version
                   FROM alerts WHERE alert_id = ?""", (str(alert_id),)
            ).fetchone()
            if row is None or row["version"] != update.expected_version:
                return None
            now = datetime.now(UTC)
            cursor = conn.execute(
                """UPDATE alerts SET status=?, updated_at=?, updated_by=?, version=version+1
                   WHERE alert_id=? AND version=?""",
                (update.status.value, now.isoformat(), actor, str(alert_id), update.expected_version),
            )
            if cursor.rowcount != 1:
                return None
            audit = AuditRecord(
                actor=actor, action="alert.status_changed", entity_type="alert",
                entity_id=str(alert_id),
                details={"from_status": row["status"], "to_status": update.status.value,
                         "version": str(update.expected_version + 1)},
            )
            self._insert_audit(conn, audit)
            return AlertRecord(
                alert=Alert.model_validate(json.loads(row["payload"])),
                status=update.status,
                created_at=datetime.fromisoformat(row["created_at"]),
                updated_at=now,
                updated_by=actor,
                version=update.expected_version + 1,
            )

    def upsert_sigma_rule(self, rule: SigmaRule, actor: str) -> SigmaRuleRecord:
        """Create or version a rule while preserving its enabled/suppressed state."""
        now = datetime.now(UTC)
        with self._lock, closing(self._connect()) as conn, conn:
            row = conn.execute(
                "SELECT enabled, version FROM sigma_rules WHERE rule_id = ?", (rule.rule_id,)
            ).fetchone()
            enabled = bool(row["enabled"]) if row else True
            version = row["version"] + 1 if row else 1
            record = SigmaRuleRecord(
                rule=rule, enabled=enabled, version=version, updated_by=actor, updated_at=now
            )
            conn.execute(
                """INSERT INTO sigma_rules VALUES (?, ?, ?, ?, ?, ?)
                   ON CONFLICT(rule_id) DO UPDATE SET
                   version=excluded.version, updated_by=excluded.updated_by,
                   updated_at=excluded.updated_at, payload=excluded.payload""",
                (rule.rule_id, int(enabled), version, actor, now.isoformat(),
                 json.dumps(rule.model_dump(mode="json"), separators=(",", ":"), sort_keys=True)),
            )
            self._insert_audit(conn, AuditRecord(
                actor=actor, action="sigma_rule.imported", entity_type="sigma_rule",
                entity_id=rule.rule_id, details={"version": str(version), "enabled": str(enabled)},
            ))
        return record

    def get_sigma_rule(self, rule_id: str) -> SigmaRuleRecord | None:
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT enabled, version, updated_by, updated_at, payload FROM sigma_rules "
                "WHERE rule_id = ?", (rule_id,)
            ).fetchone()
        if row is None:
            return None
        return SigmaRuleRecord(
            rule=SigmaRule.model_validate(json.loads(row["payload"])),
            enabled=bool(row["enabled"]), version=row["version"],
            updated_by=row["updated_by"], updated_at=datetime.fromisoformat(row["updated_at"]),
        )

    def list_sigma_rules(self, limit: int = 200) -> list[SigmaRuleRecord]:
        if not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT enabled, version, updated_by, updated_at, payload FROM sigma_rules "
                "ORDER BY updated_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [
            SigmaRuleRecord(
                rule=SigmaRule.model_validate(json.loads(row["payload"])),
                enabled=bool(row["enabled"]), version=row["version"],
                updated_by=row["updated_by"], updated_at=datetime.fromisoformat(row["updated_at"]),
            )
            for row in rows
        ]

    def set_sigma_rule_enabled(
        self, rule_id: str, update: SigmaRuleStateUpdate, actor: str
    ) -> SigmaRuleRecord | None:
        with self._lock, closing(self._connect()) as conn, conn:
            row = conn.execute(
                "SELECT enabled, version, updated_at, payload FROM sigma_rules WHERE rule_id = ?",
                (rule_id,),
            ).fetchone()
            if row is None or row["version"] != update.expected_version:
                return None
            now = datetime.now(UTC)
            next_version = update.expected_version + 1
            cursor = conn.execute(
                """UPDATE sigma_rules SET enabled=?, version=?, updated_by=?, updated_at=?
                   WHERE rule_id=? AND version=?""",
                (int(update.enabled), next_version, actor, now.isoformat(),
                 rule_id, update.expected_version),
            )
            if cursor.rowcount != 1:
                return None
            self._insert_audit(conn, AuditRecord(
                actor=actor, action="sigma_rule.state_changed", entity_type="sigma_rule",
                entity_id=rule_id,
                details={"enabled": str(update.enabled), "version": str(next_version)},
            ))
            return SigmaRuleRecord(
                rule=SigmaRule.model_validate(json.loads(row["payload"])),
                enabled=update.enabled, version=next_version, updated_by=actor, updated_at=now,
            )

    def create_incident(self, data: IncidentCreate, actor: str) -> Incident:
        incident = Incident(**data.model_dump(), created_by=actor)
        audit = AuditRecord(
            actor=actor, action="incident.created", entity_type="incident",
            entity_id=str(incident.incident_id),
            details={"title": incident.title, "severity": incident.severity.value},
        )
        with self._lock, closing(self._connect()) as conn, conn:
            references = (
                ("events", "event_id", [str(item) for item in data.event_ids], "event"),
                ("alerts", "alert_id", [str(item) for item in data.alert_ids], "alert"),
                ("assets", "asset_id", list(data.asset_ids), "asset"),
            )
            for table, column, identifiers, label in references:
                if not identifiers:
                    continue
                unique_ids = set(identifiers)
                placeholders = ",".join("?" for _ in unique_ids)
                rows = conn.execute(
                    f"SELECT {column} FROM {table} WHERE {column} IN ({placeholders})",
                    tuple(unique_ids),
                ).fetchall()
                found = {row[column] for row in rows}
                if found != unique_ids:
                    raise ValueError(f"incident references an unknown {label} ID")
            conn.execute(
                "INSERT INTO incidents VALUES (?, ?, ?, ?, ?, ?)",
                (str(incident.incident_id), incident.status.value, incident.severity.value,
                 incident.updated_at.isoformat(), incident.version,
                 json.dumps(incident.model_dump(mode="json"), separators=(",", ":"), sort_keys=True)),
            )
            self._insert_audit(conn, audit)
        return incident

    def get_incident(self, incident_id: UUID) -> Incident | None:
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT payload FROM incidents WHERE incident_id = ?", (str(incident_id),)
            ).fetchone()
        return Incident.model_validate(json.loads(row["payload"])) if row else None

    def list_incidents(self, limit: int = 200, status: IncidentStatus | None = None) -> list[Incident]:
        if not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        with self._lock, closing(self._connect()) as conn:
            if status:
                rows = conn.execute(
                    "SELECT payload FROM incidents WHERE status = ? ORDER BY updated_at DESC LIMIT ?",
                    (status.value, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT payload FROM incidents ORDER BY updated_at DESC LIMIT ?", (limit,)
                ).fetchall()
        return [Incident.model_validate(json.loads(row["payload"])) for row in rows]

    def update_incident(
        self, incident_id: UUID, update: IncidentUpdate, actor: str
    ) -> Incident | None:
        """Apply a version-checked update and its audit record in one transaction."""
        with self._lock, closing(self._connect()) as conn, conn:
            row = conn.execute(
                "SELECT payload, version FROM incidents WHERE incident_id = ?",
                (str(incident_id),),
            ).fetchone()
            if row is None or row["version"] != update.expected_version:
                return None
            current = Incident.model_validate(json.loads(row["payload"]))
            changes = update.model_dump(exclude={"expected_version"}, exclude_unset=True)
            revised = current.model_copy(update={
                **changes, "updated_at": datetime.now(UTC), "version": current.version + 1,
            })
            cursor = conn.execute(
                """UPDATE incidents SET status=?, severity=?, updated_at=?, version=?, payload=?
                   WHERE incident_id=? AND version=?""",
                (revised.status.value, revised.severity.value, revised.updated_at.isoformat(),
                 revised.version, json.dumps(revised.model_dump(mode="json"),
                 separators=(",", ":"), sort_keys=True), str(incident_id), current.version),
            )
            if cursor.rowcount != 1:
                return None
            audit = AuditRecord(
                actor=actor, action="incident.updated", entity_type="incident",
                entity_id=str(incident_id),
                details={"from_version": str(current.version),
                         "to_version": str(revised.version),
                         "status": revised.status.value},
            )
            self._insert_audit(conn, audit)
        return revised

    def record_audit(
        self, actor: str, action: str, entity_type: str, entity_id: str,
        details: dict[str, str],
    ) -> AuditRecord:
        """Append a security-relevant operation to the audit log."""
        record = AuditRecord(
            actor=actor, action=action, entity_type=entity_type,
            entity_id=entity_id, details=details,
        )
        with self._lock, closing(self._connect()) as conn, conn:
            self._insert_audit(conn, record)
        return record

    @staticmethod
    def _insert_audit(conn: sqlite3.Connection, record: AuditRecord) -> None:
        previous = conn.execute(
            "SELECT record_hash FROM audit_log ORDER BY rowid DESC LIMIT 1"
        ).fetchone()
        previous_hash = previous["record_hash"] if previous else ""
        payload = json.dumps(
            record.model_dump(mode="json"), separators=(",", ":"), sort_keys=True
        )
        record_hash = hashlib.sha256(
            (previous_hash + payload).encode("utf-8")
        ).hexdigest()
        conn.execute(
            """INSERT INTO audit_log
               (audit_id, actor, action, entity_type, entity_id, occurred_at, payload,
                previous_hash, record_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (str(record.audit_id), record.actor, record.action, record.entity_type,
             record.entity_id, record.occurred_at.isoformat(), payload,
             previous_hash, record_hash),
        )

    def verify_audit_chain(self) -> AuditIntegrity:
        """Verify the append-only hash chain for tampering or missing/reordered records."""
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT payload, previous_hash, record_hash FROM audit_log ORDER BY rowid"
            ).fetchall()
        previous_hash = ""
        for index, row in enumerate(rows, start=1):
            expected_hash = hashlib.sha256(
                (previous_hash + row["payload"]).encode("utf-8")
            ).hexdigest()
            if (
                row["previous_hash"] != previous_hash
                or not hmac.compare_digest(row["record_hash"], expected_hash)
            ):
                return AuditIntegrity(
                    valid=False, entries=len(rows), latest_hash=row["record_hash"]
                )
            previous_hash = row["record_hash"]
        return AuditIntegrity(
            valid=True, entries=len(rows), latest_hash=previous_hash
        )

    def list_audit(self, limit: int = 200, entity_type: str | None = None,
                   entity_id: str | None = None) -> list[AuditRecord]:
        if not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        query = "SELECT payload FROM audit_log"
        clauses: list[str] = []
        params: list[str | int] = []
        if entity_type:
            clauses.append("entity_type = ?")
            params.append(entity_type)
        if entity_id:
            clauses.append("entity_id = ?")
            params.append(entity_id)
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY occurred_at DESC LIMIT ?"
        params.append(limit)
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(query, params).fetchall()
        return [AuditRecord.model_validate(json.loads(row["payload"])) for row in rows]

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
                """INSERT OR IGNORE INTO assets
                   (asset_id, name, hostname, environment, criticality, payload, version, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    str(asset.asset_id), asset.name, asset.hostname,
                    asset.environment, asset.criticality,
                    json.dumps(payload, separators=(",", ":"), sort_keys=True),
                    asset.version, asset.updated_at.isoformat(),
                ),
            )
            return cursor.rowcount == 1

    def update_asset(
        self, asset_id: UUID, update: AssetUpdate, actor: str
    ) -> Asset | None:
        """Apply a version-checked asset update and audit it atomically."""
        with self._lock, closing(self._connect()) as conn, conn:
            row = conn.execute(
                "SELECT payload, version FROM assets WHERE asset_id = ?",
                (str(asset_id),),
            ).fetchone()
            if row is None or row["version"] != update.expected_version:
                return None
            current = Asset.model_validate(json.loads(row["payload"]))
            changes = update.model_dump(exclude={"expected_version"}, exclude_unset=True)
            revised = Asset.model_validate({
                **current.model_dump(),
                **changes,
                "updated_at": datetime.now(UTC),
                "version": current.version + 1,
            })
            cursor = conn.execute(
                """UPDATE assets SET name=?, hostname=?, environment=?, criticality=?,
                   version=?, updated_at=?, payload=? WHERE asset_id=? AND version=?""",
                (revised.name, revised.hostname, revised.environment, revised.criticality,
                 revised.version, revised.updated_at.isoformat(),
                 json.dumps(revised.model_dump(mode="json"), separators=(",", ":"), sort_keys=True),
                 str(asset_id), current.version),
            )
            if cursor.rowcount != 1:
                return None
            self._insert_audit(conn, AuditRecord(
                actor=actor, action="asset.updated", entity_type="asset",
                entity_id=str(asset_id),
                details={"from_version": str(current.version),
                         "to_version": str(revised.version)},
            ))
        return revised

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
