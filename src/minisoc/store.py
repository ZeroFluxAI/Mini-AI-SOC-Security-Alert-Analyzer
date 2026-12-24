"""SQLite persistence for event evidence and a small-environment asset inventory."""
import hashlib
import hmac
import json
import os
import sqlite3
import stat
from datetime import UTC, datetime, timedelta
from contextlib import closing
from pathlib import Path
from threading import RLock
from uuid import NAMESPACE_URL, UUID, uuid4, uuid5

from minisoc.assets import Asset, AssetUpdate
from minisoc.detection import Alert
from minisoc.findings import Finding, FindingStatus, FindingUpdate
from minisoc.models import SecurityEvent, Severity
from minisoc.ot_logs import (
    OTDeviceLogRecord, detect_ot_device_log_alert, to_ot_log_event,
)
from minisoc.ot_visibility import OTFlowRecord, OTTopologyEdge, OTProtocol, to_event, detect_ot_alert
from minisoc.sigma import SigmaRule, SigmaRuleRecord, SigmaRuleStateUpdate
from minisoc.workflows import (
    AlertRecord, AlertStatus, AlertStatusUpdate, AuditIntegrity, AuditRecord, Incident,
    IncidentCreate, IncidentStatus, IncidentUpdate,
)


class StorageBudgetExceeded(RuntimeError):
    """Raised when the configured SQLite storage ceiling has been reached."""


class EventStore:
    """Single-node store; use PostgreSQL for multi-process or shared deployments."""

    def __init__(self, path: str | Path = "data/minisoc.db") -> None:
        self.path = str(path)
        try:
            self.max_database_bytes = int(
                os.getenv("MINISOC_MAX_DB_BYTES", str(5 * 1024 * 1024 * 1024))
            )
        except ValueError as exc:
            raise ValueError("MINISOC_MAX_DB_BYTES must be an integer") from exc
        if self.max_database_bytes < 0:
            raise ValueError("MINISOC_MAX_DB_BYTES must not be negative")
        self._lock = RLock()
        self._keeper: sqlite3.Connection | None = None
        if self.path == ":memory:":
            self.path = f"file:minisoc-{uuid4().hex}?mode=memory&cache=shared"
            self._keeper = sqlite3.connect(self.path, uri=True, timeout=10)
        else:
            database_path = Path(self.path)
            database_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if database_path.is_symlink():
                raise ValueError("Mini SOC database path must not be a symlink")
            if os.name == "posix":
                # SOC telemetry and credentials are sensitive. Secure the database
                # before SQLite opens it, and reject symlink/non-regular targets.
                flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
                descriptor = os.open(database_path, flags, 0o600)
                try:
                    if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                        raise ValueError("Mini SOC database path must be a regular file")
                    os.fchmod(descriptor, 0o600)
                finally:
                    os.close(descriptor)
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
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_events_observed_event_id "
                "ON events(observed_at DESC, event_id DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_events_ot_device_logs "
                "ON events(event_type, json_extract(payload, '$.source_type'))"
            )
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
            conn.execute("CREATE INDEX IF NOT EXISTS idx_assets_name_nocase ON assets(name COLLATE NOCASE)")
            conn.execute(
                """CREATE TABLE IF NOT EXISTS asset_ip_addresses (
                    ip_address TEXT NOT NULL,
                    asset_id TEXT NOT NULL,
                    PRIMARY KEY (ip_address, asset_id)
                )"""
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_asset_ip_addresses_asset "
                "ON asset_ip_addresses(asset_id)"
            )
            conn.execute(
                """CREATE TABLE IF NOT EXISTS schema_metadata (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )"""
            )
            ip_index_migrated = conn.execute(
                "SELECT 1 FROM schema_metadata WHERE key='asset-ip-index-v1'"
            ).fetchone()
            if ip_index_migrated is None:
                conn.execute(
                    """INSERT OR IGNORE INTO asset_ip_addresses(ip_address, asset_id)
                       SELECT ip.value, assets.asset_id
                       FROM assets, json_each(assets.payload, '$.ip_addresses') AS ip
                       WHERE ip.type='text' AND ip.value <> ''"""
                )
                conn.execute(
                    "INSERT INTO schema_metadata(key, value) VALUES('asset-ip-index-v1', '1')"
                )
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
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_alerts_status_created "
                "ON alerts(status, created_at DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_alerts_created "
                "ON alerts(created_at DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_alerts_rule_host_created "
                "ON alerts(rule_id, json_extract(payload, '$.host'), created_at DESC)"
            )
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
            conn.execute("""CREATE TABLE IF NOT EXISTS findings (
                finding_id TEXT PRIMARY KEY,
                asset_id TEXT NOT NULL,
                category TEXT NOT NULL,
                status TEXT NOT NULL,
                severity TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                version INTEGER NOT NULL,
                payload TEXT NOT NULL
            )""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_asset ON findings(asset_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_category ON findings(category)")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_findings_status_updated "
                "ON findings(status, updated_at DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_findings_asset_updated "
                "ON findings(asset_id, updated_at DESC)"
            )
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
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_entity_recent "
                "ON audit_log(entity_type, entity_id, occurred_at DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_occurred "
                "ON audit_log(occurred_at DESC)"
            )
            conn.execute("""CREATE TABLE IF NOT EXISTS ot_flows (
                flow_id TEXT PRIMARY KEY,
                sensor_id TEXT NOT NULL,
                protocol TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                payload TEXT NOT NULL
            )""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_ot_flows_observed ON ot_flows(observed_at)")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_ot_flows_observed_flow_id "
                "ON ot_flows(observed_at DESC, flow_id DESC)"
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_ot_flows_protocol ON ot_flows(protocol)")
            if self._keeper is None:
                conn.execute("PRAGMA journal_mode=WAL")

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=10, uri=self.path.startswith("file:"))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA synchronous=FULL")
        if self.max_database_bytes > 0:
            page_size = conn.execute("PRAGMA page_size").fetchone()[0]
            max_pages = max(1, self.max_database_bytes // page_size)
            current_pages = conn.execute("PRAGMA page_count").fetchone()[0]
            if current_pages > max_pages:
                conn.close()
                raise StorageBudgetExceeded(
                    "Mini SOC database already exceeds MINISOC_MAX_DB_BYTES"
                )
            conn.execute(f"PRAGMA max_page_count={max_pages}")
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
                "ot_flows": conn.execute("SELECT COUNT(*) FROM ot_flows").fetchone()[0],
                "ot_device_logs": conn.execute(
                    """SELECT COUNT(*) FROM events WHERE event_type IN
                       ('ot.plc.event', 'ot.scada.event', 'ot.engineering-workstation.event')
                       AND json_extract(payload, '$.source_type') = 'ot-device-log'"""
                ).fetchone()[0],
                "ot_protocols": {
                    row["protocol"]: row["total"]
                    for row in conn.execute(
                        "SELECT protocol, COUNT(*) AS total FROM ot_flows GROUP BY protocol"
                    ).fetchall()
                },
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

    def get_alert(self, alert_id: UUID) -> AlertRecord | None:
        """Fetch one persisted alert without depending on recent-alert pagination."""
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute(
                """SELECT payload, status, created_at, updated_at, updated_by, version
                   FROM alerts WHERE alert_id = ?""",
                (str(alert_id),),
            ).fetchone()
        if row is None:
            return None
        return AlertRecord(
            alert=Alert.model_validate(json.loads(row["payload"])),
            status=AlertStatus(row["status"]),
            created_at=datetime.fromisoformat(row["created_at"]),
            updated_at=datetime.fromisoformat(row["updated_at"] or row["created_at"]),
            updated_by=row["updated_by"],
            version=row["version"],
        )

    def save_alert(self, alert: Alert) -> bool:
        """Persist once and merge same-rule/entity evidence into a recent open alert."""
        now = datetime.now(UTC)
        now_text = now.isoformat()
        cutoff = (now - timedelta(minutes=10)).isoformat()
        payload = alert.model_dump(mode="json")
        encoded = json.dumps(payload, separators=(",", ":"), sort_keys=True)
        with self._lock, closing(self._connect()) as conn, conn:
            exact = conn.execute(
                "SELECT 1 FROM alerts WHERE alert_id=?",
                (str(alert.alert_id),),
            ).fetchone()
            if exact is not None:
                return False

            existing = None
            if alert.host or alert.asset_id:
                existing = conn.execute(
                    """SELECT alert_id, payload, version
                       FROM alerts
                       WHERE rule_id=?
                         AND status IN ('new', 'acknowledged')
                         AND created_at >= ?
                         AND json_extract(payload, '$.host') IS ?
                         AND json_extract(payload, '$.asset_id') IS ?
                       ORDER BY created_at DESC
                       LIMIT 1""",
                    (alert.rule_id, cutoff, alert.host, alert.asset_id),
                ).fetchone()

            if existing is not None:
                current = Alert.model_validate(json.loads(existing["payload"]))
                # Keep UUID instances typed; model_copy(update=...) intentionally
                # skips validation and must not be given stringified UUID values.
                merged_ids = list(dict.fromkeys(
                    current.event_ids + alert.event_ids
                ))
                if len(merged_ids) == len(current.event_ids):
                    return False
                severity_rank = {
                    Severity.INFO: 0,
                    Severity.LOW: 1,
                    Severity.MEDIUM: 2,
                    Severity.HIGH: 3,
                    Severity.CRITICAL: 4,
                }
                revised = current.model_copy(update={
                    "event_ids": merged_ids,
                    "severity": (
                        alert.severity
                        if severity_rank[alert.severity] > severity_rank[current.severity]
                        else current.severity
                    ),
                })
                revised_payload = json.dumps(
                    revised.model_dump(mode="json"),
                    separators=(",", ":"),
                    sort_keys=True,
                )
                next_version = existing["version"] + 1
                cursor = conn.execute(
                    """UPDATE alerts
                       SET severity=?, payload=?, updated_at=?, updated_by='detection-engine',
                           version=?
                       WHERE alert_id=? AND version=?""",
                    (
                        revised.severity.value, revised_payload, now_text, next_version,
                        existing["alert_id"], existing["version"],
                    ),
                )
                if cursor.rowcount == 1:
                    self._insert_audit(conn, AuditRecord(
                        actor="detection-engine",
                        action="alert.evidence_merged",
                        entity_type="alert",
                        entity_id=existing["alert_id"],
                        details={
                            "rule_id": alert.rule_id,
                            "added_event_count": str(
                                len(merged_ids) - len(current.event_ids)
                            ),
                            "total_event_count": str(len(merged_ids)),
                            "version": str(next_version),
                        },
                    ))
                return False

            cursor = conn.execute(
                """INSERT OR IGNORE INTO alerts
                   (alert_id, rule_id, severity, status, payload, created_at, updated_at,
                    updated_by, version) VALUES (?, ?, ?, 'new', ?, ?, ?, '', 1)""",
                (
                    str(alert.alert_id), alert.rule_id, alert.severity.value,
                    encoded, now_text, now_text,
                ),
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
                (
                    "event", "event_id",
                    [str(item) for item in data.event_ids],
                    "SELECT event_id FROM events WHERE event_id IN (SELECT value FROM json_each(?))",
                ),
                (
                    "alert", "alert_id",
                    [str(item) for item in data.alert_ids],
                    "SELECT alert_id FROM alerts WHERE alert_id IN (SELECT value FROM json_each(?))",
                ),
                (
                    "asset", "asset_id",
                    list(data.asset_ids),
                    "SELECT asset_id FROM assets WHERE asset_id IN (SELECT value FROM json_each(?))",
                ),
            )
            for label, column, identifiers, query in references:
                if not identifiers:
                    continue
                unique_ids = set(identifiers)
                rows = conn.execute(query, (json.dumps(sorted(unique_ids)),)).fetchall()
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

    def add_finding(self, finding: Finding, actor: str) -> bool:
        """Insert one asset-linked finding once and append its audit record atomically."""
        return self.add_findings_batch([finding], actor)[0]

    def add_findings_batch(self, findings: list[Finding], actor: str) -> list[bool]:
        """Atomically import a bounded finding batch and audit every inserted item."""
        if not findings:
            raise ValueError("finding batch must not be empty")
        if len(findings) > 100:
            raise ValueError("finding batch is limited to 100 records")
        asset_ids = {str(item.asset_id) for item in findings}
        with self._lock, closing(self._connect()) as conn, conn:
            rows = conn.execute(
                "SELECT asset_id FROM assets WHERE asset_id IN (SELECT value FROM json_each(?))",
                (json.dumps(sorted(asset_ids)),),
            ).fetchall()
            known_assets = {row["asset_id"] for row in rows}
            missing_assets = asset_ids - known_assets
            if missing_assets:
                raise ValueError(
                    "finding references unknown asset ID(s): "
                    + ", ".join(sorted(missing_assets))
                )

            inserted_items: list[bool] = []
            for finding in findings:
                cursor = conn.execute(
                    """INSERT OR IGNORE INTO findings
                       (finding_id, asset_id, category, status, severity, updated_at, version, payload)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        str(finding.finding_id), str(finding.asset_id), finding.category.value,
                        finding.status.value, finding.severity.value, finding.updated_at.isoformat(),
                        finding.version,
                        json.dumps(
                            finding.model_dump(mode="json"),
                            separators=(",", ":"), sort_keys=True,
                        ),
                    ),
                )
                inserted = cursor.rowcount == 1
                inserted_items.append(inserted)
                if inserted:
                    self._insert_audit(conn, AuditRecord(
                        actor=actor, action="finding.imported", entity_type="finding",
                        entity_id=str(finding.finding_id),
                        details={
                            "asset_id": str(finding.asset_id),
                            "category": finding.category.value,
                            "source": finding.source,
                            "severity": finding.severity.value,
                        },
                    ))
        return inserted_items

    def get_finding(self, finding_id: UUID) -> Finding | None:
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT payload FROM findings WHERE finding_id = ?", (str(finding_id),)
            ).fetchone()
        return Finding.model_validate(json.loads(row["payload"])) if row else None

    def list_findings(
        self,
        limit: int = 200,
        status: FindingStatus | None = None,
        asset_id: UUID | None = None,
    ) -> list[Finding]:
        if not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        clauses: list[str] = []
        params: list[str | int] = []
        if status is not None:
            clauses.append("status = ?")
            params.append(status.value)
        if asset_id is not None:
            clauses.append("asset_id = ?")
            params.append(str(asset_id))
        query = "SELECT payload FROM findings"
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY updated_at DESC LIMIT ?"
        params.append(limit)
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(query, tuple(params)).fetchall()
        return [Finding.model_validate(json.loads(row["payload"])) for row in rows]

    def update_finding(
        self, finding_id: UUID, update: FindingUpdate, actor: str
    ) -> Finding | None:
        """Apply a version-checked remediation update and audit it transactionally."""
        with self._lock, closing(self._connect()) as conn, conn:
            row = conn.execute(
                "SELECT payload, version FROM findings WHERE finding_id = ?",
                (str(finding_id),),
            ).fetchone()
            if row is None or row["version"] != update.expected_version:
                return None
            current = Finding.model_validate(json.loads(row["payload"]))
            changes = update.model_dump(exclude={"expected_version"}, exclude_unset=True)
            revised = current.model_copy(update={
                **changes, "updated_at": datetime.now(UTC), "version": current.version + 1,
            })
            cursor = conn.execute(
                """UPDATE findings SET status=?, updated_at=?, version=?, payload=?
                   WHERE finding_id=? AND version=?""",
                (
                    revised.status.value, revised.updated_at.isoformat(), revised.version,
                    json.dumps(revised.model_dump(mode="json"), separators=(",", ":"), sort_keys=True),
                    str(finding_id), current.version,
                ),
            )
            if cursor.rowcount != 1:
                return None
            self._insert_audit(conn, AuditRecord(
                actor=actor, action="finding.updated", entity_type="finding",
                entity_id=str(finding_id),
                details={
                    "from_version": str(current.version), "to_version": str(revised.version),
                    "status": revised.status.value, "asset_id": str(revised.asset_id),
                },
            ))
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
            )
            previous_hash = ""
            entries = 0
            for row in rows:
                entries += 1
                expected_hash = hashlib.sha256(
                    (previous_hash + row["payload"]).encode("utf-8")
                ).hexdigest()
                if (
                    row["previous_hash"] != previous_hash
                    or not hmac.compare_digest(row["record_hash"], expected_hash)
                ):
                    return AuditIntegrity(
                        valid=False, entries=entries, latest_hash=row["record_hash"]
                    )
                previous_hash = row["record_hash"]
        return AuditIntegrity(
            valid=True, entries=entries, latest_hash=previous_hash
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


    def ingest_ot_flows_batch(
        self, records: list[OTFlowRecord]
    ) -> list[tuple[bool, bool]]:
        """Persist a validated sensor batch in one SQLite transaction.

        Each result is (inserted, alert_created). Any unexpected database error
        rolls back every flow, event, alert and audit entry in this batch.
        """
        if not records:
            raise ValueError("OT flow batch must not be empty")
        if len(records) > 250:
            raise ValueError("OT flow batch is limited to 250 observations")

        staged = []
        for record in records:
            event = to_event(record)
            alert = detect_ot_alert(record, event)
            payload = json.dumps(
                record.model_dump(mode="json"), separators=(",", ":"), sort_keys=True
            )
            event_payload = json.dumps(
                event.model_dump(mode="json"), separators=(",", ":"), sort_keys=True
            )
            alert_payload = (
                json.dumps(
                    alert.model_dump(mode="json"),
                    separators=(",", ":"),
                    sort_keys=True,
                )
                if alert is not None else None
            )
            staged.append((record, event, alert, payload, event_payload, alert_payload))

        outcomes: list[tuple[bool, bool]] = []
        with self._lock, closing(self._connect()) as conn, conn:
            for record, event, alert, payload, event_payload, alert_payload in staged:
                cursor = conn.execute(
                    "INSERT OR IGNORE INTO ot_flows VALUES (?, ?, ?, ?, ?)",
                    (
                        str(record.flow.flow_id), record.sensor_id,
                        record.protocol.value, record.flow.observed_at.isoformat(), payload,
                    ),
                )
                if cursor.rowcount != 1:
                    outcomes.append((False, False))
                    continue

                event_cursor = conn.execute(
                    "INSERT OR IGNORE INTO events VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        str(event.event_id), event.observed_at.isoformat(),
                        event.received_at.isoformat(), event.source, event.event_type,
                        event.severity.value, event_payload,
                    ),
                )
                if event_cursor.rowcount != 1:
                    raise RuntimeError(
                        "OT flow was inserted but its canonical event ID already exists"
                    )

                alert_created = False
                if alert is not None and alert_payload is not None:
                    now = datetime.now(UTC).isoformat()
                    alert_cursor = conn.execute(
                        """INSERT OR IGNORE INTO alerts
                           (alert_id, rule_id, severity, status, payload, created_at, updated_at,
                            updated_by, version) VALUES (?, ?, ?, 'new', ?, ?, ?, '', 1)""",
                        (
                            str(alert.alert_id), alert.rule_id, alert.severity.value,
                            alert_payload, now, now,
                        ),
                    )
                    alert_created = alert_cursor.rowcount == 1

                self._insert_audit(conn, AuditRecord(
                    actor=record.sensor_id,
                    action="ot.flow_ingested",
                    entity_type="ot_flow",
                    entity_id=str(record.flow.flow_id),
                    details={
                        "protocol": record.protocol.value,
                        "source_ip": record.flow.source_ip,
                        "destination_ip": record.flow.destination_ip,
                        "zone_boundary_observed": str(
                            record.flow.source_zone is not None
                            and record.flow.destination_zone is not None
                            and record.flow.source_zone != record.flow.destination_zone
                        ).lower(),
                    },
                ))
                outcomes.append((True, alert_created))
        return outcomes

    def ingest_ot_flow(self, record: OTFlowRecord) -> tuple[bool, bool]:
        """Compatibility wrapper for callers that ingest one passive flow."""
        return self.ingest_ot_flows_batch([record])[0]

    def ingest_ot_device_logs_batch(
        self, records: list[OTDeviceLogRecord]
    ) -> list[tuple[bool, bool]]:
        """Persist one validated PLC/SCADA log batch atomically."""
        if not records:
            raise ValueError("OT device log batch must not be empty")
        if len(records) > 250:
            raise ValueError("OT device log batch is limited to 250 observations")

        staged = []
        for record in records:
            event = to_ot_log_event(record)
            alert = detect_ot_device_log_alert(record, event)
            event_payload = json.dumps(
                event.model_dump(mode="json"),
                separators=(",", ":"),
                sort_keys=True,
            )
            alert_payload = (
                json.dumps(
                    alert.model_dump(mode="json"),
                    separators=(",", ":"),
                    sort_keys=True,
                )
                if alert is not None else None
            )
            staged.append((record, event, alert, event_payload, alert_payload))

        outcomes: list[tuple[bool, bool]] = []
        with self._lock, closing(self._connect()) as conn, conn:
            for record, event, alert, event_payload, alert_payload in staged:
                cursor = conn.execute(
                    "INSERT OR IGNORE INTO events VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        str(event.event_id), event.observed_at.isoformat(),
                        event.received_at.isoformat(), event.source, event.event_type,
                        event.severity.value, event_payload,
                    ),
                )
                if cursor.rowcount != 1:
                    outcomes.append((False, False))
                    continue

                alert_created = False
                if alert is not None and alert_payload is not None:
                    now = datetime.now(UTC).isoformat()
                    alert_cursor = conn.execute(
                        """INSERT OR IGNORE INTO alerts
                           (alert_id, rule_id, severity, status, payload, created_at, updated_at,
                            updated_by, version) VALUES (?, ?, ?, 'new', ?, ?, ?, '', 1)""",
                        (
                            str(alert.alert_id), alert.rule_id, alert.severity.value,
                            alert_payload, now, now,
                        ),
                    )
                    alert_created = alert_cursor.rowcount == 1

                self._insert_audit(conn, AuditRecord(
                    actor=record.sensor_id,
                    action="ot.device_log_ingested",
                    entity_type="ot_device_log",
                    entity_id=str(event.event_id),
                    details={
                        "device_role": record.observation.device_role.value,
                        "event_code": record.observation.event_code,
                        "host": record.observation.host,
                    },
                ))
                outcomes.append((True, alert_created))
        return outcomes

    def ingest_ot_device_log(self, record: OTDeviceLogRecord) -> tuple[bool, bool]:
        """Compatibility wrapper for a one-record PLC/SCADA event."""
        return self.ingest_ot_device_logs_batch([record])[0]

    def list_ot_device_logs(self, limit: int = 200) -> list[SecurityEvent]:
        if not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(
                """SELECT payload FROM events WHERE event_type IN
                   ('ot.plc.event', 'ot.scada.event', 'ot.engineering-workstation.event')
                   AND json_extract(payload, '$.source_type') = 'ot-device-log'
                   ORDER BY observed_at DESC, event_id DESC LIMIT ?""",
                (limit,),
            ).fetchall()
        return [SecurityEvent.model_validate(json.loads(row["payload"])) for row in rows]

    def list_ot_flows(self, limit: int = 200) -> list[OTFlowRecord]:
        if not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT payload FROM ot_flows ORDER BY observed_at DESC, flow_id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [OTFlowRecord.model_validate(json.loads(row["payload"])) for row in rows]

    def ot_topology(self, limit: int = 1000) -> list[OTTopologyEdge]:
        flows = self.list_ot_flows(limit)
        grouped: dict[tuple[str, str, OTProtocol], tuple[int, int]] = {}
        for record in flows:
            flow = record.flow
            if not flow.source_zone or not flow.destination_zone:
                continue
            key = (flow.source_zone, flow.destination_zone, record.protocol)
            count, byte_total = grouped.get(key, (0, 0))
            grouped[key] = (count + 1, byte_total + flow.byte_count)
        return [
            OTTopologyEdge(
                source_zone=source, destination_zone=destination, protocol=protocol,
                observations=count, total_bytes=byte_total,
            )
            for (source, destination, protocol), (count, byte_total)
            in sorted(grouped.items(), key=lambda item: item[0])
        ]

    def upsert_passive_ot_asset(
        self, address: str, protocol: OTProtocol, segment: str | None,
        zone: str | None, sensor_id: str,
    ) -> tuple[Asset, bool]:
        """Create/enrich an endpoint from passive OT metadata without overwriting analyst fields."""
        import ipaddress

        normalized_ip = str(ipaddress.ip_address(address))
        stable_id = uuid5(NAMESPACE_URL, f"minisoc-passive-ot-asset:{normalized_ip}")
        with self._lock, closing(self._connect()) as conn, conn:
            row = conn.execute(
                """SELECT assets.payload FROM asset_ip_addresses
                   JOIN assets ON assets.asset_id = asset_ip_addresses.asset_id
                   WHERE asset_ip_addresses.ip_address = ?
                   ORDER BY assets.asset_id LIMIT 1""",
                (normalized_ip,),
            ).fetchone()
            current = Asset.model_validate(json.loads(row["payload"])) if row else None
            now = datetime.now(UTC)
            if current is None:
                asset = Asset(
                    asset_id=stable_id,
                    name=f"Passively observed endpoint {normalized_ip}",
                    asset_type="passively_observed_endpoint",
                    environment="ot",
                    criticality="medium",
                    ip_addresses=[normalized_ip],
                    zone=zone,
                    network_segment=segment,
                    protocols=[protocol.value],
                    tags=[
                        "passive-discovery", "classification-unverified",
                        "criticality-unassessed", f"sensor:{sensor_id[:96]}",
                    ],
                    created_at=now,
                    updated_at=now,
                )
                payload = json.dumps(
                    asset.model_dump(mode="json"), separators=(",", ":"), sort_keys=True
                )
                cursor = conn.execute(
                    """INSERT OR IGNORE INTO assets
                       (asset_id, name, hostname, environment, criticality, payload, version, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (str(asset.asset_id), asset.name, asset.hostname, asset.environment,
                     asset.criticality, payload, asset.version, asset.updated_at.isoformat()),
                )
                if cursor.rowcount == 1:
                    conn.execute(
                        "INSERT OR IGNORE INTO asset_ip_addresses(ip_address, asset_id) VALUES (?, ?)",
                        (normalized_ip, str(asset.asset_id)),
                    )
                    self._insert_audit(conn, AuditRecord(
                        actor=sensor_id, action="asset.passively_discovered",
                        entity_type="asset", entity_id=str(asset.asset_id),
                        details={"ip": normalized_ip, "protocol": protocol.value},
                    ))
                    return asset, True
                existing = conn.execute(
                    "SELECT payload FROM assets WHERE asset_id = ?", (str(stable_id),)
                ).fetchone()
                if existing is None:
                    raise RuntimeError("passive asset insert conflicted without a matching asset")
                existing_asset = Asset.model_validate(json.loads(existing["payload"]))
                conn.execute(
                    "INSERT OR IGNORE INTO asset_ip_addresses(ip_address, asset_id) VALUES (?, ?)",
                    (normalized_ip, str(existing_asset.asset_id)),
                )
                return existing_asset, False

            updates = {}
            protocols = list(dict.fromkeys([*current.protocols, protocol.value]))
            tags = list(dict.fromkeys([*current.tags, "passive-discovery"]))
            if protocols != current.protocols:
                updates["protocols"] = protocols
            if current.network_segment is None and segment is not None:
                updates["network_segment"] = segment
            if current.zone is None and zone is not None:
                updates["zone"] = zone
            if tags != current.tags:
                updates["tags"] = tags
            if not updates:
                return current, False
            revised = current.model_copy(update={
                **updates, "updated_at": now, "version": current.version + 1,
            })
            conn.execute(
                """UPDATE assets SET version=?, updated_at=?, payload=?
                   WHERE asset_id=? AND version=?""",
                (revised.version, now.isoformat(),
                 json.dumps(revised.model_dump(mode="json"), separators=(",", ":"), sort_keys=True),
                 str(current.asset_id), current.version),
            )
            self._insert_audit(conn, AuditRecord(
                actor=sensor_id, action="asset.passive_metadata_enriched",
                entity_type="asset", entity_id=str(current.asset_id),
                details={"ip": normalized_ip, "protocol": protocol.value,
                         "version": str(revised.version)},
            ))
            return revised, False

    def get_events_by_ids(self, event_ids: list[UUID]) -> list[SecurityEvent]:
        """Fetch a bounded set of evidence events by their exact identifiers."""
        unique_ids = list(dict.fromkeys(str(item) for item in event_ids))
        if not unique_ids:
            return []
        if len(unique_ids) > 1000:
            raise ValueError("at most 1000 event IDs may be requested")
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT payload FROM events WHERE event_id IN (SELECT value FROM json_each(?))",
                (json.dumps(unique_ids),),
            ).fetchall()
        events = [SecurityEvent.model_validate(json.loads(row["payload"])) for row in rows]
        return sorted(events, key=lambda item: (item.observed_at, str(item.event_id)))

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
            inserted = cursor.rowcount == 1
            if inserted:
                conn.executemany(
                    "INSERT OR IGNORE INTO asset_ip_addresses(ip_address, asset_id) VALUES (?, ?)",
                    [(address, str(asset.asset_id)) for address in asset.ip_addresses],
                )
            return inserted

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
            conn.execute(
                "DELETE FROM asset_ip_addresses WHERE asset_id = ?", (str(asset_id),)
            )
            conn.executemany(
                "INSERT OR IGNORE INTO asset_ip_addresses(ip_address, asset_id) VALUES (?, ?)",
                [(address, str(asset_id)) for address in revised.ip_addresses],
            )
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
