"""Read-only deployment preflight for a local single-node Mini SOC instance."""
from __future__ import annotations

import hashlib
import hmac
import os
import sqlite3
import sys
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class PreflightCheck:
    level: str
    name: str
    detail: str


def _audit_chain_valid(connection: sqlite3.Connection) -> tuple[bool, int, str]:
    rows = connection.execute(
        "SELECT payload, previous_hash, record_hash FROM audit_log ORDER BY rowid"
    ).fetchall()
    previous_hash = ""
    for row in rows:
        expected = hashlib.sha256(
            (previous_hash + row[0]).encode("utf-8")
        ).hexdigest()
        if row[1] != previous_hash or not hmac.compare_digest(row[2], expected):
            return False, len(rows), row[2]
        previous_hash = row[2]
    return True, len(rows), previous_hash


def run_preflight(database_path: str | Path | None = None) -> list[PreflightCheck]:
    """Run local checks without creating or modifying the database."""
    checks: list[PreflightCheck] = []
    if sys.version_info < (3, 11):
        checks.append(PreflightCheck("ERROR", "Python", "Python 3.11 or later is required"))
    else:
        checks.append(PreflightCheck(
            "PASS", "Python", f"{sys.version_info.major}.{sys.version_info.minor} supported"
        ))

    path = Path(
        database_path
        if database_path is not None
        else os.getenv("MINISOC_DB_PATH", "data/minisoc.db")
    ).expanduser()
    parent = path.parent if str(path.parent) else Path(".")
    if parent.exists():
        if os.access(parent, os.W_OK):
            checks.append(PreflightCheck("PASS", "Database directory", "parent is writable"))
        else:
            checks.append(PreflightCheck("ERROR", "Database directory", "parent is not writable"))
    else:
        checks.append(PreflightCheck(
            "INFO", "Database directory", "parent will be created by the service at startup"
        ))

    database_exists = path.is_file()
    active_collectors = False
    if not database_exists:
        checks.append(PreflightCheck(
            "INFO", "Database", f"{path} does not exist yet; a new database will be initialized"
        ))
    else:
        try:
            uri = f"{path.resolve().as_uri()}?mode=ro"
            with sqlite3.connect(uri, uri=True) as connection:
                integrity = connection.execute("PRAGMA integrity_check").fetchone()
                if not integrity or integrity[0] != "ok":
                    checks.append(PreflightCheck(
                        "ERROR", "SQLite integrity", str(integrity[0] if integrity else "no result")
                    ))
                else:
                    checks.append(PreflightCheck("PASS", "SQLite integrity", "integrity_check = ok"))
                tables = {
                    row[0] for row in connection.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    ).fetchall()
                }
                if "audit_log" in tables:
                    valid, entries, latest_hash = _audit_chain_valid(connection)
                    if valid:
                        checks.append(PreflightCheck(
                            "PASS", "Audit chain",
                            f"{entries} entries verified; latest hash {latest_hash or '(empty)'}",
                        ))
                    else:
                        checks.append(PreflightCheck(
                            "ERROR", "Audit chain",
                            f"verification failed after {entries} rows",
                        ))
                else:
                    checks.append(PreflightCheck(
                        "WARN", "Audit chain", "audit_log table is absent; initialize/upgrade schema"
                    ))
                if "collectors" in tables:
                    active_collectors = connection.execute(
                        "SELECT 1 FROM collectors WHERE status='active' LIMIT 1"
                    ).fetchone() is not None
        except (OSError, sqlite3.Error, ValueError) as exc:
            checks.append(PreflightCheck("ERROR", "Database read", str(exc)))

        if os.name == "posix":
            try:
                mode = path.stat().st_mode & 0o777
                if mode & 0o077:
                    checks.append(PreflightCheck(
                        "WARN", "Database permissions",
                        f"mode {mode:04o} grants group/other access; restrict to owner where appropriate",
                    ))
                else:
                    checks.append(PreflightCheck(
                        "PASS", "Database permissions", f"mode {mode:04o} is owner-only"
                    ))
            except OSError as exc:
                checks.append(PreflightCheck("WARN", "Database permissions", str(exc)))

    try:
        from minisoc.auth import ApiKeyAuthenticator

        authenticator = ApiKeyAuthenticator()
        if authenticator.configured or active_collectors:
            checks.append(PreflightCheck(
                "PASS", "API authentication", "static API keys or active managed collectors configured"
            ))
        else:
            checks.append(PreflightCheck(
                "ERROR", "API authentication",
                "no static API keys or active managed collectors configured",
            ))
    except (ValueError, TypeError) as exc:
        checks.append(PreflightCheck("ERROR", "API authentication", str(exc)))

    try:
        rate = int(os.getenv("MINISOC_RATE_LIMIT_PER_MINUTE", "0"))
        burst_default = min(20, rate) if rate > 0 else 20
        burst = int(os.getenv("MINISOC_RATE_LIMIT_BURST", str(burst_default)))
        if rate < 0 or burst < 1:
            raise ValueError("rate must be non-negative and burst must be at least 1")
        if rate == 0:
            checks.append(PreflightCheck(
                "WARN", "In-process rate limit",
                "disabled; remote deployments must enforce limits at a trusted proxy/API gateway",
            ))
        else:
            checks.append(PreflightCheck(
                "PASS", "In-process rate limit", f"{rate} requests/minute; burst {burst}"
            ))
    except ValueError as exc:
        checks.append(PreflightCheck("ERROR", "In-process rate limit", str(exc)))

    # Host integration is informational and read-only: never install packages or
    # launch network sensors as part of a deployment preflight.
    try:
        from minisoc.platform_tools import detect_platform, discover_tools

        detected = detect_platform()
        checks.append(PreflightCheck(
            "INFO", "Host platform",
            f"{detected.distro_name}; family={detected.family}; "
            f"package manager={detected.package_manager or 'unknown'}",
        ))
        if detected.system == "Linux":
            native_sensors = discover_tools(
                detected, tool_names=("zeek", "suricata"), query_packages=False
            )
            available = [
                f"{item.name}={item.path}" for item in native_sensors if item.available
            ]
            missing = [
                item.name for item in native_sensors if not item.available
            ]
            detail = "; ".join(available) if available else "no sensor binaries found on PATH"
            if missing:
                detail += f"; missing: {', '.join(missing)}"
            checks.append(PreflightCheck("INFO", "Native OT sensor tools", detail))
        else:
            checks.append(PreflightCheck(
                "INFO", "Native OT sensor tools",
                "host is not Linux; Zeek/Suricata host discovery was skipped",
            ))
    except (ImportError, OSError, ValueError, RuntimeError) as exc:
        checks.append(PreflightCheck(
            "WARN", "Native OT sensor discovery", f"read-only discovery unavailable: {exc}"
        ))

    return checks


def main() -> int:
    checks = run_preflight()
    for check in checks:
        print(f"[{check.level}] {check.name}: {check.detail}")
    errors = sum(check.level == "ERROR" for check in checks)
    warnings = sum(check.level == "WARN" for check in checks)
    print(f"Preflight summary: {errors} error(s), {warnings} warning(s).")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
