from __future__ import annotations

import sqlite3

from minisoc.preflight import run_preflight
from minisoc.store import EventStore


def by_name(checks):
    return {check.name: check for check in checks}


def test_preflight_checks_new_database_without_creating_it(tmp_path, monkeypatch):
    database = tmp_path / "new" / "minisoc.db"
    monkeypatch.setenv("MINISOC_API_TOKENS", "p" * 40 + "=admin:preflight-admin")
    monkeypatch.delenv("MINISOC_RATE_LIMIT_PER_MINUTE", raising=False)
    monkeypatch.delenv("MINISOC_RATE_LIMIT_BURST", raising=False)

    checks = by_name(run_preflight(database))
    assert checks["Python"].level == "PASS"
    assert checks["Database"].level == "INFO"
    assert checks["API authentication"].level == "PASS"
    assert checks["In-process rate limit"].level == "WARN"
    assert checks["Host platform"].level == "INFO"
    assert checks["Native OT sensor tools"].level == "INFO"
    assert not database.exists()


def test_preflight_verifies_existing_sqlite_and_audit_chain(tmp_path, monkeypatch):
    database = tmp_path / "minisoc.db"
    store = EventStore(database)
    store.record_audit("admin-1", "preflight.test", "test", "valid", {})
    monkeypatch.setenv("MINISOC_API_TOKENS", "p" * 40 + "=admin:preflight-admin")
    monkeypatch.setenv("MINISOC_RATE_LIMIT_PER_MINUTE", "120")
    monkeypatch.setenv("MINISOC_RATE_LIMIT_BURST", "15")

    checks = by_name(run_preflight(database))
    assert checks["SQLite integrity"].level == "PASS"
    assert checks["Audit chain"].level == "PASS"
    assert checks["API authentication"].level == "PASS"
    assert checks["In-process rate limit"].level == "PASS"


def test_preflight_detects_tampered_audit_chain(tmp_path, monkeypatch):
    database = tmp_path / "tampered.db"
    store = EventStore(database)
    store.record_audit("admin-1", "preflight.test", "test", "tamper", {})
    with sqlite3.connect(database) as connection:
        connection.execute(
            "UPDATE audit_log SET payload=? WHERE action=?",
            ('{"tampered":true}', "preflight.test"),
        )
    monkeypatch.setenv("MINISOC_API_TOKENS", "p" * 40 + "=admin:preflight-admin")

    checks = by_name(run_preflight(database))
    assert checks["SQLite integrity"].level == "PASS"
    assert checks["Audit chain"].level == "ERROR"


def test_preflight_reports_missing_credentials_and_invalid_rate_configuration(
    tmp_path, monkeypatch
):
    monkeypatch.delenv("MINISOC_API_TOKENS", raising=False)
    monkeypatch.setenv("MINISOC_RATE_LIMIT_PER_MINUTE", "-1")
    checks = by_name(run_preflight(tmp_path / "missing.db"))
    assert checks["API authentication"].level == "ERROR"
    assert checks["In-process rate limit"].level == "ERROR"
