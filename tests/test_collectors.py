from datetime import UTC, datetime

import pytest

from minisoc.collectors import CollectorIdentity, SyslogAdapter


def test_rfc5424_failed_authentication_normalizes_to_event():
    adapter = SyslogAdapter(CollectorIdentity(source_id="gateway-01"))
    event = adapter.parse(
        '<34>1 2026-12-22T08:30:00Z linux-01 sshd 123 ID47 - Failed password for invalid user',
    )
    assert event.source == "gateway-01"
    assert event.host == "linux-01"
    assert event.event_type == "authentication.failed"
    assert event.severity.value == "critical"
    assert event.observed_at == datetime(2026, 12, 22, 8, 30, tzinfo=UTC)


def test_rfc3164_message_is_marked_with_ambiguous_timestamp():
    adapter = SyslogAdapter(CollectorIdentity(source_id="collector-a"))
    event = adapter.parse("<34>Dec 22 08:30:00 linux-02 sshd: Failed password for root")
    assert event.host == "linux-02"
    assert event.event_type == "authentication.failed"
    assert "timestamp_year_timezone_unknown" in event.tags
    assert event.raw["format"] == "rfc3164"


def test_syslog_rejects_invalid_priority():
    adapter = SyslogAdapter(CollectorIdentity(source_id="collector-a"))
    with pytest.raises(ValueError, match="priority"):
        adapter.parse("<192>1 2026-12-22T08:30:00Z host app - - - message")


def test_syslog_rejects_oversized_and_nul_messages():
    adapter = SyslogAdapter(CollectorIdentity(source_id="collector-a"))
    with pytest.raises(ValueError, match="exceeds"):
        adapter.parse("x" * 16_385)
    with pytest.raises(ValueError, match="NUL"):
        adapter.parse("message\x00bad")


def test_syslog_enforces_collector_host_allowlist():
    adapter = SyslogAdapter(
        CollectorIdentity(source_id="collector-a", allowed_hosts=["approved-host"])
    )
    with pytest.raises(ValueError, match="not allowed"):
        adapter.parse("<34>1 2026-12-22T08:30:00Z unknown-host sshd - - - Failed password")


def test_authenticated_collector_syslog_api_persists_source_identity():
    from fastapi.testclient import TestClient

    from minisoc.api import create_app
    from minisoc.store import EventStore

    key = "g" * 32
    viewer = "v" * 32
    with TestClient(create_app(
        EventStore(":memory:"), {
            key: "collector:edge-gateway-01", viewer: "viewer",
        }
    )) as client:
        response = client.post(
            "/api/v1/collectors/syslog",
            json={"message": (
                "<34>1 2026-12-22T08:30:00Z linux-03 sshd 22 ID47 - Failed password"
            )},
            headers={"X-SOC-Token": key},
        )
        assert response.status_code == 202
        events = client.get("/api/v1/events", headers={"X-SOC-Token": viewer})
        assert events.status_code == 200
        assert events.json()[0]["source"] == "edge-gateway-01"
        assert events.json()[0]["event_type"] == "authentication.failed"


def test_collector_key_cannot_access_admin_audit():
    from fastapi.testclient import TestClient

    from minisoc.api import create_app
    from minisoc.store import EventStore

    key = "g" * 32
    with TestClient(create_app(
        EventStore(":memory:"), {key: "collector:edge-gateway-01"}
    )) as client:
        assert client.get(
            "/api/v1/audit", headers={"X-SOC-Token": key}
        ).status_code == 403


def test_collector_health_endpoint_exposes_status_without_credentials():
    from fastapi.testclient import TestClient

    from minisoc.api import create_app
    from minisoc.store import EventStore

    admin = "a" * 32
    viewer = "v" * 32
    store = EventStore(":memory:")
    with TestClient(create_app(
        store, {admin: "admin:collector-admin", viewer: "viewer:collector-viewer"}
    )) as client:
        enrollment = client.post(
            "/api/v1/collectors",
            headers={"X-SOC-Token": admin},
            json={"name": "OT passive sensor", "site": "Plant-A"},
        )
        assert enrollment.status_code == 201
        collector_token = enrollment.json()["token"]

        health = client.get("/api/v1/collectors/health", headers={"X-SOC-Token": viewer})
        assert health.status_code == 200
        assert health.json()[0]["name"] == "OT passive sensor"
        assert health.json()[0]["has_heartbeat"] is False
        assert "token" not in health.json()[0]
        assert client.get(
            "/api/v1/collectors", headers={"X-SOC-Token": viewer}
        ).status_code == 403

        heartbeat = client.post(
            "/api/v1/collectors/heartbeat",
            headers={"X-SOC-Token": collector_token},
        )
        assert heartbeat.status_code == 200
        updated = client.get(
            "/api/v1/collectors/health", headers={"X-SOC-Token": viewer}
        )
        assert updated.json()[0]["has_heartbeat"] is True
        assert updated.json()[0]["last_seen_at"] is not None
    store.close()


def test_syslog_normalizes_failed_and_successful_account_identities():
    adapter = SyslogAdapter(CollectorIdentity(source_id="gateway-identity"))

    failed = adapter.parse(
        "<34>1 2026-12-22T08:30:00Z linux-01 sshd 123 ID47 - "
        "Failed password for invalid user alice from 192.0.2.10 port 22"
    )
    assert failed.event_type == "authentication.failed"
    assert failed.user_identity == "alice"

    succeeded = adapter.parse(
        "<34>1 2026-12-22T08:31:00Z linux-01 sshd 124 ID48 - "
        "Accepted publickey for bob from 192.0.2.11 port 22"
    )
    assert succeeded.event_type == "authentication.succeeded"
    assert succeeded.user_identity == "bob"


def test_syslog_normalizes_pam_account_and_does_not_infer_unknown_identity():
    adapter = SyslogAdapter(CollectorIdentity(source_id="gateway-pam"))

    pam = adapter.parse(
        "<34>1 2026-12-22T08:30:00Z linux-02 sshd 12 ID49 - "
        "pam_unix(sshd:auth): authentication failure; user=carol"
    )
    assert pam.event_type == "authentication.failed"
    assert pam.user_identity == "carol"

    unknown = adapter.parse(
        "<34>1 2026-12-22T08:31:00Z linux-02 sshd 13 ID50 - "
        "authentication failure; invalid credentials"
    )
    assert unknown.event_type == "authentication.failed"
    assert unknown.user_identity is None
