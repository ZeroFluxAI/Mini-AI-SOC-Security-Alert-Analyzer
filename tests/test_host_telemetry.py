from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

from minisoc.api import create_app
from minisoc.host_telemetry import HostTelemetryAdapter, HostTelemetryPayload
from minisoc.store import EventStore
from minisoc.collectors import CollectorIdentity


def test_windows_failed_logon_is_normalized_with_source_identity():
    payload = HostTelemetryPayload(
        platform="windows",
        host="win-workstation-01",
        event_code="4625",
        message="An account failed to log on.",
        raw={"provider": "Microsoft-Windows-Security-Auditing"},
    )
    event = HostTelemetryAdapter(
        CollectorIdentity(source_id="windows-agent-01")
    ).normalize(payload)
    assert event.source == "windows-agent-01"
    assert event.source_type == "windows"
    assert event.event_type == "authentication.failed"
    assert event.severity.value == "high"
    assert event.raw["event_code"] == "4625"


def test_linux_auth_failure_and_custom_event_type():
    payload = HostTelemetryPayload(
        platform="linux",
        host="linux-node-01",
        event_code="auth.failure",
        message="Failed password for root",
        observed_at=datetime(2026, 12, 22, tzinfo=UTC),
    )
    event = HostTelemetryAdapter(CollectorIdentity(source_id="linux-agent-01")).normalize(payload)
    assert event.event_type == "authentication.failed"
    assert event.observed_at == payload.observed_at

    custom = payload.model_copy(update={"event_type": "custom.audit"})
    assert HostTelemetryAdapter(
        CollectorIdentity(source_id="linux-agent-01")
    ).normalize(custom).event_type == "custom.audit"


def test_host_payload_rejects_naive_timestamps_and_unknown_platform():
    with pytest.raises(ValueError, match="timezone"):
        HostTelemetryPayload(
            platform="linux", host="node", event_code="auth.failure",
            observed_at=datetime(2026, 12, 22),
        )
    with pytest.raises(ValueError):
        HostTelemetryPayload(platform="macos", host="node", event_code="x")


def test_authenticated_host_ingestion_uses_key_subject_and_persists_event():
    collector_key = "h" * 32
    viewer_key = "v" * 32
    store = EventStore(":memory:")
    with TestClient(create_app(
        store, {
            collector_key: "collector:win-agent-01",
            viewer_key: "viewer:security-reader",
        }
    )) as client:
        response = client.post(
            "/api/v1/collectors/host",
            headers={"X-SOC-Token": collector_key},
            json={
                "platform": "windows",
                "host": "win-01",
                "event_code": "4625",
                "message": "An account failed to log on.",
            },
        )
        assert response.status_code == 202
        replay = client.post(
            "/api/v1/collectors/host",
            headers={"X-SOC-Token": collector_key},
            json={
                "platform": "windows",
                "host": "win-01",
                "event_code": "4625",
                "message": "An account failed to log on.",
            },
        )
        assert replay.status_code == 202
        assert replay.json()["inserted"] is False
        events = client.get(
            "/api/v1/events", headers={"X-SOC-Token": viewer_key}
        ).json()
        assert events[0]["source"] == "win-agent-01"
        assert events[0]["event_type"] == "authentication.failed"


def test_host_payload_rejects_nul_message():
    with pytest.raises(ValueError, match="NUL"):
        HostTelemetryPayload(
            platform="linux", host="node", event_code="auth.failure",
            message="bad\x00message",
        )


def test_host_event_id_is_stable_for_replayed_source_records():
    identity = CollectorIdentity(source_id="windows-agent-01")
    payload = HostTelemetryPayload(
        platform="windows",
        host="win-01",
        event_code="4625",
        observed_at=datetime(2026, 12, 22, tzinfo=UTC),
        message="An account failed to log on.",
        raw={"record_id": 9001},
    )
    adapter = HostTelemetryAdapter(identity)
    first = adapter.normalize(payload)
    replay = adapter.normalize(payload)
    different_record = adapter.normalize(
        payload.model_copy(update={"raw": {"record_id": 9002}})
    )
    assert first.event_id == replay.event_id
    assert first.event_id != different_record.event_id



def test_host_adapter_preserves_normalized_authentication_account_identity():
    payload = HostTelemetryPayload(
        platform="windows",
        host="win-workstation-01",
        event_code="4625",
        message="An account failed to log on.",
        user_identity="CONTOSO\\alice",
    )
    event = HostTelemetryAdapter(
        CollectorIdentity(source_id="windows-agent-01")
    ).normalize(payload)
    assert event.user_identity == "CONTOSO\\alice"


def test_host_adapter_rejects_blank_normalized_account_identity():
    with pytest.raises(ValueError, match="user_identity"):
        HostTelemetryPayload(
            platform="linux",
            host="linux-01",
            event_code="auth.failure",
            user_identity=" ",
        )
