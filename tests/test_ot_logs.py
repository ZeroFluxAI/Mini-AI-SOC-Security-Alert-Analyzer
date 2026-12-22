from datetime import UTC, datetime
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from minisoc.api import create_app
from minisoc.ot_logs import OTDeviceLog, OTDeviceLogRecord, detect_ot_device_log_alert, to_ot_log_event
from minisoc.store import EventStore


ADMIN = "a" * 32
VIEWER = "v" * 32
COLLECTOR = "c" * 32
TOKENS = {
    ADMIN: "admin:ot-admin",
    VIEWER: "viewer:ot-viewer",
    COLLECTOR: "collector:ot-telemetry-01",
}
HEADERS = {
    "admin": {"X-SOC-Token": ADMIN},
    "viewer": {"X-SOC-Token": VIEWER},
    "collector": {"X-SOC-Token": COLLECTOR},
}


def log_payload(**overrides):
    value = {
        "event_id": str(uuid4()),
        "observed_at": datetime(2026, 12, 22, 9, 30, tzinfo=UTC).isoformat(),
        "host": "PLC-CELL-01",
        "device_role": "plc",
        "event_code": "program_download",
        "severity": "medium",
        "message": "Controller logic download completed",
        "asset_id": "plc-asset-001",
    }
    value.update(overrides)
    return value


def test_ot_device_log_normalization_and_review_alert():
    observation = OTDeviceLog.model_validate(log_payload())
    record = OTDeviceLogRecord(observation=observation, sensor_id="ot-logger-01")
    event = to_ot_log_event(record)
    alert = detect_ot_device_log_alert(record, event)

    assert event.source == "ot-logger-01"
    assert event.event_type == "ot.plc.event"
    assert event.raw["device_role"] == "plc"
    assert alert is not None
    assert alert.rule_id == "MINISOC-OT-LOG-001"
    assert alert.severity.value == "medium"
    assert alert.event_ids == [observation.event_id]


def test_controller_fault_raises_review_severity_but_normal_heartbeat_does_not():
    fault = OTDeviceLog.model_validate(log_payload(event_code="controller_fault"))
    fault_record = OTDeviceLogRecord(observation=fault, sensor_id="sensor")
    assert detect_ot_device_log_alert(
        fault_record, to_ot_log_event(fault_record)
    ).severity.value == "high"

    heartbeat = OTDeviceLog.model_validate(log_payload(event_code="heartbeat"))
    heartbeat_record = OTDeviceLogRecord(observation=heartbeat, sensor_id="sensor")
    assert detect_ot_device_log_alert(
        heartbeat_record, to_ot_log_event(heartbeat_record)
    ) is None


def test_ot_device_log_schema_rejects_untrusted_extra_and_nul_data():
    with pytest.raises(ValidationError):
        OTDeviceLog.model_validate(log_payload(packet_payload="not accepted"))
    with pytest.raises(ValidationError):
        OTDeviceLog.model_validate(log_payload(message="bad\x00log"))
    with pytest.raises(ValidationError):
        OTDeviceLog.model_validate(log_payload(observed_at="2026-12-22T09:30:00"))


def test_ot_device_log_api_is_collector_only_idempotent_and_audited():
    store = EventStore(":memory:")
    payload = log_payload()
    with TestClient(create_app(store, TOKENS)) as client:
        assert client.post(
            "/api/v1/ot/logs", json={"observations": [payload]},
            headers=HEADERS["viewer"],
        ).status_code == 403

        response = client.post(
            "/api/v1/ot/logs", json={"observations": [payload]},
            headers=HEADERS["collector"],
        )
        assert response.status_code == 202
        assert response.json() == {"accepted": 1, "duplicates": 0, "alerts_created": 1}

        replay = client.post(
            "/api/v1/ot/logs", json={"observations": [payload]},
            headers=HEADERS["collector"],
        )
        assert replay.status_code == 202
        assert replay.json() == {"accepted": 0, "duplicates": 1, "alerts_created": 0}

        logs = client.get("/api/v1/ot/logs", headers=HEADERS["viewer"])
        assert logs.status_code == 200
        assert len(logs.json()) == 1
        assert logs.json()[0]["event_type"] == "ot.plc.event"
        assert logs.json()[0]["source"] == "ot-telemetry-01"

        # Generic event ingestion cannot masquerade as a validated OT device log.
        from minisoc.models import SecurityEvent
        spoof = SecurityEvent(
            source="ot-telemetry-01", source_type="generic",
            event_type="ot.plc.event", host="plc-cell-01", message="generic event",
        )
        assert client.post(
            "/api/v1/events", json=spoof.model_dump(mode="json"),
            headers=HEADERS["collector"],
        ).status_code == 202
        assert len(client.get(
            "/api/v1/ot/logs", headers=HEADERS["viewer"]
        ).json()) == 1

        alerts = client.get("/api/v1/alerts", headers=HEADERS["viewer"]).json()
        assert len([item for item in alerts if item["alert"]["rule_id"] == "MINISOC-OT-LOG-001"]) == 1

        audit = client.get("/api/v1/audit", headers=HEADERS["admin"]).json()
        assert any(item["action"] == "ot.device_log_ingested" for item in audit)
        assert "minisoc_ot_device_logs_total 1" in client.get(
            "/metrics", headers=HEADERS["admin"]
        ).text


def test_ot_device_log_roles_and_batch_bounds():
    store = EventStore(":memory:")
    with TestClient(create_app(store, TOKENS)) as client:
        assert client.get("/api/v1/ot/logs", headers=HEADERS["collector"]).status_code == 403
        assert client.post(
            "/api/v1/ot/logs",
            json={"observations": [log_payload() for _ in range(251)]},
            headers=HEADERS["collector"],
        ).status_code == 422
