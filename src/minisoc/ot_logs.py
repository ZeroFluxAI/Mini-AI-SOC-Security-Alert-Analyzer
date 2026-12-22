"""Validated OT device log events and conservative analyst-review detections."""
import re
from datetime import UTC, datetime
from enum import StrEnum
from uuid import NAMESPACE_URL, UUID, uuid5

from pydantic import BaseModel, ConfigDict, Field, field_validator

from minisoc.detection import Alert
from minisoc.models import SecurityEvent, Severity


class OTDeviceRole(StrEnum):
    PLC = "plc"
    SCADA = "scada"
    ENGINEERING_WORKSTATION = "engineering-workstation"


class OTDeviceLog(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: UUID
    observed_at: datetime
    host: str = Field(min_length=1, max_length=255)
    device_role: OTDeviceRole
    event_code: str = Field(min_length=1, max_length=64)
    severity: Severity = Severity.INFO
    message: str = Field(min_length=1, max_length=16_384)
    asset_id: str | None = Field(default=None, max_length=256)

    @field_validator("observed_at")
    @classmethod
    def require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("observed_at must include a timezone")
        return value

    @field_validator("host", "event_code")
    @classmethod
    def normalize_identity(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("value must not be blank")
        return normalized.casefold() if value == value.strip() else normalized.casefold()

    @field_validator("event_code")
    @classmethod
    def validate_event_code(cls, value: str) -> str:
        if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,63}", value):
            raise ValueError("event_code must use lowercase letters, digits, dot, underscore or hyphen")
        return value

    @field_validator("message")
    @classmethod
    def reject_nul_message(cls, value: str) -> str:
        if "\x00" in value:
            raise ValueError("OT log message contains a NUL byte")
        return value


class OTDeviceLogBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    observations: list[OTDeviceLog] = Field(min_length=1, max_length=250)


class OTDeviceLogRecord(BaseModel):
    observation: OTDeviceLog
    sensor_id: str = Field(min_length=1, max_length=128)
    received_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class OTLogIngestResult(BaseModel):
    accepted: int
    duplicates: int
    alerts_created: int


def to_ot_log_event(record: OTDeviceLogRecord) -> SecurityEvent:
    item = record.observation
    return SecurityEvent(
        event_id=item.event_id,
        observed_at=item.observed_at,
        received_at=record.received_at,
        source=record.sensor_id,
        source_type="ot-device-log",
        event_type=f"ot.{item.device_role.value}.event",
        severity=item.severity,
        asset_id=item.asset_id,
        host=item.host,
        message=item.message,
        raw={
            "device_role": item.device_role.value,
            "event_code": item.event_code,
        },
        tags=["ot", item.device_role.value, "device-log", item.event_code],
    )


_REVIEW_CODES = {
    "program_download", "logic_change", "firmware_update", "mode_change",
    "safety_trip", "controller_fault", "unexpected_stop",
    "remote_engineering_session", "operator_command",
}


def detect_ot_device_log_alert(
    record: OTDeviceLogRecord, event: SecurityEvent
) -> Alert | None:
    item = record.observation
    if item.event_code not in _REVIEW_CODES:
        return None
    severity = (
        Severity.HIGH
        if item.event_code in {"safety_trip", "controller_fault", "unexpected_stop"}
        else Severity.MEDIUM
    )
    alert_id = uuid5(NAMESPACE_URL, f"minisoc-ot-device-log:{item.event_id}:{item.event_code}")
    return Alert(
        alert_id=alert_id,
        rule_id="MINISOC-OT-LOG-001",
        title=f"OT {item.device_role.value} event requires review",
        severity=severity,
        description=(
            f"Sensor {record.sensor_id} reported {item.event_code} on {item.host}. "
            "Validate the event against approved engineering activity and site procedures; "
            "this alert does not trigger any device or network action."
        ),
        event_ids=[event.event_id],
        asset_id=item.asset_id,
        host=item.host,
    )
