"""Normalize bounded Windows/Linux host-agent payloads into security events."""
import json
from datetime import UTC, datetime
from typing import Literal
from uuid import NAMESPACE_URL, UUID, uuid5

from pydantic import BaseModel, ConfigDict, Field, field_validator

from minisoc.collectors import CollectorIdentity
from minisoc.models import SecurityEvent, Severity


class HostTelemetryPayload(BaseModel):
    """Normalized event envelope from an upstream Windows or Linux agent/forwarder."""

    model_config = ConfigDict(extra="forbid")

    platform: Literal["windows", "linux"]
    host: str = Field(min_length=1, max_length=255)
    event_code: str = Field(min_length=1, max_length=64)
    event_type: str | None = Field(default=None, max_length=128)
    observed_at: datetime | None = None
    event_id: UUID | None = None
    severity: Severity = Severity.INFO
    message: str = Field(default="", max_length=16_384)
    asset_id: str | None = Field(default=None, max_length=256)
    user_identity: str | None = Field(default=None, max_length=256)
    raw: dict = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list, max_length=64)

    @field_validator("host", "event_code")
    @classmethod
    def normalize_identity(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("host and event_code must not be blank")
        return value

    @field_validator("user_identity")
    @classmethod
    def normalize_user_identity(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip()
        if not normalized:
            raise ValueError("user_identity must not be blank")
        return normalized

    @field_validator("message")
    @classmethod
    def reject_nul_message(cls, value: str) -> str:
        if "\x00" in value:
            raise ValueError("host telemetry message contains a NUL byte")
        return value

    @field_validator("observed_at")
    @classmethod
    def require_timezone(cls, value: datetime | None) -> datetime | None:
        if value is not None and (value.tzinfo is None or value.utcoffset() is None):
            raise ValueError("observed_at must include a timezone")
        return value


class HostTelemetryAdapter:
    """Map a small, explicit Windows/Linux event-code set without executing event content."""

    _WINDOWS_EVENT_TYPES = {
        "4624": "authentication.succeeded",
        "4625": "authentication.failed",
        "1102": "audit.log_cleared",
        "4720": "identity.user_created",
    }
    _LINUX_EVENT_TYPES = {
        "auth.failure": "authentication.failed",
        "auth.success": "authentication.succeeded",
        "process.start": "process.started",
        "sudo.failure": "privilege_escalation.failed",
    }

    def __init__(self, identity: CollectorIdentity) -> None:
        self.identity = identity

    def normalize(self, payload: HostTelemetryPayload) -> SecurityEvent:
        received_at = datetime.now(UTC)
        observed_at = payload.observed_at or received_at
        mapping = (
            self._WINDOWS_EVENT_TYPES
            if payload.platform == "windows"
            else self._LINUX_EVENT_TYPES
        )
        event_type = payload.event_type or mapping.get(payload.event_code, "host.event")
        if (
            payload.platform == "linux"
            and event_type == "host.event"
            and "failed password" in payload.message.casefold()
        ):
            event_type = "authentication.failed"
        severity = payload.severity
        if severity == Severity.INFO and event_type in {
            "authentication.failed", "audit.log_cleared", "privilege_escalation.failed"
        }:
            severity = Severity.HIGH
        raw = {
            **payload.raw,
            "platform": payload.platform,
            "event_code": payload.event_code,
        }
        event_id = payload.event_id or uuid5(
            NAMESPACE_URL,
            json.dumps(
                {
                    "source": self.identity.source_id,
                    "platform": payload.platform,
                    "host": payload.host,
                    "event_code": payload.event_code,
                    "event_type": event_type,
                    "user_identity": payload.user_identity,
                    "observed_at": (
                        payload.observed_at.isoformat() if payload.observed_at else None
                    ),
                    "message": payload.message,
                    "raw": raw,
                },
                sort_keys=True,
                separators=(",", ":"),
                default=str,
            ),
        )
        return SecurityEvent(
            event_id=event_id,
            observed_at=observed_at,
            received_at=received_at,
            source=self.identity.source_id,
            source_type=payload.platform,
            event_type=event_type,
            severity=severity,
            asset_id=payload.asset_id,
            host=payload.host,
            user_identity=payload.user_identity,
            message=payload.message,
            raw=raw,
            tags=list(dict.fromkeys([payload.platform, *payload.tags])),
        )
