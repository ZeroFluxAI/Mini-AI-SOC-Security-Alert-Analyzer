"""Validated event contracts for the Mini SOC ingestion boundary."""
import json
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator


MAX_RAW_EVENT_BYTES = 65_536


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class SecurityEvent(BaseModel):
    """Canonical event; raw source payload is retained for evidence and reprocessing."""

    model_config = ConfigDict(extra="forbid")

    event_id: UUID = Field(default_factory=uuid4)
    observed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    received_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    source: str = Field(min_length=1, max_length=128)
    source_type: str = Field(min_length=1, max_length=64)
    event_type: str = Field(min_length=1, max_length=128)
    severity: Severity = Severity.INFO
    asset_id: str | None = Field(default=None, max_length=256)
    host: str | None = Field(default=None, max_length=255)
    user_identity: str | None = Field(default=None, max_length=256)
    message: str = Field(default="", max_length=16_384)
    raw: dict[str, Any] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list, max_length=64)

    @field_validator("observed_at", "received_at")
    @classmethod
    def require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamps must include a timezone")
        return value

    @field_validator("source", "source_type", "event_type")
    @classmethod
    def reject_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("value must not be blank")
        return value.strip()

    @field_validator("asset_id", "host", "user_identity")
    @classmethod
    def normalize_optional_identity(cls, value: str | None) -> str | None:
        if value is not None and not value.strip():
            raise ValueError("identity fields must not be blank")
        return value.strip() if value is not None else None

    @field_validator("tags")
    @classmethod
    def validate_tags(cls, values: list[str]) -> list[str]:
        normalized = [value.strip() for value in values]
        if any(not value or len(value) > 128 for value in normalized):
            raise ValueError("tags must be non-blank and at most 128 characters")
        return normalized

    @field_validator("message")
    @classmethod
    def reject_nul_message(cls, value: str) -> str:
        if "\x00" in value:
            raise ValueError("event message contains a NUL byte")
        return value

    @field_validator("raw")
    @classmethod
    def bound_raw_payload(cls, value: dict[str, Any]) -> dict[str, Any]:
        try:
            encoded = json.dumps(
                value, ensure_ascii=False, separators=(",", ":"), allow_nan=False
            ).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise ValueError("raw payload must be JSON serializable") from exc
        if len(encoded) > MAX_RAW_EVENT_BYTES:
            raise ValueError(f"raw payload exceeds {MAX_RAW_EVENT_BYTES} bytes")
        return value


class SecurityEventSummary(BaseModel):
    """Viewer-safe event metadata without raw payload, host or message content."""

    model_config = ConfigDict(extra="forbid")

    event_id: UUID
    observed_at: datetime
    received_at: datetime
    source: str
    source_type: str
    event_type: str
    severity: Severity
    tags: list[str]

    @classmethod
    def from_event(cls, event: SecurityEvent) -> "SecurityEventSummary":
        return cls(
            event_id=event.event_id,
            observed_at=event.observed_at,
            received_at=event.received_at,
            source=event.source,
            source_type=event.source_type,
            event_type=event.event_type,
            severity=event.severity,
            tags=event.tags,
        )
