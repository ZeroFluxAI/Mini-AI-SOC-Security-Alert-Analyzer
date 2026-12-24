"""Persistent alert and incident workflow contracts."""
from datetime import UTC, datetime
from enum import StrEnum
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from minisoc.detection import Alert
from minisoc.models import Severity


class AlertStatus(StrEnum):
    NEW = "new"
    ACKNOWLEDGED = "acknowledged"
    SUPPRESSED = "suppressed"
    CLOSED = "closed"


class IncidentStatus(StrEnum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    CLOSED = "closed"


class IncidentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=3, max_length=180)
    description: str = Field(default="", max_length=8000)
    severity: Severity = Severity.MEDIUM
    asset_ids: list[str] = Field(default_factory=list, max_length=100)
    event_ids: list[UUID] = Field(default_factory=list, max_length=500)
    alert_ids: list[UUID] = Field(default_factory=list, max_length=100)
    assigned_to: str | None = Field(default=None, max_length=160)

    @field_validator("title")
    @classmethod
    def normalize_title(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("title must not be blank")
        return value

    @field_validator("assigned_to")
    @classmethod
    def normalize_assignee(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not value:
            raise ValueError("assigned_to must not be blank")
        return value


class IncidentUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: IncidentStatus | None = None
    assigned_to: str | None = Field(default=None, max_length=160)
    description: str = Field(default="", max_length=8000)
    expected_version: int = Field(ge=1)

    @model_validator(mode="after")
    def validate_patch(self) -> "IncidentUpdate":
        changes = self.model_fields_set.intersection({"status", "assigned_to", "description"})
        if not changes:
            raise ValueError("at least one incident field must be updated")
        if "status" in self.model_fields_set and self.status is None:
            raise ValueError("status cannot be null")
        return self


class AlertStatusUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: AlertStatus
    expected_version: int = Field(ge=1)


class AlertRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alert: Alert
    status: AlertStatus
    created_at: datetime
    updated_at: datetime
    updated_by: str = ""
    version: int = 1


class Incident(BaseModel):
    model_config = ConfigDict(extra="forbid")

    incident_id: UUID = Field(default_factory=uuid4)
    title: str
    description: str = ""
    severity: Severity = Severity.MEDIUM
    status: IncidentStatus = IncidentStatus.OPEN
    asset_ids: list[str] = Field(default_factory=list)
    event_ids: list[UUID] = Field(default_factory=list)
    alert_ids: list[UUID] = Field(default_factory=list)
    assigned_to: str | None = None
    created_by: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    version: int = 1


class IncidentNoteCreate(BaseModel):
    """Append-only analyst note for an incident case."""

    model_config = ConfigDict(extra="forbid")

    body: str = Field(min_length=1, max_length=4000)

    @field_validator("body")
    @classmethod
    def normalize_body(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("incident note must not be blank")
        return value


class PlaybookDecision(StrEnum):
    APPROVED = "approved"
    REJECTED = "rejected"


class PlaybookApprovalCreate(BaseModel):
    """Record an analyst decision; this does not execute the playbook step."""

    model_config = ConfigDict(extra="forbid")

    playbook_id: str = Field(min_length=3, max_length=80)
    step_id: str = Field(min_length=3, max_length=80)
    decision: PlaybookDecision
    rationale: str = Field(min_length=3, max_length=1000)

    @field_validator("playbook_id", "step_id", "rationale")
    @classmethod
    def normalize_nonblank(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("value must not be blank")
        return value


class AuditIntegrity(BaseModel):
    valid: bool
    entries: int
    latest_hash: str = ""


class AuditRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    audit_id: UUID = Field(default_factory=uuid4)
    actor: str
    action: str
    entity_type: str
    entity_id: str
    details: dict[str, str] = Field(default_factory=dict)
    occurred_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
