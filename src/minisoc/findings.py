"""Asset-linked vulnerability and configuration findings from trusted imported sources."""
from __future__ import annotations

import csv
import io
from datetime import UTC, datetime
from enum import StrEnum
from uuid import NAMESPACE_URL, UUID, uuid5

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from minisoc.models import Severity


class FindingCategory(StrEnum):
    VULNERABILITY = "vulnerability"
    CONFIGURATION = "configuration"


class FindingStatus(StrEnum):
    OPEN = "open"
    TRIAGED = "triaged"
    ACCEPTED = "accepted"
    REMEDIATION_IN_PROGRESS = "remediation_in_progress"
    REMEDIATED = "remediated"
    FALSE_POSITIVE = "false_positive"


class FindingCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_id: UUID
    category: FindingCategory
    source: str = Field(min_length=2, max_length=80)
    external_id: str | None = Field(default=None, max_length=120)
    title: str = Field(min_length=3, max_length=180)
    severity: Severity = Severity.MEDIUM
    description: str = Field(default="", max_length=4000)
    remediation: str = Field(default="", max_length=4000)

    @field_validator("source", "title")
    @classmethod
    def normalize_required_text(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("value must not be blank")
        return value

    @field_validator("external_id")
    @classmethod
    def normalize_external_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not value:
            raise ValueError("external_id must be omitted rather than blank")
        return value

    def to_finding(self) -> "Finding":
        identity = self.external_id or self.title.casefold()
        stable_id = uuid5(
            NAMESPACE_URL,
            f"mini-soc-finding:{self.asset_id}:{self.category.value}:{self.source.casefold()}:{identity.casefold()}",
        )
        now = datetime.now(UTC)
        return Finding(
            finding_id=stable_id,
            **self.model_dump(),
            first_observed=now,
            last_observed=now,
        )


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: UUID
    asset_id: UUID
    category: FindingCategory
    source: str
    external_id: str | None = None
    title: str
    severity: Severity
    description: str = ""
    remediation: str = ""
    status: FindingStatus = FindingStatus.OPEN
    assigned_to: str | None = None
    first_observed: datetime
    last_observed: datetime
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    version: int = Field(default=1, ge=1)


class FindingImportBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    findings: list[FindingCreate] = Field(min_length=1, max_length=100)

    @model_validator(mode="after")
    def reject_duplicate_items(self) -> "FindingImportBatch":
        identities = [
            (
                item.asset_id, item.category, item.source.casefold(),
                (item.external_id or item.title).casefold(),
            )
            for item in self.findings
        ]
        if len(identities) != len(set(identities)):
            raise ValueError("finding import batch contains duplicate identities")
        return self


class FindingCsvImport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    csv_text: str = Field(min_length=1, max_length=1_000_000)


def parse_finding_csv(csv_text: str) -> list[FindingCreate]:
    """Parse a bounded, header-validated CSV export into normalized finding records."""
    required = {"asset_id", "category", "source", "title"}
    allowed = required | {"external_id", "severity", "description", "remediation"}
    try:
        reader = csv.reader(io.StringIO(csv_text), strict=True)
        headers = next(reader)
    except (StopIteration, csv.Error) as exc:
        raise ValueError("CSV is empty or malformed") from exc
    headers = [item.strip() for item in headers]
    if len(headers) != len(set(headers)):
        raise ValueError("CSV contains duplicate column names")
    if not required.issubset(headers) or not set(headers).issubset(allowed):
        raise ValueError("CSV headers must include asset_id, category, source and title; unknown columns are not allowed")
    findings: list[FindingCreate] = []
    try:
        for row_number, row in enumerate(reader, start=2):
            if not row or all(not item.strip() for item in row):
                continue
            if len(row) != len(headers):
                raise ValueError(f"CSV row {row_number} has an unexpected number of columns")
            values = dict(zip(headers, (item.strip() for item in row), strict=True))
            if not values.get("external_id"):
                values.pop("external_id", None)
            try:
                findings.append(FindingCreate.model_validate(values))
            except ValidationError as exc:
                raise ValueError(f"CSV row {row_number} failed validation") from exc
            if len(findings) > 100:
                raise ValueError("CSV import is limited to 100 findings per request")
    except csv.Error as exc:
        raise ValueError("CSV is malformed") from exc
    if not findings:
        raise ValueError("CSV contains no finding rows")
    return findings


class FindingUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: FindingStatus | None = None
    assigned_to: str | None = Field(default=None, max_length=160)
    remediation: str | None = Field(default=None, max_length=4000)
    expected_version: int = Field(ge=1)

    @field_validator("assigned_to")
    @classmethod
    def normalize_assignee(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip()
        return normalized or None

    @model_validator(mode="after")
    def validate_patch(self) -> "FindingUpdate":
        changes = self.model_fields_set.intersection({"status", "assigned_to", "remediation"})
        if not changes:
            raise ValueError("at least one finding field must be updated")
        if "status" in self.model_fields_set and self.status is None:
            raise ValueError("status cannot be null")
        if "remediation" in self.model_fields_set and self.remediation is None:
            raise ValueError("remediation cannot be null; use an empty string to clear it")
        return self
