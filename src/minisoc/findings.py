"""Asset-linked vulnerability and configuration findings from trusted imported sources."""
from __future__ import annotations

import csv
import hashlib
import io
import json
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


class FindingSarifImport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sarif_json: str = Field(min_length=1, max_length=1_000_000)
    # Exact SARIF artifact URI -> existing Mini SOC asset ID; never infer asset identity.
    asset_mapping: dict[str, UUID] = Field(min_length=1, max_length=100)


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


def _validate_json_nesting_depth(value: object, max_depth: int = 100) -> None:
    """Reject deeply nested JSON containers without recursive traversal."""
    pending = [(value, 0)]
    while pending:
        current, depth = pending.pop()
        if depth > max_depth:
            raise ValueError("SARIF document exceeds bounded JSON nesting depth")
        if isinstance(current, dict):
            pending.extend((item, depth + 1) for item in current.values())
        elif isinstance(current, list):
            pending.extend((item, depth + 1) for item in current)


def parse_finding_sarif(
    sarif_json: str, asset_mapping: dict[str, UUID]
) -> list[FindingCreate]:
    """Import a bounded SARIF 2.1.0 report using explicit artifact-to-asset mapping.

    This is a file-import adapter, not a scanner. It never probes hosts or guesses
    which Mini SOC asset corresponds to a scanner artifact URI.
    """
    if not isinstance(sarif_json, str) or not 1 <= len(sarif_json) <= 1_000_000:
        raise ValueError("SARIF document must contain between 1 and 1000000 characters")
    if not isinstance(asset_mapping, dict) or not 1 <= len(asset_mapping) <= 100:
        raise ValueError("SARIF asset mapping must contain between 1 and 100 entries")
    try:
        document = json.loads(sarif_json)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("SARIF document is not valid bounded JSON") from exc
    _validate_json_nesting_depth(document)
    if not isinstance(document, dict) or document.get("version") != "2.1.0":
        raise ValueError("SARIF version must be 2.1.0")
    runs = document.get("runs")
    if not isinstance(runs, list) or not 1 <= len(runs) <= 10:
        raise ValueError("SARIF must contain between 1 and 10 runs")

    findings: list[FindingCreate] = []
    for run_index, run in enumerate(runs, start=1):
        if not isinstance(run, dict):
            raise ValueError(f"SARIF run {run_index} must be an object")
        tool = run.get("tool", {}).get("driver", {}) if isinstance(run.get("tool"), dict) else {}
        tool_name = tool.get("name") if isinstance(tool, dict) else None
        if not isinstance(tool_name, str) or not tool_name.strip():
            raise ValueError(f"SARIF run {run_index} is missing tool.driver.name")
        source = tool_name.strip()[:80]
        results = run.get("results", [])
        if not isinstance(results, list):
            raise ValueError(f"SARIF run {run_index} results must be an array")
        for result_index, result in enumerate(results, start=1):
            if len(findings) >= 100:
                raise ValueError("SARIF import is limited to 100 mapped findings")
            if not isinstance(result, dict):
                raise ValueError(f"SARIF result {result_index} in run {run_index} must be an object")
            rule_id = result.get("ruleId")
            message = result.get("message")
            message_text = message.get("text") if isinstance(message, dict) else None
            if not isinstance(rule_id, str) or not rule_id.strip():
                raise ValueError(f"SARIF result {result_index} is missing ruleId")
            if not isinstance(message_text, str) or len(message_text.strip()) < 3:
                raise ValueError(f"SARIF result {result_index} is missing message.text")
            locations = result.get("locations", [])
            if not isinstance(locations, list) or not locations:
                raise ValueError(f"SARIF result {result_index} has no mapped artifact location")

            properties = result.get("properties", {})
            score = properties.get("security-severity") if isinstance(properties, dict) else None
            severity = None
            if score is not None:
                try:
                    numeric_score = float(score)
                except (TypeError, ValueError) as exc:
                    raise ValueError(f"SARIF result {result_index} has invalid security-severity") from exc
                if not 0 <= numeric_score <= 10:
                    raise ValueError(f"SARIF result {result_index} security-severity must be 0..10")
                severity = (
                    "critical" if numeric_score >= 9 else
                    "high" if numeric_score >= 7 else
                    "medium" if numeric_score >= 4 else
                    "low" if numeric_score > 0 else "info"
                )
            if severity is None:
                severity = {
                    "error": "high", "warning": "medium",
                    "note": "low", "none": "info",
                }.get(str(result.get("level", "warning")).casefold())
            if severity is None:
                raise ValueError(f"SARIF result {result_index} has unsupported level")

            title = message_text.strip()[:180]
            rule = next(
                (item for item in tool.get("rules", []) if isinstance(item, dict)
                 and item.get("id") == rule_id),
                {},
            ) if isinstance(tool.get("rules", []), list) else {}
            short_description = rule.get("shortDescription")
            if isinstance(short_description, dict):
                candidate = short_description.get("text")
                if isinstance(candidate, str) and len(candidate.strip()) >= 3:
                    title = candidate.strip()[:180]

            mapped_uris: set[str] = set()
            for location in locations:
                physical = location.get("physicalLocation") if isinstance(location, dict) else None
                artifact = physical.get("artifactLocation") if isinstance(physical, dict) else None
                uri = artifact.get("uri") if isinstance(artifact, dict) else None
                if not isinstance(uri, str) or not uri.strip():
                    raise ValueError(f"SARIF result {result_index} has a location without artifact URI")
                if uri not in asset_mapping:
                    raise ValueError(f"SARIF artifact URI is not mapped to a Mini SOC asset: {uri[:160]}")
                mapped_uris.add(uri)

            for uri in sorted(mapped_uris):
                asset_id = asset_mapping[uri]
                if not isinstance(asset_id, UUID):
                    try:
                        asset_id = UUID(str(asset_id))
                    except (TypeError, ValueError) as exc:
                        raise ValueError(f"SARIF asset mapping for {uri[:160]} is not a UUID") from exc
                uri_digest = hashlib.sha256(uri.encode("utf-8")).hexdigest()[:16]
                external_id = f"{rule_id.strip()[:80]}:{uri_digest}"
                fixes = result.get("fixes", [])
                remediation = ""
                if isinstance(fixes, list) and fixes:
                    fix_description = fixes[0].get("description") if isinstance(fixes[0], dict) else None
                    fix_text = fix_description.get("text") if isinstance(fix_description, dict) else None
                    if isinstance(fix_text, str):
                        remediation = fix_text[:4000]
                findings.append(FindingCreate(
                    asset_id=asset_id,
                    category=FindingCategory.VULNERABILITY,
                    source=source,
                    external_id=external_id[:120],
                    title=title,
                    severity=severity,
                    description=message_text.strip()[:4000],
                    remediation=remediation,
                ))
    if not findings:
        raise ValueError("SARIF document contains no supported results")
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
