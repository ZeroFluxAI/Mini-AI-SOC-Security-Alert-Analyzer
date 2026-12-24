"""Strict, evidence-linked output contract for probabilistic SOC advisories."""
from __future__ import annotations

import re
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from minisoc.models import SecurityEvent


class AdvisoryValidationError(ValueError):
    """Raised when model output fails schema or evidence-grounding checks."""


class AdvisoryClaim(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["observation", "interpretation", "recommendation"]
    statement: str = Field(min_length=1, max_length=1000)
    evidence_event_ids: list[UUID] = Field(min_length=1, max_length=10)
    confidence: float = Field(ge=0.0, le=1.0)


class AdvisoryIndicator(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "email"]
    value: str = Field(min_length=1, max_length=512)
    evidence_event_id: UUID


class AdvisoryOutput(BaseModel):
    """Model output is advisory only; all factual claims require event references."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    summary: str = Field(min_length=1, max_length=2000)
    claims: list[AdvisoryClaim] = Field(max_length=30)
    indicators: list[AdvisoryIndicator] = Field(max_length=30)
    uncertainty: list[str] = Field(max_length=20)
    benign_alternatives: list[str] = Field(max_length=20)
    safe_validation_steps: list[str] = Field(max_length=20)
    data_gaps: list[str] = Field(max_length=20)


_ATTACK_ID = re.compile(r"(?i)\bT\d{4}(?:\.\d{3})?\b")


def validate_advisory_output(raw_output: str, events: list[SecurityEvent]) -> AdvisoryOutput:
    """Parse strict JSON and ensure every evidence reference/indicator is grounded."""
    try:
        result = AdvisoryOutput.model_validate_json(raw_output)
    except Exception as exc:
        raise AdvisoryValidationError(
            "AI output failed the required structured advisory schema"
        ) from exc

    searchable_text = " ".join([
        result.summary,
        *(claim.statement for claim in result.claims),
        *(result.uncertainty),
        *(result.benign_alternatives),
        *(result.safe_validation_steps),
        *(result.data_gaps),
    ])
    if _ATTACK_ID.search(searchable_text):
        raise AdvisoryValidationError(
            "AI-generated ATT&CK identifiers are not accepted; use deterministic catalogue mappings"
        )

    evidence = {event.event_id: event for event in events}
    for claim in result.claims:
        unknown = set(claim.evidence_event_ids) - evidence.keys()
        if unknown:
            raise AdvisoryValidationError("AI claim references an event outside the supplied evidence")

    for indicator in result.indicators:
        event = evidence.get(indicator.evidence_event_id)
        if event is None:
            raise AdvisoryValidationError("AI indicator references an event outside the supplied evidence")
        observed = " ".join((event.message, event.host or "")).casefold()
        if indicator.value.casefold() not in observed:
            raise AdvisoryValidationError("AI indicator value does not occur in its cited event")
    return result
