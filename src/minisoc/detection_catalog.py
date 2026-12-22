"""Analyst-facing metadata for built-in deterministic detections."""
from pydantic import BaseModel, ConfigDict, Field


class DetectionCatalogEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    rule_id: str = Field(min_length=1, max_length=128)
    title: str = Field(min_length=1, max_length=256)
    version: str = "1.0.0"
    severity: str
    description: str
    prerequisites: list[str]
    evidence_requirements: list[str]
    false_positive_guidance: list[str]
    attack_techniques: list[str] = Field(default_factory=list)


_BUILT_INS = (
    DetectionCatalogEntry(
        rule_id="MINISOC-AUTH-001",
        title="Repeated failed authentication attempts",
        severity="high",
        description="Detects a configured number of failed authentication events for one host in a bounded time window.",
        prerequisites=["Normalized authentication failure events", "Stable host or asset identity"],
        evidence_requirements=["At least five failed authentication event IDs by default", "Event timestamps and host identity"],
        false_positive_guidance=[
            "Check mistyped passwords, expired credentials and service-account rotation.",
            "Tune threshold and time window to the environment before enabling operational response.",
        ],
        attack_techniques=["T1110"],
    ),
    DetectionCatalogEntry(
        rule_id="MINISOC-AUTH-002",
        title="Successful authentication after repeated failures",
        severity="high",
        description="Correlates repeated failures followed by a success on the same host within a bounded window.",
        prerequisites=["Normalized authentication failure and success events", "Consistent host identity across events"],
        evidence_requirements=["At least three failed event IDs followed by one success event ID", "Ordered timestamps"],
        false_positive_guidance=[
            "Review user lockout recovery, password manager retries and help-desk resets.",
            "Verify source and account context; the sequence alone does not establish compromise.",
        ],
        attack_techniques=["T1110"],
    ),
)


def list_detection_catalog() -> list[DetectionCatalogEntry]:
    """Return immutable built-in rule metadata in stable rule-ID order."""
    return sorted(_BUILT_INS, key=lambda item: item.rule_id)


def get_detection_catalog_entry(rule_id: str) -> DetectionCatalogEntry | None:
    return next((item for item in _BUILT_INS if item.rule_id == rule_id), None)
