"""Deterministic, evidence-linked starter detections (no AI in the decision path)."""
from collections import defaultdict
from datetime import timedelta
from uuid import NAMESPACE_URL, UUID, uuid4, uuid5

from pydantic import BaseModel, Field

from minisoc.models import SecurityEvent, Severity


class Alert(BaseModel):
    alert_id: UUID = Field(default_factory=uuid4)
    rule_id: str
    title: str
    severity: Severity
    description: str
    event_ids: list[UUID]
    asset_id: str | None = None
    host: str | None = None


class FailedAuthenticationBurstRule:
    """Detect repeated failed authentications grouped by source host in a time window."""

    rule_id = "MINISOC-AUTH-001"
    title = "Repeated failed authentication attempts"

    def __init__(self, threshold: int = 5, window_seconds: int = 300) -> None:
        if threshold < 2:
            raise ValueError("threshold must be at least 2")
        if window_seconds < 1:
            raise ValueError("window_seconds must be positive")
        self.threshold = threshold
        self.window = timedelta(seconds=window_seconds)

    def evaluate(self, events: list[SecurityEvent]) -> list[Alert]:
        groups: dict[str, list[SecurityEvent]] = defaultdict(list)
        for event in events:
            if event.event_type.casefold() not in {
                "authentication.failed", "auth.failure", "login.failed"
            }:
                continue
            key = event.host or event.asset_id or event.source
            groups[key].append(event)

        alerts: list[Alert] = []
        for key, group in groups.items():
            ordered = sorted(group, key=lambda item: item.observed_at)
            left = 0
            for right, current in enumerate(ordered):
                while ordered[left].observed_at < current.observed_at - self.window:
                    left += 1
                window_events = ordered[left:right + 1]
                if len(window_events) >= self.threshold:
                    evidence_ids = [item.event_id for item in window_events]
                    stable_id = uuid5(
                        NAMESPACE_URL,
                        f"{self.rule_id}:{key}:" + ":".join(str(item) for item in evidence_ids),
                    )
                    alerts.append(Alert(
                        alert_id=stable_id,
                        rule_id=self.rule_id,
                        title=self.title,
                        severity=Severity.HIGH,
                        description=(
                            f"{len(window_events)} failed authentication events observed "
                            f"within {int(self.window.total_seconds())} seconds for {key}."
                        ),
                        event_ids=[item.event_id for item in window_events],
                        asset_id=current.asset_id,
                        host=current.host,
                    ))
                    break
        return alerts
