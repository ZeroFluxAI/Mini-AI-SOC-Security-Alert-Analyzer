"""Deterministic multi-event authentication correlation."""
from collections import defaultdict, deque
from itertools import groupby
from datetime import timedelta
from uuid import NAMESPACE_URL, uuid5

from minisoc.detection import Alert
from minisoc.models import SecurityEvent, Severity


_FAILURE_TYPES = {"authentication.failed", "auth.failure", "login.failed"}
_SUCCESS_TYPES = {"authentication.succeeded", "auth.success", "login.success"}


class FailedThenSuccessfulAuthenticationRule:
    """Correlate failures followed by success for the same normalized account and host."""

    rule_id = "MINISOC-AUTH-002"
    title = "Successful authentication after repeated failures"

    def __init__(self, threshold: int = 3, window_seconds: int = 600) -> None:
        if threshold < 2:
            raise ValueError("threshold must be at least 2")
        if window_seconds < 1:
            raise ValueError("window_seconds must be positive")
        self.threshold = threshold
        self.window = timedelta(seconds=window_seconds)

    def evaluate(self, events: list[SecurityEvent]) -> list[Alert]:
        """Evaluate in O(n log n + evidence output) using a bounded sliding window."""
        groups: dict[tuple[str, str, str], list[SecurityEvent]] = defaultdict(list)
        for event in events:
            event_type = event.event_type.casefold()
            if event_type not in _FAILURE_TYPES | _SUCCESS_TYPES:
                continue
            # Host-only grouping creates false positives when multiple users share
            # a workstation. Cross-event correlation requires a normalized account.
            if not event.user_identity:
                continue
            host_identity = event.host or event.asset_id or event.source
            account_identity = event.user_identity.casefold()
            groups[(event.source_type, host_identity, account_identity)].append(event)

        alerts: list[Alert] = []
        for (source_type, identity, account_identity), group in groups.items():
            ordered = sorted(group, key=lambda item: item.observed_at)
            failures: deque[SecurityEvent] = deque()
            recent_failures: deque[SecurityEvent] = deque(maxlen=self.threshold)
            # Process equal-timestamp events as a group so a failure at the exact
            # success timestamp cannot be treated as preceding that success.
            for observed_at, same_time in groupby(ordered, key=lambda item: item.observed_at):
                while failures and observed_at - failures[0].observed_at > self.window:
                    failures.popleft()
                while (
                    recent_failures
                    and observed_at - recent_failures[0].observed_at > self.window
                ):
                    recent_failures.popleft()
                batch = list(same_time)
                for current in batch:
                    if current.event_type.casefold() not in _SUCCESS_TYPES:
                        continue
                    if len(failures) < self.threshold:
                        continue
                    # Keep alert evidence bounded: the latest threshold failures are
                    # sufficient to demonstrate the sequence, even during a noisy burst.
                    evidence = list(recent_failures) + [current]
                    event_ids = [item.event_id for item in evidence]
                    stable_id = uuid5(
                        NAMESPACE_URL,
                        f"{self.rule_id}:{source_type}:{identity}:{account_identity}:" +
                        ":".join(str(item) for item in event_ids),
                    )
                    alerts.append(Alert(
                        alert_id=stable_id,
                        rule_id=self.rule_id,
                        title=self.title,
                        severity=Severity.HIGH,
                        description=(
                            f"{len(failures)} failed authentication events were followed by a "
                            f"successful authentication on {identity} within "
                            f"{int(self.window.total_seconds())} seconds. The alert retains "
                            f"{self.threshold} representative failures plus the success as evidence. "
                            "Review account, source, and change context; this sequence is not "
                            "proof of compromise."
                        ),
                        event_ids=event_ids,
                        asset_id=current.asset_id,
                        host=current.host,
                    ))
                for item in batch:
                    if item.event_type.casefold() in _FAILURE_TYPES:
                        failures.append(item)
                        recent_failures.append(item)
        return alerts
