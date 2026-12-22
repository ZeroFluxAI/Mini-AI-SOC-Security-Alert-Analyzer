from datetime import datetime, timedelta, timezone

from minisoc.detection import FailedAuthenticationBurstRule
from minisoc.models import SecurityEvent


def event(host, seconds, kind="authentication.failed"):
    return SecurityEvent(
        source="test", source_type="unit", event_type=kind, host=host,
        observed_at=datetime(2026, 12, 1, tzinfo=timezone.utc) + timedelta(seconds=seconds),
    )


def test_failed_auth_burst_generates_evidence_linked_alert():
    events = [event("workstation-7", n) for n in range(5)]
    alerts = FailedAuthenticationBurstRule(threshold=5, window_seconds=60).evaluate(events)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "MINISOC-AUTH-001"
    assert len(alerts[0].event_ids) == 5


def test_non_auth_events_do_not_trigger_rule():
    events = [event("host-a", n, "process.started") for n in range(10)]
    assert FailedAuthenticationBurstRule().evaluate(events) == []


def test_hosts_are_correlated_separately():
    events = [event("host-a", n) for n in range(3)] + [event("host-b", n) for n in range(3)]
    assert FailedAuthenticationBurstRule(threshold=5).evaluate(events) == []


def test_rule_rejects_invalid_configuration():
    import pytest
    with pytest.raises(ValueError):
        FailedAuthenticationBurstRule(threshold=1)
