from datetime import UTC, datetime, timedelta

import pytest

from minisoc.correlation import FailedThenSuccessfulAuthenticationRule
from minisoc.models import SecurityEvent


def event(kind, second, host="workstation-1", source_type="syslog", user_identity="alice"):
    return SecurityEvent(
        source="collector-1",
        source_type=source_type,
        event_type=kind,
        host=host,
        user_identity=user_identity,
        observed_at=datetime(2026, 12, 22, tzinfo=UTC) + timedelta(seconds=second),
    )


def test_failed_auth_then_success_correlates_and_preserves_all_evidence():
    events = [
        event("authentication.failed", 0),
        event("authentication.failed", 10),
        event("login.failed", 20),
        event("authentication.succeeded", 30),
    ]
    rule = FailedThenSuccessfulAuthenticationRule(threshold=3, window_seconds=60)
    alerts = rule.evaluate(events)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "MINISOC-AUTH-002"
    assert len(alerts[0].event_ids) == 4
    assert alerts[0].severity.value == "high"
    assert rule.evaluate(events)[0].alert_id == alerts[0].alert_id


def test_correlation_does_not_cross_hosts_or_source_types():
    events = [
        event("authentication.failed", 0, host="host-a"),
        event("authentication.failed", 1, host="host-a"),
        event("authentication.failed", 2, host="host-a"),
        event("authentication.succeeded", 3, host="host-b"),
        event("authentication.succeeded", 4, host="host-a", source_type="windows"),
    ]
    assert FailedThenSuccessfulAuthenticationRule().evaluate(events) == []


def test_correlation_window_is_inclusive_and_excludes_older_failures():
    rule = FailedThenSuccessfulAuthenticationRule(threshold=2, window_seconds=60)
    included = [event("authentication.failed", 0), event("authentication.failed", 10),
                event("authentication.succeeded", 60)]
    assert len(rule.evaluate(included)) == 1
    excluded = [event("authentication.failed", -61), event("authentication.failed", -60),
                event("authentication.succeeded", 0)]
    assert rule.evaluate(excluded) == []


def test_correlation_rejects_invalid_configuration():
    with pytest.raises(ValueError):
        FailedThenSuccessfulAuthenticationRule(threshold=1)
    with pytest.raises(ValueError):
        FailedThenSuccessfulAuthenticationRule(window_seconds=0)


def test_correlation_does_not_mix_different_accounts_on_shared_host():
    events = [
        event("authentication.failed", 0, user_identity="alice"),
        event("authentication.failed", 10, user_identity="alice"),
        event("authentication.failed", 20, user_identity="alice"),
        event("authentication.succeeded", 30, user_identity="bob"),
    ]
    assert FailedThenSuccessfulAuthenticationRule().evaluate(events) == []


def test_correlation_requires_normalized_account_identity():
    events = [
        event("authentication.failed", 0, user_identity=None),
        event("authentication.failed", 10, user_identity=None),
        event("authentication.failed", 20, user_identity=None),
        event("authentication.succeeded", 30, user_identity=None),
    ]
    assert FailedThenSuccessfulAuthenticationRule().evaluate(events) == []
