from datetime import UTC, datetime

import pytest

from minisoc.collectors import CollectorIdentity, SyslogAdapter


def test_rfc5424_failed_authentication_normalizes_to_event():
    adapter = SyslogAdapter(CollectorIdentity(source_id="gateway-01"))
    event = adapter.parse(
        '<34>1 2026-12-22T08:30:00Z linux-01 sshd 123 ID47 - Failed password for invalid user',
    )
    assert event.source == "gateway-01"
    assert event.host == "linux-01"
    assert event.event_type == "authentication.failed"
    assert event.severity.value == "critical"
    assert event.observed_at == datetime(2026, 12, 22, 8, 30, tzinfo=UTC)


def test_rfc3164_message_is_marked_with_ambiguous_timestamp():
    adapter = SyslogAdapter(CollectorIdentity(source_id="collector-a"))
    event = adapter.parse("<34>Dec 22 08:30:00 linux-02 sshd: Failed password for root")
    assert event.host == "linux-02"
    assert event.event_type == "authentication.failed"
    assert "timestamp_year_timezone_unknown" in event.tags
    assert event.raw["format"] == "rfc3164"


def test_syslog_rejects_invalid_priority():
    adapter = SyslogAdapter(CollectorIdentity(source_id="collector-a"))
    with pytest.raises(ValueError, match="priority"):
        adapter.parse("<192>1 2026-12-22T08:30:00Z host app - - - message")


def test_syslog_rejects_oversized_and_nul_messages():
    adapter = SyslogAdapter(CollectorIdentity(source_id="collector-a"))
    with pytest.raises(ValueError, match="exceeds"):
        adapter.parse("x" * 16_385)
    with pytest.raises(ValueError, match="NUL"):
        adapter.parse("message\x00bad")


def test_syslog_enforces_collector_host_allowlist():
    adapter = SyslogAdapter(
        CollectorIdentity(source_id="collector-a", allowed_hosts=["approved-host"])
    )
    with pytest.raises(ValueError, match="not allowed"):
        adapter.parse("<34>1 2026-12-22T08:30:00Z unknown-host sshd - - - Failed password")
