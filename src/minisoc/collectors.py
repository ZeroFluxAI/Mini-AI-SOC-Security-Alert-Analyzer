"""Bounded, passive syslog message adapter; does not open network sockets."""
import re
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from minisoc.models import SecurityEvent, Severity


_RFC5424 = re.compile(
    r"^<(\d{1,3})>(\d{1,2}) ([^ ]+) ([^ ]+) ([^ ]+) ([^ ]+) ([^ ]+) (.*)$"
)
_RFC3164 = re.compile(
    r"^<(\d{1,3})>([A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2}) ([^ ]+) (.*)$"
)
_MAX_SYSLOG_BYTES = 16_384


class SyslogPayload(BaseModel):
    """Single bounded syslog message received over an authenticated collector API key."""

    model_config = ConfigDict(extra="forbid")

    message: str = Field(min_length=1, max_length=_MAX_SYSLOG_BYTES)

    @field_validator("message")
    @classmethod
    def validate_message(cls, value: str) -> str:
        if "\x00" in value:
            raise ValueError("syslog message contains a NUL byte")
        if len(value.encode("utf-8")) > _MAX_SYSLOG_BYTES:
            raise ValueError("syslog message exceeds 16384 bytes")
        return value


class CollectorIdentity(BaseModel):
    """Configured identity for a trusted upstream collector, not a client-supplied identity."""

    model_config = ConfigDict(extra="forbid")

    source_id: str = Field(min_length=1, max_length=128)
    allowed_hosts: list[str] = Field(default_factory=list, max_length=256)


class SyslogAdapter:
    """Normalize RFC5424 and RFC3164 message text into canonical security events."""

    def __init__(self, identity: CollectorIdentity) -> None:
        self.identity = identity

    def parse(self, message: str, received_at: datetime | None = None) -> SecurityEvent:
        if not isinstance(message, str) or not message:
            raise ValueError("syslog message must be non-empty text")
        if len(message.encode("utf-8")) > _MAX_SYSLOG_BYTES:
            raise ValueError("syslog message exceeds 16384 bytes")
        if "\x00" in message:
            raise ValueError("syslog message contains a NUL byte")

        received = received_at or datetime.now(UTC)
        if received.tzinfo is None or received.utcoffset() is None:
            raise ValueError("received_at must include a timezone")
        raw: dict[str, Any] = {"format": "unrecognized", "message": message}
        host = self.identity.source_id
        observed = received
        body = message
        tags: list[str] = []
        severity = Severity.INFO

        match = _RFC5424.match(message)
        if match:
            pri_text, version, timestamp, hostname, app, procid, msgid, structured = (
                match.groups()
            )
            pri = self._priority(pri_text)
            host = hostname if hostname != "-" else self.identity.source_id
            observed = self._timestamp(timestamp, received) or received
            raw = {
                "format": "rfc5424", "priority": pri, "version": int(version),
                "app": app, "procid": procid, "msgid": msgid,
                "structured_data_and_message": structured,
            }
            body = structured
            severity = self._severity(pri % 8)
            if self._timestamp(timestamp, received) is None:
                tags.append("timestamp_unparsed")
        else:
            match = _RFC3164.match(message)
            if match:
                pri_text, timestamp, hostname, body = match.groups()
                pri = self._priority(pri_text)
                host = hostname
                raw = {
                    "format": "rfc3164", "priority": pri,
                    "syslog_timestamp": timestamp, "message": body,
                }
                severity = self._severity(pri % 8)
                tags.append("timestamp_year_timezone_unknown")

        if self.identity.allowed_hosts and host not in self.identity.allowed_hosts:
            raise ValueError("syslog hostname is not allowed for this collector")

        event_type = "syslog.message"
        lowered = body.casefold()
        if any(marker in lowered for marker in (
            "failed password", "authentication failure", "login failed",
        )):
            event_type = "authentication.failed"
        elif any(marker in lowered for marker in (
            "accepted password", "accepted publickey",
            "authentication succeeded", "login succeeded",
        )):
            event_type = "authentication.succeeded"

        # Populate a normalized identity only when the collector payload contains
        # an explicit account token. Do not infer identity from unrelated text.
        user_identity = None
        account_match = re.search(
            r"(?i)\\b(?:failed password|accepted (?:password|publickey|keyboard-interactive/\\S+))"
            r"\\s+for\\s+(?:invalid user\\s+)?([A-Za-z0-9._$@-]{1,128})\\b",
            body,
        )
        if account_match is None:
            account_match = re.search(
                r"(?i)\\buser=([A-Za-z0-9._$@-]{1,128})\\b",
                body,
            )
        if account_match is not None:
            user_identity = account_match.group(1).strip()

        return SecurityEvent(
            observed_at=observed,
            received_at=received,
            source=self.identity.source_id,
            source_type="syslog",
            event_type=event_type,
            severity=severity,
            host=host,
            user_identity=user_identity,
            message=body[:16_384],
            raw=raw,
            tags=tags,
        )

    @staticmethod
    def _priority(value: str) -> int:
        priority = int(value)
        if not 0 <= priority <= 191:
            raise ValueError("syslog priority must be between 0 and 191")
        return priority

    @staticmethod
    def _timestamp(value: str, fallback: datetime) -> datetime | None:
        if value == "-":
            return None
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            return None
        return parsed

    @staticmethod
    def _severity(syslog_severity: int) -> Severity:
        if syslog_severity <= 2:
            return Severity.CRITICAL
        if syslog_severity == 3:
            return Severity.HIGH
        if syslog_severity == 4:
            return Severity.MEDIUM
        if syslog_severity == 5:
            return Severity.LOW
        return Severity.INFO
