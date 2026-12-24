"""One-shot Linux journald forwarder for a trusted Mini SOC collector endpoint."""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
from datetime import UTC, datetime
from urllib.parse import urlparse
from uuid import NAMESPACE_URL, uuid5

import requests


MAX_JOURNAL_BYTES = 4 * 1024 * 1024
MAX_MESSAGE_CHARS = 16_384


def validate_endpoint(value: str) -> str:
    parsed = urlparse(value.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("API endpoint must be an absolute HTTP(S) URL")
    try:
        loopback = ipaddress.ip_address(parsed.hostname).is_loopback
    except ValueError:
        loopback = parsed.hostname.casefold() == "localhost"
    if parsed.scheme != "https" and not loopback:
        raise ValueError("remote collector endpoints must use HTTPS")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("API endpoint must not contain credentials, query or fragment")
    return value.strip().rstrip("/")


def journal_record_to_payload(record: dict) -> dict:
    message = str(record.get("MESSAGE", ""))[:MAX_MESSAGE_CHARS]
    host = str(record.get("_HOSTNAME") or socket.gethostname())[:255]
    identifier = str(record.get("SYSLOG_IDENTIFIER") or record.get("_SYSTEMD_UNIT") or "journal")
    lowered = message.casefold()
    event_type = None
    severity = "info"
    event_code = identifier[:64]
    if "failed password" in lowered or "authentication failure" in lowered:
        event_type = "authentication.failed"
        event_code = "auth.failure"
        severity = "high"
    elif (
        "authentication succeeded" in lowered
        or "accepted password" in lowered
        or "accepted publickey" in lowered
    ):
        event_type = "authentication.succeeded"
        event_code = "auth.success"

    user_identity = None
    user_match = re.search(
        r"(?i)\\b(?:failed password|accepted (?:password|publickey|keyboard-interactive/\\S+)) "
        r"for (?:invalid user )?([A-Za-z0-9._$@-]{1,128})\\b",
        message,
    )
    if user_match is None:
        user_match = re.search(
            r"(?i)\\buser=([A-Za-z0-9._$@-]{1,128})\\b",
            message,
        )
    if user_match is not None:
        user_identity = user_match.group(1)

    observed_at = None
    timestamp = record.get("__REALTIME_TIMESTAMP")
    if timestamp is not None:
        try:
            observed_at = datetime.fromtimestamp(
                int(timestamp) / 1_000_000, tz=UTC
            ).isoformat()
        except (TypeError, ValueError, OverflowError, OSError):
            observed_at = None

    cursor = str(record.get("_CURSOR") or "")
    identity = cursor or json.dumps(record, sort_keys=True, separators=(",", ":"), default=str)
    event_id = str(uuid5(NAMESPACE_URL, f"journald:{host}:{identity}"))
    raw = {
        "cursor": cursor,
        "identifier": identifier,
        "systemd_unit": record.get("_SYSTEMD_UNIT"),
        "priority": record.get("PRIORITY"),
        "pid": record.get("_PID"),
        "uid": record.get("_UID"),
        "comm": record.get("_COMM"),
    }
    return {
        "platform": "linux",
        "host": host,
        "event_code": event_code,
        "event_type": event_type,
        "event_id": event_id,
        "observed_at": observed_at,
        "severity": severity,
        "message": message,
        "user_identity": user_identity,
        "raw": raw,
    }


def read_journal(since: str, lines: int) -> list[dict]:
    if not 1 <= lines <= 500:
        raise ValueError("lines must be between 1 and 500")
    result = subprocess.run(
        [
            "journalctl", "--no-pager", "--output=json",
            "--since", since, "--lines", str(lines),
        ],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
    )
    encoded = result.stdout.encode("utf-8")
    if len(encoded) > MAX_JOURNAL_BYTES:
        raise ValueError("journal output exceeds the 4 MiB safety limit")
    records = []
    for line in result.stdout.splitlines():
        if line.strip():
            parsed = json.loads(line)
            if isinstance(parsed, dict):
                records.append(parsed)
    return records


def forward(records: list[dict], endpoint: str, token: str) -> tuple[int, int]:
    url = validate_endpoint(endpoint) + "/api/v1/collectors/host"
    headers = {"X-SOC-Token": token, "Accept": "application/json"}
    accepted = 0
    duplicates = 0
    # Do not send collector credentials or host telemetry through ambient proxies.
    with requests.Session() as session:
        session.trust_env = False
        for record in records:
            payload = journal_record_to_payload(record)
            response = session.post(
                url, json=payload, headers=headers,
                timeout=(3, 10), allow_redirects=False,
            )
            response.raise_for_status()
            result = response.json()
            if not isinstance(result, dict) or type(result.get("inserted")) is not bool:
                raise RuntimeError("collector acknowledgement is malformed")
            if result["inserted"]:
                accepted += 1
            else:
                duplicates += 1
    return accepted, duplicates


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--since", default="10 minutes ago")
    parser.add_argument("--lines", type=int, default=100)
    args = parser.parse_args()
    endpoint = os.getenv("MINISOC_API_URL", "http://127.0.0.1:8765")
    token = os.getenv("MINISOC_API_TOKEN", "")
    if len(token) < 24:
        parser.error("MINISOC_API_TOKEN must contain at least 24 characters")
    try:
        records = read_journal(args.since, args.lines)
        accepted, duplicates = forward(records, endpoint, token)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, requests.RequestException) as exc:
        print(f"Mini SOC journald forwarder failed: {exc}", file=sys.stderr)
        return 1
    print(f"Forwarded {accepted} new events; {duplicates} duplicates ignored.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
