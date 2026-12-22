"""Canonical normalization for CSV telemetry with explicit invalid-time handling."""
import ipaddress
from uuid import uuid4

import pandas as pd


def parse_timestamp(value):
    """Return a UTC ISO timestamp, or None when the source timestamp is invalid."""
    try:
        parsed = pd.to_datetime(value, utc=True, errors="coerce")
        if pd.isna(parsed):
            return None
        return parsed.isoformat().replace("+00:00", "Z")
    except (TypeError, ValueError, OverflowError):
        return None


def validate_ip(value):
    """Return a canonical IP address or 'unknown' for invalid input."""
    if not isinstance(value, str) or not value.strip():
        return "unknown"
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return "unknown"


def normalize_events(df):
    """Normalize a validated input frame without inventing timestamps or IDs."""
    if df is None or df.empty:
        return pd.DataFrame()

    normalized = df.copy()
    columns = [
        "timestamp", "event_id", "source_type", "event_type",
        "source_ip", "username", "host", "action", "result", "raw_message",
    ]
    for column in columns:
        if column not in normalized.columns:
            normalized[column] = ""

    normalized["timestamp"] = normalized["timestamp"].map(parse_timestamp)
    normalized["source_ip"] = normalized["source_ip"].map(validate_ip)

    for column in ("source_type", "event_type", "username", "host", "action", "result"):
        normalized[column] = (
            normalized[column].fillna("").astype(str).str.strip()
        )
    normalized["source_type"] = normalized["source_type"].str.lower()
    normalized["event_type"] = normalized["event_type"].str.lower()
    normalized["result"] = normalized["result"].str.lower()
    for column in ("source_type", "event_type", "username", "host", "action", "result"):
        normalized.loc[normalized[column] == "", column] = "unknown"

    normalized["raw_message"] = (
        normalized["raw_message"].fillna("").astype(str).str.slice(0, 16_384)
    )
    normalized["event_id"] = normalized["event_id"].fillna("").astype(str).str.strip()
    missing_ids = normalized["event_id"] == ""
    normalized.loc[missing_ids, "event_id"] = [
        str(uuid4()) for _ in range(int(missing_ids.sum()))
    ]
    duplicate_ids = normalized["event_id"].duplicated(keep="first")
    normalized.loc[duplicate_ids, "event_id"] = [
        str(uuid4()) for _ in range(int(duplicate_ids.sum()))
    ]

    normalized = normalized.sort_values(
        by="timestamp", ascending=True, na_position="last"
    ).reset_index(drop=True)
    return normalized
