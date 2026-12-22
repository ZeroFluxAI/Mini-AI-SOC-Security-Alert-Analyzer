"""Deterministic, explainable starter detections for normalized telemetry."""
from datetime import timedelta

import pandas as pd


def _valid_time_rows(df):
    if df is None or df.empty or "timestamp" not in df.columns:
        return pd.DataFrame()
    result = df.copy()
    result["_parsed_timestamp"] = pd.to_datetime(
        result["timestamp"], utc=True, errors="coerce"
    )
    return result[result["_parsed_timestamp"].notna()]


def _burst_alerts(
    frame, group_column, rule_id, severity, title, rationale_label, threshold, window_minutes
):
    alerts = []
    if frame.empty:
        return alerts
    for entity, group in frame.groupby(group_column, dropna=False):
        ordered = group.sort_values("_parsed_timestamp")
        timestamps = ordered["_parsed_timestamp"].tolist()
        left = 0
        for right, current_time in enumerate(timestamps):
            while current_time - timestamps[left] > timedelta(minutes=window_minutes):
                left += 1
            if right - left + 1 >= threshold:
                window = ordered.iloc[left:right + 1]
                start_time = timestamps[left]
                end_time = current_time
                alerts.append({
                    "rule_id": rule_id,
                    "severity": severity,
                    "title": title,
                    "rationale": (
                        f"{len(window)} {rationale_label} for '{entity}' were observed "
                        f"within {window_minutes} minutes."
                    ),
                    "entity": str(entity),
                    "entity_type": group_column,
                    "time_window": f"{start_time.isoformat()} to {end_time.isoformat()}",
                    "supporting_events": window["event_id"].astype(str).tolist(),
                    "source_ips": sorted(set(window["source_ip"].astype(str).tolist()))
                    if "source_ip" in window.columns else [],
                })
                break
    return alerts


def evaluate_auth_001_repeated_failures(df, threshold=5, window_minutes=5):
    """AUTH-001: failed logins for one known account within a sliding time window."""
    if threshold < 2 or window_minutes < 1:
        raise ValueError("threshold must be >= 2 and window_minutes must be positive")
    if df is None or df.empty:
        return []
    required = {"source_type", "event_type", "username", "event_id", "timestamp"}
    if not required.issubset(df.columns):
        return []
    valid = _valid_time_rows(df)
    failures = valid[
        (valid["source_type"].astype(str).str.casefold() == "auth")
        & (valid["event_type"].astype(str).str.casefold().isin(
            {"login_failure", "authentication.failed", "auth.failure"}
        ))
        & (~valid["username"].astype(str).str.strip().str.casefold().isin({"", "unknown"}))
    ]
    return _burst_alerts(
        failures, "username", "AUTH-001", "Medium", "Repeated Failed Logins Detected",
        "failed login attempts", threshold, window_minutes,
    )


def evaluate_web_001_error_burst(df, threshold=3, window_minutes=5):
    """WEB-001: repeated failed/error HTTP requests from one source IP."""
    if threshold < 2 or window_minutes < 1:
        raise ValueError("threshold must be >= 2 and window_minutes must be positive")
    if df is None or df.empty:
        return []
    required = {"source_type", "source_ip", "result", "event_id", "timestamp"}
    if not required.issubset(df.columns):
        return []
    valid = _valid_time_rows(df)
    failures = valid[
        (valid["source_type"].astype(str).str.casefold() == "web")
        & (~valid["source_ip"].astype(str).str.strip().str.casefold().isin({"", "unknown"}))
        & (valid["result"].astype(str).str.casefold().isin(
            {"failure", "failed", "error", "blocked", "denied"}
        ))
    ]
    return _burst_alerts(
        failures, "source_ip", "WEB-001", "Low",
        "HTTP Request Error Burst Detected", "failed HTTP requests", threshold, window_minutes,
    )


def run_all_detections(df):
    """Run deterministic rules and deduplicate by rule and entity."""
    if df is None or df.empty:
        return []
    alerts = (
        evaluate_auth_001_repeated_failures(df)
        + evaluate_web_001_error_burst(df)
    )
    unique = []
    seen = set()
    for alert in alerts:
        key = (alert["rule_id"], alert["entity"])
        if key not in seen:
            seen.add(key)
            unique.append(alert)
    return unique
