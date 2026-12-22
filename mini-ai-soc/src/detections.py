import pandas as pd
from datetime import timedelta

def evaluate_auth_001_repeated_failures(df, threshold=5, window_minutes=5):
    """
    AUTH-001: At least `threshold` failed logins for one account within `window_minutes`.
    Severity: Medium
    """
    alerts = []
    if df is None or df.empty or "username" not in df.columns or "timestamp" not in df.columns:
        return alerts

    # Filter for authentication failure events
    failures = df[(df["source_type"] == "auth") & (df["event_type"] == "login_failure") & (df["username"] != "unknown")]
    if failures.empty:
        return alerts

    for username, group in failures.groupby("username"):
        group = group.sort_values("timestamp")
        timestamps = pd.to_datetime(group["timestamp"])
        
        for i in range(len(group)):
            start_time = timestamps.iloc[i]
            end_time = start_time + timedelta(minutes=window_minutes)
            
            # Slice events within the sliding time window
            window_events = group[(timestamps >= start_time) & (timestamps <= end_time)]
            
            if len(window_events) >= threshold:
                event_ids = window_events["event_id"].tolist()
                source_ips = window_events["source_ip"].unique().tolist()
                
                alerts.append({
                    "rule_id": "AUTH-001",
                    "severity": "Medium",
                    "title": "Repeated Failed Logins Detected",
                    "rationale": f"User account '{username}' experienced {len(window_events)} failed login attempts within a {window_minutes}-minute window.",
                    "entity": username,
                    "entity_type": "username",
                    "time_window": f"{start_time.strftime('%Y-%m-%d %H:%M:%S')} to {end_time.strftime('%Y-%m-%d %H:%M:%S')}",
                    "supporting_events": event_ids,
                    "source_ips": source_ips
                })
                break  # Prevent duplicate overlapping alerts for the same burst sequence
    return alerts

def evaluate_web_001_error_burst(df, threshold=3, window_minutes=5):
    """
    WEB-001: Configured count of web request errors or bursts from a single source IP in a short window.
    Severity: Low/Medium
    """
    alerts = []
    if df is None or df.empty or "source_ip" not in df.columns:
        return alerts

    web_events = df[(df["source_type"] == "web") & (df["source_ip"] != "unknown")]
    if web_events.empty:
        return alerts

    for source_ip, group in web_events.groupby("source_ip"):
        group = group.sort_values("timestamp")
        timestamps = pd.to_datetime(group["timestamp"])
        
        for i in range(len(group)):
            start_time = timestamps.iloc[i]
            end_time = start_time + timedelta(minutes=window_minutes)
            
            window_events = group[(timestamps >= start_time) & (timestamps <= end_time)]
            
            if len(window_events) >= threshold:
                event_ids = window_events["event_id"].tolist()
                alerts.append({
                    "rule_id": "WEB-001",
                    "severity": "Low",
                    "title": "HTTP Request Burst / Error Pattern Detected",
                    "rationale": f"Source IP '{source_ip}' generated {len(window_events)} requests within a {window_minutes}-minute window.",
                    "entity": source_ip,
                    "entity_type": "source_ip",
                    "time_window": f"{start_time.strftime('%Y-%m-%d %H:%M:%S')} to {end_time.strftime('%Y-%m-%d %H:%M:%S')}",
                    "supporting_events": event_ids,
                    "source_ips": [source_ip]
                })
                break
    return alerts

def run_all_detections(df):
    """
    Executes all deterministic detection rules against normalized event logs 
    and returns a deduplicated list of structured alert objects.
    """
    all_alerts = []
    if df is None or df.empty:
        return all_alerts

    # Run individual detection rules
    all_alerts.extend(evaluate_auth_001_repeated_failures(df))
    all_alerts.extend(evaluate_web_001_error_burst(df))
    
    # Deduplicate alerts based on rule_id and entity combination
    unique_alerts = []
    seen = set()
    for alert in all_alerts:
        identifier = (alert["rule_id"], alert["entity"])
        if identifier not in seen:
            seen.add(identifier)
            unique_alerts.append(alert)
            
    return unique_alerts