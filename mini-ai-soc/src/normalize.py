import pandas as pd
import ipaddress

def parse_timestamp(ts_str):
    """
    Safely parses timestamp strings into a standard ISO 8601 UTC format.
    Falls back gracefully if the timestamp is malformed.
    """
    try:
        dt = pd.to_datetime(ts_str, utc=True, errors='coerce')
        if pd.isna(dt):
            return "1970-01-01T00:00:00Z"
        return dt.strftime('%Y-%m-%dT%H:%M:%SZ')
    except Exception:
        return "1970-01-01T00:00:00Z"

def validate_ip(ip_str):
    """
    Validates IPv4 or IPv6 syntax. Returns the IP string if valid, 
    otherwise returns 'unknown' to prevent injection or malformed data propagation.
    """
    if pd.isna(ip_str) or not isinstance(ip_str, str):
        return "unknown"
    ip_clean = ip_str.strip()
    try:
        ipaddress.ip_address(ip_clean)
        return ip_clean
    except ValueError:
        return "unknown"

def normalize_events(df):
    """
    Takes an ingested raw DataFrame and normalizes it to the canonical event schema.
    """
    if df is None or df.empty:
        return pd.DataFrame()

    norm_df = df.copy()

    # Ensure all canonical columns exist with defaults if missing
    canonical_columns = [
        "timestamp", "event_id", "source_type", "event_type", 
        "source_ip", "username", "host", "action", "result", "raw_message"
    ]
    for col in canonical_columns:
        if col not in norm_df.columns:
            norm_df[col] = "unknown"

    # Normalize fields securely
    norm_df["timestamp"] = norm_df["timestamp"].apply(parse_timestamp)
    norm_df["source_ip"] = norm_df["source_ip"].apply(validate_ip)
    
    # Standardize string fields (strip whitespaces, lower case results)
    norm_df["source_type"] = norm_df["source_type"].astype(str).str.strip().str.lower()
    norm_df["event_type"] = norm_df["event_type"].astype(str).str.strip().str.lower()
    norm_df["username"] = norm_df["username"].astype(str).str.strip()
    norm_df["host"] = norm_df["host"].astype(str).str.strip()
    norm_df["result"] = norm_df["result"].astype(str).str.strip().str.lower()
    
    # Ensure raw_message is treated purely as plain text
    norm_df["raw_message"] = norm_df["raw_message"].astype(str)

    # Sort events chronologically by normalized timestamp
    norm_df = norm_df.sort_values(by="timestamp", ascending=True).reset_index(drop=True)

    return norm_df