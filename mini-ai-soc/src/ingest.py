"""Bounded and schema-checked CSV ingestion for the legacy analyst interface."""
import io
from pathlib import Path

import pandas as pd

MANDATORY_COLUMNS = [
    "timestamp", "event_id", "source_type", "event_type",
    "source_ip", "username", "host", "action", "result", "raw_message",
]


def load_csv_data(uploaded_file_or_path, max_file_size_mb=5, max_rows=100_000):
    """Load a bounded CSV and validate normalized headers before returning it."""
    if max_file_size_mb < 1 or max_rows < 1:
        return None, "Error: ingestion limits must be positive."

    max_bytes = max_file_size_mb * 1024 * 1024
    try:
        if hasattr(uploaded_file_or_path, "getvalue"):
            bytes_data = uploaded_file_or_path.getvalue()
            if len(bytes_data) > max_bytes:
                return None, f"Error: File size exceeds the maximum allowed limit of {max_file_size_mb}MB."
            source = io.BytesIO(bytes_data)
        else:
            path = Path(uploaded_file_or_path)
            if not path.is_file():
                return None, "Error: The selected file does not exist or is not a regular file."
            if path.stat().st_size > max_bytes:
                return None, f"Error: File size exceeds the maximum allowed limit of {max_file_size_mb}MB."
            source = path

        df = pd.read_csv(
            source, dtype=str, keep_default_na=False, nrows=max_rows + 1,
            on_bad_lines="error", encoding="utf-8-sig",
        )
        if df.empty:
            return None, "Error: The uploaded log file is empty."
        if len(df) > max_rows:
            return None, f"Error: CSV exceeds the maximum allowed row count of {max_rows}."

        df.columns = df.columns.astype(str).str.strip().str.lower()
        if df.columns.duplicated().any():
            return None, "Error: CSV contains duplicate column names after normalization."

        missing_cols = [col for col in MANDATORY_COLUMNS if col not in df.columns]
        if missing_cols:
            return None, f"Error: Missing mandatory schema columns: {', '.join(missing_cols)}"

        return df, None
    except pd.errors.EmptyDataError:
        return None, "Error: The file contains no valid data or columns."
    except pd.errors.ParserError:
        return None, "Error: Failed to parse CSV structure. Check for malformed rows or delimiters."
    except UnicodeDecodeError:
        return None, "Error: CSV must use UTF-8 text encoding."
    except (OSError, ValueError, TypeError) as exc:
        return None, f"Error reading CSV: {exc}"
