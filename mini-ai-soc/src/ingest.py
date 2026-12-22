import pandas as pd
import io

# Mandatory schema columns required for ingestion
MANDATORY_COLUMNS = [
    "timestamp", "event_id", "source_type", "event_type", 
    "source_ip", "username", "host", "action", "result", "raw_message"
]

def load_csv_data(uploaded_file_or_path, max_file_size_mb=5):
    """
    Safely loads and validates a security log CSV file.
    Enforces file size limits, checks for mandatory columns, and handles malformed rows.
    """
    try:
        # If input is a Streamlit uploaded file object
        if hasattr(uploaded_file_or_path, "size"):
            if uploaded_file_or_path.size > max_file_size_mb * 1024 * 1024:
                return None, f"Error: File size exceeds the maximum allowed limit of {max_file_size_mb}MB."
            bytes_data = uploaded_file_or_path.getvalue()
            df = pd.read_csv(io.BytesIO(bytes_data))
        else:
            # Local file path loading
            df = pd.read_csv(uploaded_file_or_path)

        # Check if dataframe is empty
        if df.empty:
            return None, "Error: The uploaded log file is empty."

        # Validate mandatory columns
        missing_cols = [col for col in MANDATORY_COLUMNS if col not in df.columns]
        if missing_cols:
            return None, f"Error: Missing mandatory schema columns: {', '.join(missing_cols)}"

        # Strip whitespace from column names and string fields
        df.columns = df.columns.str.strip()
        
        return df, None

    except pd.errors.EmptyDataError:
        return None, "Error: The file contains no valid data or columns."
    except pd.errors.ParserError:
        return None, "Error: Failed to parse CSV structure. Check for malformed rows or incorrect delimiters."
    except Exception as e:
        return None, f"An unexpected error occurred during ingestion: {str(e)}"