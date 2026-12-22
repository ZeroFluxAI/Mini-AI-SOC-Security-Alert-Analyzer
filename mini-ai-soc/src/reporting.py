import pandas as pd
import json

def sanitize_csv_cell(value):
    """
    Guards against spreadsheet formula injection by neutralizing 
    leading characters (=, +, -, @).
    """
    val_str = str(value)
    if val_str and val_str[0] in ['=', '+', '-', '@']:
        return "'" + val_str
    return val_str

def export_dataframe_to_csv(df):
    """
    Exports a DataFrame to a sanitized CSV byte string.
    """
    if df is None or df.empty:
        return ""
    
    sanitized_df = df.copy()
    for col in sanitized_df.select_dtypes(include=['object', 'string']).columns:
        sanitized_df[col] = sanitized_df[col].apply(sanitize_csv_cell)
        
    return sanitized_df.to_csv(index=False).encode('utf-8')

def export_alerts_to_json(alerts_list):
    """
    Serializes alerts into a formatted JSON string.
    """
    return json.dumps(alerts_list, indent=4).encode('utf-8')

def generate_markdown_incident_summary(alert, supporting_df):
    """
    Generates a professional Markdown incident summary brief for triage and reporting.
    """
    summary = f"""# Incident Summary Report: {alert.get('rule_id')} - {alert.get('title')}

## Incident Overview
* **Rule ID**: {alert.get('rule_id')}
* **Severity**: {alert.get('severity')}
* **Target Entity**: `{alert.get('entity')}` ({alert.get('entity_type')})
* **Time Window**: {alert.get('time_window')}
* **Rationale**: {alert.get('rationale')}

## Supporting Evidence Events
Total supporting events captured: **{len(supporting_df)}**

"""
    if not supporting_df.empty:
        summary += "| Timestamp | Event ID | Source IP | Action | Result |\n"
        summary += "|---|---|---|---|---|\n"
        for _, row in supporting_df.iterrows():
            summary += f"| {row.get('timestamp')} | {row.get('event_id')} | {row.get('source_ip')} | {row.get('action')} | {row.get('result')} |\n"
    else:
        summary += "*No direct event rows found in current buffer.*\n"

    summary += """
## Analyst Verification & Validation Steps
1. **Scope Assessment**: Verify whether the source IP `{}` belongs to an authorized internal subnet, test rig, or external entity.
2. **Credential Audit**: Check if user `{}` performed legitimate activities immediately following this event window.
3. **Asset Review**: Inspect host system logs for unexpected privilege escalations or persistence mechanisms.

---
*Generated securely by Mini AI-SOC Local Analytical Engine.*
""".format(alert.get('entity'), alert.get('entity'))

    return summary