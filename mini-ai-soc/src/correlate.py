import pandas as pd

def correlate_events_for_alert(alert, events_df):
    """
    Extracts and filters supporting events from the normalized dataframe 
    that correspond to an alert's supporting_events ID list.
    """
    if events_df is None or events_df.empty or not alert.get("supporting_events"):
        return pd.DataFrame()
    
    event_ids = alert["supporting_events"]
    supporting_df = events_df[events_df["event_id"].isin(event_ids)]
    return supporting_df