import streamlit as st
import pandas as pd
import plotly.graph_objects as go
import plotly.express as px
import os

# Import custom modular backend components
from src.ingest import load_csv_data
from src.normalize import normalize_events
from src.detections import run_all_detections
from src.correlate import correlate_events_for_alert
from src.reporting import export_dataframe_to_csv, export_alerts_to_json, generate_markdown_incident_summary
from src.ai_assistant import query_ollama_advisory, check_ollama_availability

# Page Configuration
st.set_page_config(
    page_title="Sentinel Nexus | AI-SOC Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Deep Custom CSS Injection - Sentinel Nexus High-End Dark Emerald UI
st.markdown("""
    <style>
    @import url('https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@300;400;500;600;700&display=swap');

    html, body, [class*="css"] {
        font-family: 'Plus Jakarta Sans', -apple-system, BlinkMacSystemFont, sans-serif !important;
        background-color: #060e0e !important;
        color: #9cb0af !important;
    }

    .stApp {
        background: radial-gradient(circle at 50% 0%, #0d2120 0%, #050c0c 70%) !important;
    }

    /* Sidebar Styling */
    section[data-testid="stSidebar"] {
        background-color: #050b0b !important;
        border-right: 1px solid #112221 !important;
    }

    .stSidebar [data-testid="stMarkdownContainer"] h3 {
        color: #ffffff !important;
        font-weight: 700;
        letter-spacing: -0.5px;
    }

    /* Card Component - Glassmorphism & Neon Glow */
    .nexus-card {
        background: linear-gradient(135deg, rgba(16, 35, 34, 0.7) 0%, rgba(8, 18, 18, 0.8) 100%);
        border: 1px solid #183331;
        border-radius: 16px;
        padding: 20px;
        backdrop-filter: blur(12px);
        box-shadow: 0 8px 32px 0 rgba(0, 0, 0, 0.37);
        transition: all 0.3s ease-in-out;
        position: relative;
        overflow: hidden;
    }

    .nexus-card:hover {
        border-color: #00f2c3;
        box-shadow: 0 0 20px rgba(0, 242, 195, 0.15);
        transform: translateY(-2px);
    }

    .nexus-card-active {
        background: linear-gradient(135deg, rgba(18, 48, 45, 0.9) 0%, rgba(10, 28, 27, 0.9) 100%);
        border: 1px solid #00f2c3 !important;
        box-shadow: 0 0 25px rgba(0, 242, 195, 0.25) !important;
    }

    .nexus-metric-title {
        color: #728c8a;
        font-size: 0.85rem;
        font-weight: 500;
        margin-bottom: 8px;
        text-transform: uppercase;
        letter-spacing: 0.5px;
    }

    .nexus-metric-value {
        color: #ffffff;
        font-size: 1.8rem;
        font-weight: 700;
        line-height: 1.2;
    }

    .nexus-badge-green {
        display: inline-block;
        background: rgba(0, 242, 195, 0.12);
        color: #00f2c3;
        padding: 3px 8px;
        border-radius: 20px;
        font-size: 0.75rem;
        font-weight: 600;
        margin-top: 8px;
    }

    .nexus-badge-red {
        display: inline-block;
        background: rgba(255, 75, 75, 0.12);
        color: #ff4b4b;
        padding: 3px 8px;
        border-radius: 20px;
        font-size: 0.75rem;
        font-weight: 600;
        margin-top: 8px;
    }

    /* Custom Table Row Status Pills */
    .status-pill-realtime {
        background: #0d3832;
        color: #00f2c3;
        border: 1px solid #00f2c3;
        padding: 4px 12px;
        border-radius: 20px;
        font-size: 0.75rem;
        font-weight: 600;
        display: inline-block;
    }

    .status-pill-recent {
        background: #112826;
        color: #4cd7c6;
        padding: 4px 12px;
        border-radius: 20px;
        font-size: 0.75rem;
        display: inline-block;
    }

    /* Primary Accent Button Styling */
    .stButton > button {
        background: linear-gradient(135deg, #00f2c3 0%, #00b894 100%) !important;
        color: #040a0a !important;
        font-weight: 700 !important;
        border-radius: 10px !important;
        border: none !important;
        padding: 10px 24px !important;
        box-shadow: 0 4px 15px rgba(0, 242, 195, 0.2) !important;
        transition: all 0.3s ease !important;
    }

    .stButton > button:hover {
        box-shadow: 0 6px 20px rgba(0, 242, 195, 0.4) !important;
        transform: translateY(-1px) !important;
    }

    /* Hide Default Streamlit Chrome Elements */
    #MainMenu {visibility: hidden;}
    footer {visibility: hidden;}
    header {visibility: hidden;}
    
    /* Scrollbar */
    ::-webkit-scrollbar {
        width: 6px;
        height: 6px;
    }
    ::-webkit-scrollbar-track {
        background: #050c0c;
    }
    ::-webkit-scrollbar-thumb {
        background: #142a28;
        border-radius: 3px;
    }
    ::-webkit-scrollbar-thumb:hover {
        background: #00f2c3;
    }
    </style>
""", unsafe_allow_html=True)

# Initialize Session State
if "raw_df" not in st.session_state:
    st.session_state.raw_df = None
if "norm_df" not in st.session_state:
    st.session_state.norm_df = None
if "alerts" not in st.session_state:
    st.session_state.alerts = []
if "triage_status" not in st.session_state:
    st.session_state.triage_status = {}
if "analyst_notes" not in st.session_state:
    st.session_state.analyst_notes = {}

def main():
    # --- SIDEBAR: SENTINEL NEXUS BRAND & NAV ---
    st.sidebar.markdown("""
        <div style="display: flex; align-items: center; gap: 12px; margin-bottom: 24px;">
            <div style="background: #00f2c3; width: 36px; height: 36px; border-radius: 10px; display: flex; align-items: center; justify-content: center; font-weight: 800; color: #050c0c; font-size: 1.2rem;">🛡️</div>
            <div>
                <h3 style="margin: 0; font-size: 1.1rem;">Sentinel Nexus</h3>
                <span style="font-size: 0.7rem; color: #00f2c3; letter-spacing: 1px;">AI-SOC PLATFORM</span>
            </div>
        </div>
    """, unsafe_allow_html=True)

    nav_option = st.sidebar.radio(
        "OVERVIEW",
        ["Dashboard", "Event Explorer", "Alert Queue", "Alert Investigation", "Reports & Export", "Settings / About"],
        label_visibility="collapsed"
    )

    st.sidebar.markdown("---")
    st.sidebar.markdown("<p style='font-size: 0.75rem; font-weight: 700; color: #516967; letter-spacing: 1px;'>OPERATIONS DATA</p>", unsafe_allow_html=True)

    data_source_mode = st.sidebar.radio("Load Mode", ["Sample Fixtures", "Upload Custom CSV"], label_visibility="collapsed")

    if data_source_mode == "Sample Fixtures":
        fixture_choice = st.sidebar.selectbox("Select Sample Log", ["sample_auth_logs.csv", "sample_web_logs.csv"])
        if st.sidebar.button("⚡ Load Telemetry Stream"):
            path = os.path.join("data", fixture_choice)
            df, err = load_csv_data(path)
            if err:
                st.sidebar.error(err)
            else:
                st.session_state.raw_df = df
                st.session_state.norm_df = normalize_events(df)
                st.session_state.alerts = run_all_detections(st.session_state.norm_df)
                st.sidebar.success(f"Ingested {len(df)} telemetry records")
    else:
        uploaded_file = st.sidebar.file_uploader("Upload Security CSV", type=["csv"])
        if uploaded_file is not None:
            df, err = load_csv_data(uploaded_file)
            if err:
                st.sidebar.error(err)
            else:
                st.session_state.raw_df = df
                st.session_state.norm_df = normalize_events(df)
                st.session_state.alerts = run_all_detections(st.session_state.norm_df)
                st.sidebar.success(f"Ingested {len(df)} records")

    # Sidebar Bottom Profile / System Status Banner (matching image)
    st.sidebar.markdown("<br><br>", unsafe_allow_html=True)
    ai_online = check_ollama_availability()
    ai_badge_color = "#00f2c3" if ai_online else "#ff4b4b"
    st.sidebar.markdown(f"""
        <div class="nexus-card" style="text-align: center; border-color: #122927; padding: 16px;">
            <div style="width: 48px; height: 48px; border-radius: 50%; background: #0f2d29; border: 2px solid #00f2c3; margin: 0 auto 10px auto; display: flex; align-items: center; justify-content: center; font-size: 1.2rem;">👤</div>
            <h4 style="margin: 0; color: #ffffff; font-size: 0.9rem;">SOC Analyst Mode</h4>
            <p style="font-size: 0.75rem; color: #627c7a; margin-top: 4px;">Local Engine Active</p>
            <div style="display: flex; align-items: center; justify-content: center; gap: 6px; margin-top: 10px;">
                <span style="width: 8px; height: 8px; border-radius: 50%; background-color: {ai_badge_color}; display: inline-block;"></span>
                <span style="font-size: 0.75rem; color: {ai_badge_color}; font-weight: 600;">Ollama AI: {'Active' if ai_online else 'Offline'}</span>
            </div>
        </div>
    """, unsafe_allow_html=True)

    # --- MAIN CONTENT AREA ---
    norm_df = st.session_state.norm_df
    alerts = st.session_state.alerts

    # Header Bar
    st.markdown("""
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px;">
            <div>
                <span style="color: #4e6866; font-size: 0.85rem;">🏠 > Dashboard</span>
                <h1 style="margin: 0; font-size: 1.6rem; font-weight: 700; color: #ffffff !important;">Real-Time Threat Intelligence Overview</h1>
            </div>
            <div style="display: flex; gap: 10px;">
                <span class="status-pill-realtime">🟢 REAL-TIME TELEMETRY</span>
            </div>
        </div>
    """, unsafe_allow_html=True)

    if nav_option == "Dashboard":
        # Metric Cards Row (Matching image 4-card layout with active gradient highlight)
        col1, col2, col3, col4 = st.columns(4)
        
        total_events = len(norm_df) if norm_df is not None else 0
        total_alerts = len(alerts)
        high_severity_count = len([a for a in alerts if a["severity"] in ["High", "Critical"]])
        
        with col1:
            st.markdown(f"""
                <div class="nexus-card">
                    <div class="nexus-metric-title">Critical Threats</div>
                    <div class="nexus-metric-value">{high_severity_count}</div>
                    <span class="nexus-badge-red">↑ Active Threats</span>
                </div>
            """, unsafe_allow_html=True)

        with col2:
            st.markdown(f"""
                <div class="nexus-card nexus-card-active">
                    <div class="nexus-metric-title" style="color: #00f2c3;">Active Alerts / IOCs</div>
                    <div class="nexus-metric-value" style="color: #00f2c3;">{total_alerts}</div>
                    <span class="nexus-badge-green">↑ Ingested In Last 24h</span>
                </div>
            """, unsafe_allow_html=True)

        with col3:
            st.markdown(f"""
                <div class="nexus-card">
                    <div class="nexus-metric-title">Ingested Events</div>
                    <div class="nexus-metric-value">{total_events}</div>
                    <span class="nexus-badge-green">✓ Telemetry Normal</span>
                </div>
            """, unsafe_allow_html=True)

        with col4:
            st.markdown(f"""
                <div class="nexus-card">
                    <div class="nexus-metric-title">AI SOC Assistant</div>
                    <div class="nexus-metric-value" style="font-size: 1.3rem;">{'Online' if ai_online else 'Offline'}</div>
                    <span class="{'nexus-badge-green' if ai_online else 'nexus-badge-red'}">{'Local Model Loaded' if ai_online else 'Rule-Engine Only'}</span>
                </div>
            """, unsafe_allow_html=True)

        st.markdown("<br>", unsafe_allow_html=True)

        # Charts Row (Line Graph + Severity Donut Chart matching UI inspiration)
        c1, c2 = st.columns([1.6, 1])

        with c1:
            st.markdown("<h3 style='font-size: 1.1rem; color: #ffffff !important; margin-bottom: 12px;'>Threat Trend by Severity</h3>", unsafe_allow_html=True)
            if norm_df is not None and not norm_df.empty:
                # High-fidelity dark neon line graph
                timeline_df = norm_df.groupby("timestamp").size().reset_index(name="event_count")
                fig_timeline = go.Figure()
                fig_timeline.add_trace(go.Scatter(
                    x=timeline_df["timestamp"], 
                    y=timeline_df["event_count"],
                    mode="lines+markers",
                    line=dict(color="#00f2c3", width=3, shape="spline"),
                    marker=dict(size=6, color="#00f2c3", symbol="circle"),
                    fill="tozeroy",
                    fillcolor="rgba(0, 242, 195, 0.08)"
                ))
                fig_timeline.update_layout(
                    paper_bgcolor="rgba(10, 24, 23, 0.8)",
                    plot_bgcolor="rgba(0, 0, 0, 0)",
                    margin=dict(l=20, r=20, t=20, b=20),
                    height=280,
                    xaxis=dict(showgrid=True, gridcolor="#132725", color="#57706d"),
                    yaxis=dict(showgrid=True, gridcolor="#132725", color="#57706d")
                )
                st.plotly_chart(fig_timeline, use_container_width=True)
            else:
                st.markdown("""
                    <div class="nexus-card" style="height: 280px; display: flex; align-items: center; justify-content: center; text-align: center;">
                        <p style="color: #4e6866;">Awaiting telemetry data... Load sample dataset from sidebar.</p>
                    </div>
                """, unsafe_allow_html=True)

        with c2:
            st.markdown("<h3 style='font-size: 1.1rem; color: #ffffff !important; margin-bottom: 12px;'>Severity Distribution</h3>", unsafe_allow_html=True)
            if alerts:
                alert_df = pd.DataFrame(alerts)
                sev_counts = alert_df["severity"].value_counts().reset_index()
                sev_counts.columns = ["severity", "count"]
                
                fig_sev = px.pie(
                    sev_counts, 
                    names="severity", 
                    values="count", 
                    hole=0.6,
                    color_discrete_sequence=["#00f2c3", "#00b894", "#124e46", "#ff4b4b"]
                )
                fig_sev.update_layout(
                    paper_bgcolor="rgba(10, 24, 23, 0.8)",
                    plot_bgcolor="rgba(0, 0, 0, 0)",
                    margin=dict(l=20, r=20, t=20, b=20),
                    height=280,
                    showlegend=True,
                    legend=dict(font=dict(color="#8ca5a2"))
                )
                st.plotly_chart(fig_sev, use_container_width=True)
            else:
                st.markdown("""
                    <div class="nexus-card" style="height: 280px; display: flex; align-items: center; justify-content: center; text-align: center;">
                        <p style="color: #4e6866;">No detection alerts active.</p>
                    </div>
                """, unsafe_allow_html=True)

        # Bottom Active Threat Stream Table (Matching dark sleek list in image)
        st.markdown("<h3 style='font-size: 1.1rem; color: #ffffff !important; margin-top: 10px; margin-bottom: 12px;'>Active Threat Detections</h3>", unsafe_allow_html=True)
        if alerts:
            table_df = pd.DataFrame(alerts)[["severity", "rule_id", "title", "entity", "time_window"]]
            st.dataframe(table_df, use_container_width=True)
        else:
            st.info("No active threat detections currently flagged.")

    elif nav_option == "Event Explorer":
        st.markdown("<h2 style='color: #ffffff !important;'>Event Explorer</h2>", unsafe_allow_html=True)
        st.markdown("Search, filter, and inspect normalized canonical log events.")
        if norm_df is not None and not norm_df.empty:
            search_query = st.text_input("🔍 Search telemetry logs (Username, IP, Action, Event ID)...")
            filtered_df = norm_df
            if search_query:
                filtered_df = norm_df[norm_df.apply(lambda row: row.astype(str).str.contains(search_query, case=False).any(), axis=1)]
            st.dataframe(filtered_df, use_container_width=True)
        else:
            st.info("No event logs loaded in current session.")

    elif nav_option == "Alert Queue":
        st.markdown("<h2 style='color: #ffffff !important;'>Alert Queue</h2>", unsafe_allow_html=True)
        st.markdown("Review deterministic detection alerts sorted by severity and timestamp.")
        if alerts:
            alert_df = pd.DataFrame(alerts)
            st.dataframe(alert_df[["rule_id", "severity", "title", "entity", "time_window"]], use_container_width=True)
        else:
            st.info("No detection alerts triggered.")

    elif nav_option == "Alert Investigation":
        st.markdown("<h2 style='color: #ffffff !important;'>Alert Investigation Workspace</h2>", unsafe_allow_html=True)
        st.markdown("Deep dive into alert rationale, supporting evidence events, and session-level analyst triage notes.")
        if alerts:
            alert_titles = [f"{a['rule_id']} - {a['title']} ({a['entity']})" for a in alerts]
            selected_title = st.selectbox("Select Alert to Investigate", alert_titles)
            selected_alert = next((a for a in alerts if f"{a['rule_id']} - {a['title']} ({a['entity']})" == selected_title), None)
            
            if selected_alert:
                st.markdown(f"### Rationale: {selected_alert['rationale']}")
                st.info(f"**Time Window**: {selected_alert['time_window']} | **Severity**: {selected_alert['severity']}")
                
                supporting_df = correlate_events_for_alert(selected_alert, norm_df)
                st.subheader("Supporting Evidence Events")
                st.dataframe(supporting_df, use_container_width=True)
                
                st.markdown("---")
                st.subheader("🤖 Advisory AI Assistant (Ollama)")
                st.markdown("Optional local LLM analysis of sanitized supporting evidence.")
                
                if st.button("Generate AI Evidence Summary"):
                    with st.spinner("Querying local Ollama model..."):
                        ai_summary = query_ollama_advisory(selected_alert, supporting_df)
                        st.markdown(ai_summary)
                
                st.markdown("---")
                st.subheader("Analyst Triage & Notes")
                alert_id_key = f"{selected_alert['rule_id']}_{selected_alert['entity']}"
                current_status = st.session_state.triage_status.get(alert_id_key, "Open")
                new_status = st.selectbox("Set Triage Status", ["Open", "Investigating", "Closed"], index=["Open", "Investigating", "Closed"].index(current_status))
                st.session_state.triage_status[alert_id_key] = new_status
                
                notes = st.text_area("Investigation Notes", value=st.session_state.analyst_notes.get(alert_id_key, ""))
                if st.button("Save Notes"):
                    st.session_state.analyst_notes[alert_id_key] = notes
                    st.success("Investigation notes saved to session state!")
        else:
            st.info("No alerts available for investigation.")

    elif nav_option == "Reports & Export":
        st.markdown("<h2 style='color: #ffffff !important;'>Reports & Export</h2>", unsafe_allow_html=True)
        st.markdown("Export filtered datasets and generate structured Markdown incident summary briefs.")
        if norm_df is not None and not norm_df.empty:
            col1, col2 = st.columns(2)
            with col1:
                csv_data = export_dataframe_to_csv(norm_df)
                st.download_button("Download Normalized Events (CSV)", csv_data, "normalized_events.csv", "text/csv")
            with col2:
                json_data = export_alerts_to_json(alerts)
                st.download_button("Download Detection Alerts (JSON)", json_data, "detection_alerts.json", "application/json")
            
            if alerts:
                st.markdown("---")
                st.subheader("Incident Summary Markdown Brief")
                selected_alert_idx = st.selectbox("Select Alert for Report", range(len(alerts)), format_func=lambda i: f"{alerts[i]['rule_id']} - {alerts[i]['entity']}")
                chosen_alert = alerts[selected_alert_idx]
                supp_df = correlate_events_for_alert(chosen_alert, norm_df)
                md_summary = generate_markdown_incident_summary(chosen_alert, supp_df)
                st.text_area("Markdown Output", md_summary, height=250)
                st.download_button("Download Incident Summary (Markdown)", md_summary.encode('utf-8'), f"incident_{chosen_alert['rule_id']}.md", "text/markdown")
        else:
            st.info("No data available to export.")

    elif nav_option == "Settings / About":
        st.markdown("<h2 style='color: #ffffff !important;'>Settings & System Information</h2>", unsafe_allow_html=True)
        st.markdown("**Sentinel Nexus AI-SOC Engine v0.1.0**")
        st.markdown("Designed for local-first defensive cybersecurity analytics, transparent rule evaluations, and safe log triage.")
        st.markdown("---")
        st.subheader("Active Detection Rule Thresholds")
        st.code("AUTH-001: 5 failures / 5 minutes\nWEB-001: 3 requests / 5 minutes", language="yaml")

if __name__ == "__main__":
    main()