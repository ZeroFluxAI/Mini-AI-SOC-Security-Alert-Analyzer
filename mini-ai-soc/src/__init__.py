import streamlit as st

# Page Configuration
st.set_page_config(
    page_title="Mini AI-SOC | Security Alert Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS for Dark Command-Center Theme & Security Aesthetics
st.markdown("""
    <style>
    .main {
        background-color: #0e1117;
        color: #c9d1d9;
    }
    .stSidebar {
        background-color: #161b22;
    }
    h1, h2, h3 {
        color: #58a6ff !important;
        font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
    }
    .metric-card {
        background-color: #21262d;
        border: 1px solid #30363d;
        padding: 15px;
        border-radius: 6px;
        text-align: center;
    }
    </style>
""", unsafe_allow_html=True)

def main():
    # Sidebar Navigation
    st.sidebar.title("🛡️ Mini AI-SOC")
    st.sidebar.markdown("---")
    
    nav_option = st.sidebar.radio(
        "Navigation",
        ["Overview", "Event Explorer", "Alert Queue", "Alert Investigation", "Reports & Export", "Settings / About"]
    )
    
    st.sidebar.markdown("---")
    st.sidebar.info("Status: Operational (Local Mode)\nEngine: Deterministic Rule-Based")

    # Main Content Area based on Navigation
    if nav_option == "Overview":
        st.title("Operations Overview")
        st.markdown("Welcome to the **Mini AI-SOC** security telemetry dashboard. Below is the current high-level security posture summary.")
        
        # KPI Metrics Row
        col1, col2, col3, col4 = st.columns(4)
        with col1:
            st.markdown('<div class="metric-card"><h3>0</h3><p>Total Events</p></div>', unsafe_allow_html=True)
        with col2:
            st.markdown('<div class="metric-card"><h3>0</h3><p>Active Alerts</p></div>', unsafe_allow_html=True)
        with col3:
            st.markdown('<div class="metric-card"><h3>0</h3><p>High Severity</p></div>', unsafe_allow_html=True)
        with col4:
            st.markdown('<div class="metric-card"><h3>Offline</h3><p>Ollama AI Status</p></div>', unsafe_allow_html=True)
            
        st.markdown("---")
        st.subheader("Data Source Status")
        st.warning("No security logs loaded yet. Please upload a CSV dataset or load the bundled sample fixtures to begin analysis.")

    elif nav_option == "Event Explorer":
        st.title("Event Explorer")
        st.markdown("Search, filter, and inspect normalized canonical log events.")
        st.info("Awaiting ingested log data...")

    elif nav_option == "Alert Queue":
        st.title("Alert Queue")
        st.markdown("Review deterministic detection alerts sorted by severity and timestamp.")
        st.info("No detection alerts generated yet.")

    elif nav_option == "Alert Investigation":
        st.title("Alert Investigation Workspace")
        st.markdown("Deep dive into alert rationale, supporting evidence events, and session-level analyst triage notes.")
        st.info("Select an alert from the Alert Queue to start an investigation.")

    elif nav_option == "Reports & Export":
        st.title("Reports & Export")
        st.markdown("Export filtered datasets and generate structured Markdown incident summary briefs.")
        st.info("No active analysis session to export.")

    elif nav_option == "Settings / About":
        st.title("Settings & System Information")
        st.markdown("**Mini AI-SOC Prototype v0.1.0**")
        st.markdown("Designed for local-first defensive cybersecurity analytics, transparent rule evaluations, and safe log triage.")
        st.markdown("---")
        st.subheader("Active Thresholds")
        st.code("AUTH-001: 5 failures / 5 minutes\nAUTH-002: 8 failures across 4+ accounts / 10 minutes", language="yaml")

if __name__ == "__main__":
    main()
    