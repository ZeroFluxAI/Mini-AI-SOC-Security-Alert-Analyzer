# Local Demo Script

1. Install the dashboard dependencies from this directory using `python -m pip install -r requirements.txt`.
2. Start the UI with `python -m streamlit run app.py`.
3. Select **Sample Fixtures** and load `sample_auth_logs.csv`.
4. Review the AUTH-001 candidate and inspect its supporting evidence.
5. Select `sample_web_logs.csv` and review the WEB-001 failed-request burst.
6. Open Reports & Export and export the normalized events and alert JSON.
7. If a loopback Ollama service and the `minisoc-ai` model are configured, request an advisory summary; otherwise confirm that deterministic analysis remains available.

Explain during the demo that these are static sample CSV records, not live telemetry. Do not present the interface as an operational SOC or use real production logs.
