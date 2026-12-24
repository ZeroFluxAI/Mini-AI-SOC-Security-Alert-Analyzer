from io import BytesIO

import pandas as pd

from src.detections import (
    evaluate_auth_001_repeated_failures,
    evaluate_web_001_error_burst,
)
from src.ingest import MANDATORY_COLUMNS, load_csv_data
from src.normalize import normalize_events, parse_timestamp, validate_ip
from src.reporting import export_dataframe_to_csv, generate_markdown_incident_summary


def csv_bytes(rows, headers=None):
    columns = headers or MANDATORY_COLUMNS
    lines = [",".join(columns)]
    lines.extend(",".join(str(row.get(column, "")) for column in columns) for row in rows)
    return BytesIO(("\n".join(lines)).encode())


def row(**updates):
    item = dict(
        timestamp="2026-12-01T00:00:00Z", event_id="e1", source_type="auth",
        event_type="login_failure", source_ip="192.0.2.10", username="alice",
        host="auth-01", action="SSH login", result="failure", raw_message="denied",
    )
    item.update(updates)
    return item


def test_csv_header_whitespace_is_normalized_before_validation():
    stream = BytesIO(b" timestamp , event_id , source_type , event_type , source_ip , username , host , action , result , raw_message\n"
                     b"2026-12-01T00:00:00Z,e1,auth,login_failure,192.0.2.10,alice,auth-01,ssh,failure,denied")
    frame, error = load_csv_data(stream)
    assert error is None
    assert list(frame.columns) == MANDATORY_COLUMNS


def test_csv_row_limit_is_enforced():
    payload = csv_bytes([row(), row(event_id="e2")])
    frame, error = load_csv_data(payload, max_rows=1)
    assert frame is None
    assert "row count" in error


def test_csv_file_size_is_enforced():
    frame, error = load_csv_data(BytesIO(b"x" * (1024 * 1024 + 1)), max_file_size_mb=1)
    assert frame is None
    assert "File size exceeds" in error


def test_invalid_timestamps_are_not_replaced_with_epoch():
    assert parse_timestamp("not-a-time") is None


def test_invalid_ip_is_replaced_with_unknown():
    assert validate_ip("999.999.999.999") == "unknown"


def test_normalization_assigns_missing_and_duplicate_ids():
    frame = pd.DataFrame([row(event_id=""), row(event_id="e1")])
    normalized = normalize_events(frame)
    assert normalized["event_id"].is_unique
    assert all(normalized["event_id"])


def test_auth_detection_excludes_invalid_timestamps():
    frame = pd.DataFrame([
        row(event_id=f"e{i}", timestamp="invalid") for i in range(5)
    ])
    assert evaluate_auth_001_repeated_failures(normalize_events(frame)) == []


def test_auth_detection_finds_burst_in_window():
    frame = pd.DataFrame([
        row(event_id=f"e{i}", timestamp=f"2026-12-01T00:0{i}:00Z")
        for i in range(5)
    ])
    alerts = evaluate_auth_001_repeated_failures(normalize_events(frame))
    assert len(alerts) == 1
    assert len(alerts[0]["supporting_events"]) == 5


def test_web_detection_only_counts_failed_requests():
    frame = pd.DataFrame([
        row(
            event_id=f"e{i}", source_type="web", event_type="http_request",
            result="success" if i == 0 else "failure", username="",
            source_ip="203.0.113.8",
            timestamp=f"2026-12-01T00:0{i}:00Z",
        )
        for i in range(3)
    ])
    alerts = evaluate_web_001_error_burst(normalize_events(frame), threshold=3)
    assert alerts == []


def test_csv_export_neutralizes_whitespace_prefixed_formula():
    frame = pd.DataFrame({"value": [" =1+1", "normal"]})
    exported = export_dataframe_to_csv(frame).decode()
    assert "' =1+1" in exported


def test_markdown_report_escapes_table_delimiters():
    alert = {"rule_id": "TEST", "title": "Test", "severity": "Low"}
    evidence = pd.DataFrame([{
        "timestamp": "now", "event_id": "e1", "source_ip": "1.2.3.4",
        "action": "GET /x|y", "result": "failure",
    }])
    report = generate_markdown_incident_summary(alert, evidence)
    assert "GET /x\\|y" in report


def test_markdown_report_escapes_untrusted_html_and_link_syntax():
    alert = {
        "rule_id": "TEST",
        "title": "<img src=x onerror=alert(1)> [click](javascript:alert(1))",
        "severity": "High",
        "rationale": "<script>alert(1)</script>",
    }
    evidence = pd.DataFrame([{
        "timestamp": "now", "event_id": "e1", "source_ip": "1.2.3.4",
        "action": "<svg onload=alert(1)>|[open](javascript:x)",
        "result": "failure",
    }])
    report = generate_markdown_incident_summary(alert, evidence)
    assert "<img" not in report
    assert "<script>" not in report
    assert "<svg" not in report
    assert "&lt;img" in report
    assert r"\[click\]" in report
    assert r"\|" in report


def test_markdown_report_caps_rendered_evidence_rows():
    evidence = pd.DataFrame({
        "timestamp": ["now"] * 1001,
        "event_id": [f"event-{index}" for index in range(1001)],
        "source_ip": ["192.0.2.1"] * 1001,
        "action": ["login"] * 1001,
        "result": ["failure"] * 1001,
    })
    report = generate_markdown_incident_summary(
        {"rule_id": "TEST", "title": "Large evidence set"}, evidence,
    )
    assert "Showing the first 1000 of 1001 supporting events" in report
    assert "event-999" in report
    assert "event-1000" not in report
