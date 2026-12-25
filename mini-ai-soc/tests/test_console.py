import importlib.util
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest


CONSOLE_PATH = Path(__file__).resolve().parents[1] / "console.py"
SPEC = importlib.util.spec_from_file_location("minisoc_console", CONSOLE_PATH)
CONSOLE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CONSOLE)
validate_api_url = CONSOLE.validate_api_url


def test_console_accepts_loopback_http_and_remote_https():
    assert validate_api_url("http://127.0.0.1:8765/") == "http://127.0.0.1:8765"
    assert validate_api_url("https://soc.example.org") == "https://soc.example.org"


def test_console_rejects_remote_plain_http_and_embedded_credentials():
    with pytest.raises(ValueError, match="HTTPS"):
        validate_api_url("http://soc.example.org:8765")
    with pytest.raises(ValueError, match="without credentials"):
        embedded_credentials_url = "https://" + "analyst" + ":" + "secret" + "@soc.example.org"
        validate_api_url(embedded_credentials_url)


def test_api_console_starts_without_connecting_or_exceptions():
    app = AppTest.from_file(str(CONSOLE_PATH), default_timeout=10).run()
    assert not app.exception
    assert any("Start the Mini SOC API" in item.value for item in app.info)


class FakeResponse:
    def __init__(self, body: bytes, status_code: int = 200, headers=None):
        self.body = body
        self.status_code = status_code
        self.headers = headers or {"Content-Length": str(len(body))}
        self.reason = "OK" if status_code < 400 else "Forbidden"

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        return False

    def iter_content(self, chunk_size=65_536):
        yield self.body


def test_api_request_keeps_key_in_header_and_disables_redirects():
    from unittest.mock import patch

    body = b'{"subject":"soc-analyst","role":"analyst"}'
    with patch.object(
        CONSOLE.requests.Session, "request", return_value=FakeResponse(body)
    ) as request:
        result = CONSOLE.api_request(
            "http://127.0.0.1:8765", "a" * 32, "GET", "/api/v1/me"
        )
    assert result == {"subject": "soc-analyst", "role": "analyst"}
    assert request.call_args.args[1] == "http://127.0.0.1:8765/api/v1/me"
    assert request.call_args.kwargs["headers"]["X-SOC-Token"] == "a" * 32
    assert request.call_args.kwargs["allow_redirects"] is False


def test_api_request_rejects_oversized_responses_and_http_errors():
    from unittest.mock import patch

    oversized = FakeResponse(
        b"", headers={"Content-Length": str(CONSOLE.MAX_RESPONSE_BYTES + 1)}
    )
    with patch.object(CONSOLE.requests.Session, "request", return_value=oversized):
        with pytest.raises(ValueError, match="8 MiB"):
            CONSOLE.api_request(
                "http://127.0.0.1:8765", "a" * 32, "GET", "/api/v1/events"
            )

    denied = FakeResponse(b'{"detail":"insufficient role"}', status_code=403)
    with patch.object(CONSOLE.requests.Session, "request", return_value=denied):
        with pytest.raises(RuntimeError, match="HTTP 403"):
            CONSOLE.api_request(
                "http://127.0.0.1:8765", "v" * 32, "GET", "/api/v1/assets"
            )


def test_api_console_connects_and_loads_read_only_dashboard():
    from unittest.mock import patch

    class HealthResponse:
        status_code = 200
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, traceback):
            return False

        @staticmethod
        def iter_content(chunk_size=4096):
            yield b'{"authentication_configured":true}'

        @staticmethod
        def raise_for_status():
            return None

        @staticmethod
        def json():
            return {"authentication_configured": True}

    def response_for(url):
        if url.endswith("/api/v1/me"):
            return {"subject": "read-only", "role": "viewer"}
        return []

    def request_mock(method, url, **kwargs):
        import json

        return FakeResponse(json.dumps(response_for(url)).encode("utf-8"))

    app = AppTest.from_file(str(CONSOLE_PATH), default_timeout=10).run()
    app.session_state["minisoc_connected"] = True
    app.text_input[0].set_value("http://127.0.0.1:8765")
    app.text_input[1].set_value("v" * 32)
    with patch.object(CONSOLE.requests.Session, "get", return_value=HealthResponse()), patch.object(
        CONSOLE.requests.Session, "request", side_effect=request_mock
    ):
        app.run()
    assert not app.exception
    assert any("read-only (viewer)" in item.value for item in app.caption)
    assert any("Viewer role: data is read-only" in item.value for item in app.info)


def test_analyst_console_enables_and_submits_asset_write_action():
    from unittest.mock import patch

    class HealthResponse:
        status_code = 200
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, traceback):
            return False

        @staticmethod
        def iter_content(chunk_size=4096):
            yield b'{"authentication_configured":true}'

        @staticmethod
        def raise_for_status():
            return None

        @staticmethod
        def json():
            return {"authentication_configured": True}

    calls = []

    def request_mock(method, url, **kwargs):
        import json

        calls.append((method, url, kwargs.get("json")))
        if url.endswith("/api/v1/me"):
            body = {"subject": "soc-analyst", "role": "analyst"}
        elif method == "POST" and url.endswith("/api/v1/assets"):
            body = {"asset_id": "asset-created-001"}
        else:
            body = []
        return FakeResponse(json.dumps(body).encode("utf-8"))

    app = AppTest.from_file(str(CONSOLE_PATH), default_timeout=10).run()
    app.session_state["minisoc_connected"] = True
    app.text_input[0].set_value("http://127.0.0.1:8765")
    app.text_input[1].set_value("n" * 32)
    with patch.object(CONSOLE.requests.Session, "get", return_value=HealthResponse()), patch.object(
        CONSOLE.requests.Session, "request", side_effect=request_mock
    ):
        app.run()
        asset_name = next(item for item in app.text_input if item.label == "Asset name")
        asset_name.set_value("Test Linux Server")
        submit = next(item for item in app.button if item.label == "Register asset")
        assert submit.disabled is False
        submit.click().run()

    assert not app.exception
    assert any(
        method == "POST" and url.endswith("/api/v1/assets")
        and payload["name"] == "Test Linux Server"
        for method, url, payload in calls
    )
    assert any("Registered asset asset-created-001" in item.value for item in app.success)


def test_console_loads_passive_ot_flows_and_zone_topology():
    from unittest.mock import patch

    class HealthResponse:
        status_code = 200
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, traceback):
            return False

        @staticmethod
        def iter_content(chunk_size=4096):
            yield b'{"authentication_configured":true}'

        @staticmethod
        def raise_for_status():
            return None

        @staticmethod
        def json():
            return {"authentication_configured": True}

    requested = []

    def request_mock(method, url, **kwargs):
        import json

        requested.append(url)
        if url.endswith("/api/v1/me"):
            body = {"subject": "viewer-ot", "role": "viewer"}
        else:
            body = []
        return FakeResponse(json.dumps(body).encode("utf-8"))

    app = AppTest.from_file(str(CONSOLE_PATH), default_timeout=10).run()
    app.session_state["minisoc_connected"] = True
    app.text_input[0].set_value("http://127.0.0.1:8765")
    app.text_input[1].set_value("v" * 32)
    with patch.object(CONSOLE.requests.Session, "get", return_value=HealthResponse()), patch.object(
        CONSOLE.requests.Session, "request", side_effect=request_mock
    ):
        app.run()

    assert not app.exception
    assert any(url.endswith("/api/v1/ot/flows?limit=500") for url in requested)
    assert any(url.endswith("/api/v1/ot/topology?limit=1000") for url in requested)
    assert any(url.endswith("/api/v1/ot/logs?limit=500") for url in requested)
    assert any(url.endswith("/api/v1/detections/catalog") for url in requested)
    assert any("criticality-unassessed" in item.value for item in app.warning)


def test_console_loads_detection_catalog_and_selected_alert_timeline():
    from unittest.mock import patch

    class HealthResponse:
        status_code = 200
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, traceback):
            return False

        @staticmethod
        def iter_content(chunk_size=4096):
            yield b'{"authentication_configured":true}'

        @staticmethod
        def raise_for_status():
            return None

        @staticmethod
        def json():
            return {"authentication_configured": True}

    alert_id = "11111111-1111-4111-8111-111111111111"
    event_id = "22222222-2222-4222-8222-222222222222"
    requested = []

    def request_mock(method, url, **kwargs):
        import json

        requested.append(url)
        if url.endswith("/api/v1/me"):
            body = {"subject": "timeline-analyst", "role": "analyst"}
        elif url.endswith("/api/v1/alerts?limit=500"):
            body = [{
                "alert": {
                    "alert_id": alert_id,
                    "rule_id": "MINISOC-AUTH-002",
                    "title": "Successful authentication after repeated failures",
                    "severity": "high", "host": "workstation-01",
                    "event_ids": [event_id],
                },
                "status": "new", "version": 1, "updated_by": "",
            }]
        elif url.endswith(f"/api/v1/alerts/{alert_id}/timeline"):
            body = [{
                "event_id": event_id, "observed_at": "2026-12-22T10:00:00+00:00",
                "source": "collector-01", "source_type": "syslog",
                "event_type": "authentication.failed", "severity": "medium",
                "host": "workstation-01", "message": "Authentication failure",
            }]
        else:
            body = []
        return FakeResponse(json.dumps(body).encode("utf-8"))

    app = AppTest.from_file(str(CONSOLE_PATH), default_timeout=10).run()
    app.session_state["minisoc_connected"] = True
    app.text_input[0].set_value("http://127.0.0.1:8765")
    app.text_input[1].set_value("a" * 32)
    with patch.object(CONSOLE.requests.Session, "get", return_value=HealthResponse()), patch.object(
        CONSOLE.requests.Session, "request", side_effect=request_mock
    ):
        app.run()

    assert not app.exception
    assert any(url.endswith(f"/api/v1/alerts/{alert_id}/timeline") for url in requested)
    assert any("Original evidence events linked to this alert" in item.value for item in app.markdown)


def test_analyst_console_requests_optional_local_ai_advisory():
    from unittest.mock import patch

    class HealthResponse:
        status_code = 200
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, traceback):
            return False

        @staticmethod
        def iter_content(chunk_size=4096):
            yield b'{"authentication_configured":true}'

        @staticmethod
        def raise_for_status():
            return None

        @staticmethod
        def json():
            return {"authentication_configured": True}

    alert_id = "11111111-1111-4111-8111-111111111111"
    calls = []

    def request_mock(method, url, **kwargs):
        import json

        calls.append((method, url))
        if url.endswith("/api/v1/me"):
            body = {"subject": "ai-analyst", "role": "analyst"}
        elif url.endswith("/api/v1/alerts?limit=500"):
            body = [{
                "alert": {
                    "alert_id": alert_id, "rule_id": "MINISOC-AUTH-001",
                    "title": "Repeated failed authentication attempts",
                    "severity": "high", "host": "workstation-01", "event_ids": [],
                },
                "status": "new", "version": 1, "updated_by": "",
            }]
        elif url.endswith(f"/api/v1/alerts/{alert_id}/timeline"):
            body = []
        elif url.endswith(f"/api/v1/alerts/{alert_id}/ai-advisory"):
            body = {
                "alert_id": alert_id, "model": "minisoc-ai",
                "advisory": "Observed evidence: repeated failures. Data gaps: none supplied.",
                "evidence_event_count": 0, "advisory_only": True,
            }
        else:
            body = []
        return FakeResponse(json.dumps(body).encode("utf-8"))

    app = AppTest.from_file(str(CONSOLE_PATH), default_timeout=10).run()
    app.session_state["minisoc_connected"] = True
    app.text_input[0].set_value("http://127.0.0.1:8765")
    app.text_input[1].set_value("a" * 32)
    with patch.object(CONSOLE.requests.Session, "get", return_value=HealthResponse()), patch.object(
        CONSOLE.requests.Session, "request", side_effect=request_mock
    ):
        app.run()
        button = next(item for item in app.button if item.label == "Generate local AI advisory")
        assert button.disabled is False
        button.click().run()

    assert not app.exception
    assert any(url.endswith(f"/api/v1/alerts/{alert_id}/ai-advisory") for _, url in calls)
    assert any("Observed evidence: repeated failures" in item.value for item in app.markdown)


def test_analyst_console_appends_incident_note_and_loads_case_report():
    from unittest.mock import patch

    class HealthResponse:
        status_code = 200
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, traceback):
            return False

        @staticmethod
        def iter_content(chunk_size=4096):
            yield b'{"authentication_configured":true}'

        @staticmethod
        def raise_for_status():
            return None

        @staticmethod
        def json():
            return {"authentication_configured": True}

    incident_id = "33333333-3333-4333-8333-333333333333"
    calls = []

    def request_mock(method, url, **kwargs):
        import json

        calls.append((method, url, kwargs.get("json")))
        if url.endswith("/api/v1/me"):
            body = {"subject": "case-analyst", "role": "analyst"}
        elif url.endswith("/api/v1/incidents?limit=500"):
            body = [{
                "incident_id": incident_id, "title": "Test case",
                "severity": "high", "status": "investigating",
                "assigned_to": "analyst-1", "version": 2, "updated_at": "2026-12-24T09:00:00Z",
            }]
        elif url.endswith(f"/api/v1/incidents/{incident_id}/activity"):
            body = [{
                "occurred_at": "2026-12-24T09:00:00Z", "actor": "analyst-1",
                "action": "incident.created", "details": {"title": "Test case"},
            }]
        elif url.endswith(f"/api/v1/incidents/{incident_id}/report"):
            body = {"incident": {"incident_id": incident_id}, "activity": [], "exported_at": "2026-12-24T09:00:00Z"}
        elif method == "POST" and url.endswith(f"/api/v1/incidents/{incident_id}/notes"):
            body = {"action": "incident.note_added", "details": kwargs.get("json", {})}
        else:
            body = []
        return FakeResponse(json.dumps(body).encode("utf-8"))

    app = AppTest.from_file(str(CONSOLE_PATH), default_timeout=10).run()
    app.session_state["minisoc_connected"] = True
    app.text_input[0].set_value("http://127.0.0.1:8765")
    app.text_input[1].set_value("a" * 32)
    with patch.object(CONSOLE.requests.Session, "get", return_value=HealthResponse()), patch.object(
        CONSOLE.requests.Session, "request", side_effect=request_mock
    ):
        app.run()
        note = next(item for item in app.text_area if item.label == "Add an analyst case note")
        note.set_value("Confirmed with the system owner.")
        submit = next(item for item in app.button if item.label == "Append case note")
        assert submit.disabled is False
        submit.click().run()

    assert not app.exception
    assert any(url.endswith(f"/api/v1/incidents/{incident_id}/report") for _, url, _ in calls)
    assert any(
        method == "POST" and url.endswith(f"/api/v1/incidents/{incident_id}/notes")
        and payload == {"body": "Confirmed with the system owner."}
        for method, url, payload in calls
    )


def test_console_records_playbook_approval_without_executing_action():
    from unittest.mock import patch

    class HealthResponse:
        status_code = 200
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, traceback):
            return False

        @staticmethod
        def iter_content(chunk_size=4096):
            yield b'{"authentication_configured":true}'

        @staticmethod
        def raise_for_status():
            return None

        @staticmethod
        def json():
            return {"authentication_configured": True}

    incident_id = "44444444-4444-4444-8444-444444444444"
    calls = []

    def request_mock(method, url, **kwargs):
        import json

        calls.append((method, url, kwargs.get("json")))
        if url.endswith("/api/v1/me"):
            body = {"subject": "playbook-analyst", "role": "analyst"}
        elif url.endswith("/api/v1/incidents?limit=500"):
            body = [{
                "incident_id": incident_id, "title": "OT anomaly case",
                "severity": "high", "status": "investigating",
                "assigned_to": "engineer", "version": 1, "updated_at": "2026-12-24T09:00:00Z",
            }]
        elif url.endswith("/api/v1/playbooks"):
            body = [{
                "playbook_id": "ot-anomaly-review", "title": "Industrial OT anomaly review",
                "summary": "Review passive OT evidence only.",
                "steps": [{
                    "step_id": "ot-change-approval", "title": "Consider an OT change",
                    "guidance": "Only authorized OT staff may consider site changes.",
                    "approval_required": True, "manual_only": True,
                }],
            }]
        elif url.endswith(f"/api/v1/incidents/{incident_id}/activity"):
            body = []
        elif url.endswith(f"/api/v1/incidents/{incident_id}/report"):
            body = {"incident": {"incident_id": incident_id}, "activity": [], "exported_at": "2026-12-24T09:00:00Z"}
        elif method == "POST" and url.endswith(f"/api/v1/incidents/{incident_id}/playbook-approvals"):
            body = {"action": "incident.playbook_approval_recorded", "details": {"decision": "approved"}}
        else:
            body = []
        return FakeResponse(json.dumps(body).encode("utf-8"))

    app = AppTest.from_file(str(CONSOLE_PATH), default_timeout=10).run()
    app.session_state["minisoc_connected"] = True
    app.text_input[0].set_value("http://127.0.0.1:8765")
    app.text_input[1].set_value("a" * 32)
    with patch.object(CONSOLE.requests.Session, "get", return_value=HealthResponse()), patch.object(
        CONSOLE.requests.Session, "request", side_effect=request_mock
    ):
        app.run()
        rationale = next(item for item in app.text_area if item.label == "Approval rationale")
        rationale.set_value("Approved for OT engineering review only.")
        submit = next(item for item in app.button if item.label == "Record approval decision")
        submit.click().run()

    assert not app.exception
    assert any(
        method == "POST" and url.endswith(f"/api/v1/incidents/{incident_id}/playbook-approvals")
        and payload["decision"] == "approved"
        for method, url, payload in calls
    )
    assert any("no action was executed" in item.value for item in app.success)


def test_analyst_console_imports_asset_linked_finding():
    from unittest.mock import patch

    class HealthResponse:
        status_code = 200
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, traceback):
            return False

        @staticmethod
        def iter_content(chunk_size=4096):
            yield b'{"authentication_configured":true}'

        @staticmethod
        def raise_for_status():
            return None

        @staticmethod
        def json():
            return {"authentication_configured": True}

    asset_id = "55555555-5555-4555-8555-555555555555"
    calls = []

    def request_mock(method, url, **kwargs):
        import json

        calls.append((method, url, kwargs.get("json")))
        if url.endswith("/api/v1/me"):
            body = {"subject": "findings-analyst", "role": "analyst"}
        elif url.endswith("/api/v1/assets?limit=500"):
            body = [{
                "asset_id": asset_id, "name": "Linux server", "environment": "it",
                "criticality": "high",
            }]
        elif method == "POST" and url.endswith("/api/v1/findings/import"):
            body = {"accepted": 1, "duplicates": 0, "finding_ids": ["66666666-6666-4666-8666-666666666666"]}
        else:
            body = []
        return FakeResponse(json.dumps(body).encode("utf-8"))

    app = AppTest.from_file(str(CONSOLE_PATH), default_timeout=10).run()
    app.session_state["minisoc_connected"] = True
    app.text_input[0].set_value("http://127.0.0.1:8765")
    app.text_input[1].set_value("a" * 32)
    with patch.object(CONSOLE.requests.Session, "get", return_value=HealthResponse()), patch.object(
        CONSOLE.requests.Session, "request", side_effect=request_mock
    ):
        app.run()
        title = next(item for item in app.text_input if item.label == "Finding title")
        title.set_value("SSH configuration baseline deviation")
        submit = next(item for item in app.button if item.label == "Import finding")
        assert submit.disabled is False
        submit.click().run()

    assert not app.exception
    assert any(
        method == "POST" and url.endswith("/api/v1/findings/import")
        and payload["findings"][0]["asset_id"] == asset_id
        for method, url, payload in calls
    )
    assert any("Finding import accepted: 1 new" in item.value for item in app.success)


def test_console_renders_collector_health_and_filters_ot_flow_records():
    from datetime import datetime, timezone
    from unittest.mock import patch

    class HealthResponse:
        status_code = 200
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, traceback):
            return False

        @staticmethod
        def iter_content(chunk_size=4096):
            yield b'{"authentication_configured":true}'

        @staticmethod
        def raise_for_status():
            return None

        @staticmethod
        def json():
            return {"authentication_configured": True}

    requested = []

    def request_mock(method, url, **kwargs):
        import json

        requested.append(url)
        if url.endswith("/api/v1/me"):
            body = {"subject": "ot-viewer", "role": "viewer"}
        elif url.endswith("/api/v1/ot/flows?limit=500"):
            body = [{
                "sensor_id": "sensor-01", "protocol": "modbus_tcp",
                "flow": {
                    "observed_at": datetime.now(timezone.utc).isoformat(),
                    "source_ip": "192.0.2.10", "source_port": 50000,
                    "destination_ip": "192.0.2.20", "destination_port": 502,
                    "source_zone": "IT", "destination_zone": "OT",
                    "packet_count": 10, "byte_count": 900,
                },
            }]
        elif url.endswith("/api/v1/collectors/health"):
            body = [{
                "collector_id": "77777777-7777-4777-8777-777777777777",
                "subject": "sensor-01", "name": "OT passive sensor",
                "site": "Plant-A", "status": "active",
                "last_seen_at": "2026-12-24T08:00:00Z", "has_heartbeat": True,
            }]
        else:
            body = []
        return FakeResponse(json.dumps(body).encode("utf-8"))

    app = AppTest.from_file(str(CONSOLE_PATH), default_timeout=10).run()
    app.session_state["minisoc_connected"] = True
    app.text_input[0].set_value("http://127.0.0.1:8765")
    app.text_input[1].set_value("v" * 32)
    with patch.object(CONSOLE.requests.Session, "get", return_value=HealthResponse()), patch.object(
        CONSOLE.requests.Session, "request", side_effect=request_mock
    ):
        app.run()
        protocol = next(item for item in app.selectbox if item.label == "Filter OT flows by protocol")
        assert "modbus_tcp" in protocol.options
        protocol.set_value("modbus_tcp")
        app.run()

    assert not app.exception
    assert any(url.endswith("/api/v1/collectors/health") for url in requested)
    assert any("Showing 1 of 1 records in this time window." in item.value for item in app.caption)


def test_collector_health_rows_classifies_stale_missing_and_invalid_heartbeats():
    from datetime import datetime, timezone

    now = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)
    rows = CONSOLE.collector_health_rows([
        {
            "name": "fresh-sensor", "status": "active",
            "last_seen_at": "2026-12-24T11:59:00Z", "has_heartbeat": True,
        },
        {
            "name": "stale-sensor", "status": "active",
            "last_seen_at": "2026-12-24T11:50:00Z", "has_heartbeat": True,
        },
        {
            "name": "never-seen", "status": "active",
            "last_seen_at": None, "has_heartbeat": False,
        },
        {
            "name": "bad-clock", "status": "active",
            "last_seen_at": "not-a-timestamp", "has_heartbeat": True,
        },
        {
            "name": "revoked-sensor", "status": "revoked",
            "last_seen_at": "2026-12-24T11:00:00Z", "has_heartbeat": True,
        },
    ], stale_after_seconds=300, now=now)

    assert [row["heartbeat_state"] for row in rows] == [
        "healthy", "stale", "never", "unknown_timestamp", "inactive",
    ]
    assert rows[0]["seconds_since_heartbeat"] == 60
    assert rows[1]["seconds_since_heartbeat"] == 600
    assert rows[2]["seconds_since_heartbeat"] is None


def test_collector_health_rows_rejects_naive_clock_and_unbounded_threshold():
    from datetime import datetime

    with pytest.raises(ValueError, match="between 1 and 86400"):
        CONSOLE.collector_health_rows([], stale_after_seconds=0)
    with pytest.raises(ValueError, match="timezone-aware"):
        CONSOLE.collector_health_rows([], now=datetime(2026, 12, 24))


def test_ot_flow_time_window_filters_by_timezone_aware_observation_time():
    from datetime import datetime, timezone

    now = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)
    records = [
        {"flow": {"observed_at": "2026-12-24T11:30:00Z"}, "flow_id": "recent"},
        {"flow": {"observed_at": "2026-12-23T12:00:00+00:00"}, "flow_id": "day"},
        {"flow": {"observed_at": "2026-12-20T12:00:00Z"}, "flow_id": "week"},
        {"flow": {"observed_at": "2026-12-01T12:00:00Z"}, "flow_id": "old"},
        {"flow": {"observed_at": "invalid"}, "flow_id": "invalid"},
    ]

    assert [item["flow_id"] for item in CONSOLE.filter_ot_flows_by_window(
        records, "1h", now=now
    )] == ["recent"]
    assert [item["flow_id"] for item in CONSOLE.filter_ot_flows_by_window(
        records, "24h", now=now
    )] == ["recent", "day"]
    assert [item["flow_id"] for item in CONSOLE.filter_ot_flows_by_window(
        records, "7d", now=now
    )] == ["recent", "day", "week"]
    assert CONSOLE.filter_ot_flows_by_window(records, "all", now=now) == records


def test_ot_flow_time_window_rejects_unknown_window_and_naive_clock():
    from datetime import datetime

    with pytest.raises(ValueError, match="one of"):
        CONSOLE.filter_ot_flows_by_window([], "30d")
    with pytest.raises(ValueError, match="timezone-aware"):
        CONSOLE.filter_ot_flows_by_window([], "1h", now=datetime(2026, 12, 24))


def test_console_renders_representative_ot_inventory_and_stale_sensor_warning():
    import json
    from datetime import datetime, timedelta, timezone
    from unittest.mock import patch

    class HealthResponse:
        status_code = 200
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, traceback):
            return False

        @staticmethod
        def iter_content(chunk_size=4096):
            yield b'{"authentication_configured":true}'

        @staticmethod
        def raise_for_status():
            return None

        @staticmethod
        def json():
            return {"authentication_configured": True}

    now = datetime.now(timezone.utc)
    flows = [
        {
            "flow": {
                "observed_at": (now - timedelta(minutes=30)).isoformat(),
                "source_ip": "10.20.1.10", "source_port": 45000,
                "destination_ip": "10.30.1.10", "destination_port": 502,
                "source_zone": "IT-OT-DMZ", "destination_zone": "OT-CELL-1",
                "packet_count": 4, "byte_count": 420,
            },
            "sensor_id": "ot-sensor-01", "protocol": "modbus-tcp",
        },
        {
            "flow": {
                "observed_at": (now - timedelta(days=2)).isoformat(),
                "source_ip": "10.20.1.11", "source_port": 45001,
                "destination_ip": "10.30.1.11", "destination_port": 502,
                "source_zone": "IT-OT-DMZ", "destination_zone": "OT-CELL-1",
                "packet_count": 2, "byte_count": 210,
            },
            "sensor_id": "ot-sensor-01", "protocol": "modbus-tcp",
        },
    ]

    def request_mock(method, url, **kwargs):
        if url.endswith("/api/v1/me"):
            body = {"subject": "ot-viewer", "role": "viewer"}
        elif url.endswith("/api/v1/ot/flows?limit=500"):
            body = flows
        elif url.endswith("/api/v1/collectors/health"):
            body = [{
                "name": "ot-sensor-01", "site": "isolated-lab",
                "status": "active", "last_seen_at": "2020-01-01T00:00:00Z",
                "has_heartbeat": True,
            }]
        elif url.endswith("/api/v1/ot/topology?limit=1000"):
            body = [{
                "source_zone": "IT-OT-DMZ", "destination_zone": "OT-CELL-1",
                "protocol": "modbus-tcp", "observations": 2, "total_bytes": 630,
            }]
        elif url.endswith("/api/v1/assets?limit=500"):
            body = [{
                "asset_id": "asset-plc-01", "name": "PLC-01",
                "environment": "ot", "criticality": "unassessed",
            }]
        else:
            body = []
        return FakeResponse(json.dumps(body).encode("utf-8"))

    app = AppTest.from_file(str(CONSOLE_PATH), default_timeout=10).run()
    app.session_state["minisoc_connected"] = True
    app.text_input[0].set_value("http://127.0.0.1:8765")
    app.text_input[1].set_value("v" * 32)
    with patch.object(CONSOLE.requests.Session, "get", return_value=HealthResponse()), patch.object(
        CONSOLE.requests.Session, "request", side_effect=request_mock
    ):
        app.run()

    assert not app.exception
    assert any("1 active collector(s)" in item.value for item in app.warning)
    assert any("latest 2 flow records" in item.value for item in app.caption)


def test_console_api_request_ignores_ambient_http_proxy(monkeypatch):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread

    target_hits = []
    proxy_hits = []

    class TargetHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            target_hits.append(self.path)
            body = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    class ProxyHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            proxy_hits.append(self.path)
            self.send_response(502)
            self.end_headers()

        def log_message(self, format, *args):
            return

    target = ThreadingHTTPServer(("127.0.0.1", 0), TargetHandler)
    proxy = ThreadingHTTPServer(("127.0.0.1", 0), ProxyHandler)
    threads = [
        Thread(target=target.serve_forever, daemon=True),
        Thread(target=proxy.serve_forever, daemon=True),
    ]
    for thread in threads:
        thread.start()
    monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{proxy.server_port}")
    monkeypatch.setenv("http_proxy", f"http://127.0.0.1:{proxy.server_port}")
    monkeypatch.setenv("NO_PROXY", "")
    monkeypatch.setenv("no_proxy", "")
    try:
        result = CONSOLE.api_request(
            f"http://127.0.0.1:{target.server_port}", "x" * 32,
            "GET", "/api/v1/me",
        )
        assert result == {"ok": True}
        assert target_hits == ["/api/v1/me"]
        assert proxy_hits == []
    finally:
        target.shutdown()
        proxy.shutdown()
        for thread in threads:
            thread.join(timeout=3)
        target.server_close()
        proxy.server_close()


def test_console_submits_evidence_scoped_local_ai_query():
    from unittest.mock import patch

    import json

    event_id = "88888888-8888-4888-8888-888888888888"
    requested = []

    class HealthResponse:
        status_code = 200
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, traceback):
            return False

        @staticmethod
        def iter_content(chunk_size=4096):
            yield b'{"authentication_configured":true}'

        @staticmethod
        def raise_for_status():
            return None

    def request_mock(method, url, **kwargs):
        requested.append((method, url, kwargs.get("json")))
        if url.endswith("/api/v1/me"):
            body = {"subject": "ai-analyst", "role": "analyst"}
        elif url.endswith("/api/v1/events?limit=100"):
            body = [{
                "event_id": event_id,
                "observed_at": "2026-12-25T10:00:00Z",
                "event_type": "authentication.failed",
                "source_type": "host",
                "severity": "high",
                "host": "workstation-01",
                "message": "Failed login",
            }]
        elif method == "POST" and url.endswith("/api/v1/ai/analyst-query"):
            body = {
                "query_id": "query-01",
                "model": "minisoc-ai",
                "advisory": json.dumps({
                    "schema_version": 1,
                    "summary": "The selected event records one failed login.",
                    "claims": [],
                    "indicators": [],
                    "uncertainty": [],
                    "benign_alternatives": [],
                    "safe_validation_steps": [],
                    "data_gaps": [],
                }),
                "evidence_event_count": 1,
                "advisory_only": True,
            }
        else:
            body = []
        return FakeResponse(json.dumps(body).encode("utf-8"))

    app = AppTest.from_file(str(CONSOLE_PATH), default_timeout=10).run()
    app.session_state["minisoc_connected"] = True
    app.text_input[0].set_value("http://127.0.0.1:8765")
    app.text_input[1].set_value("a" * 32)
    with patch.object(CONSOLE.requests.Session, "get", return_value=HealthResponse()), patch.object(
        CONSOLE.requests.Session, "request", side_effect=request_mock
    ):
        app.run()
        evidence = next(item for item in app.multiselect if item.label == "Evidence events")
        evidence.set_value([evidence.options[0]])
        question = next(
            item for item in app.text_area
            if item.label == "Question about the selected evidence"
        )
        question.set_value("Explain what this failed login establishes.")
        submit = next(item for item in app.button if item.label == "Ask local AI analyst")
        submit.click().run()

    assert not app.exception
    assert any(
        method == "POST" and url.endswith("/api/v1/ai/analyst-query")
        and payload["event_ids"] == [event_id]
        for method, url, payload in requested
    )
    assert any("advisory only" in item.value for item in app.caption)
