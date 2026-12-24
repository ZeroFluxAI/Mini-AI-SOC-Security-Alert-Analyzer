from datetime import UTC, datetime
from uuid import uuid4

import pytest

from minisoc.ai_advisor import AIAdvisoryError
from minisoc.ai_gateway import (
    request_remote_advisory,
    request_tiered_advisories,
    validate_remote_ai_url,
)
from minisoc.detection import Alert
from minisoc.models import SecurityEvent, Severity


def sample():
    alert = Alert(
        rule_id="TEST-001", title="Test alert", severity=Severity.HIGH,
        description="Repeated failures", event_ids=[uuid4()], host="host-01",
    )
    event = SecurityEvent(
        source="test", source_type="unit", event_type="authentication.failed",
        observed_at=datetime.now(UTC), message="failed login", raw={"sensitive": "not forwarded"},
    )
    return alert, [event]


@pytest.mark.parametrize("url", [
    "http://example.com/v1/chat/completions",
    "https://example.com/v1/chat/completions?redirect=1",
    "https://user:pass@example.com/v1/chat/completions",
    "https://example.com/v1/other",
    "https://127.0.0.1/v1/chat/completions",
    "https://10.0.0.8/v1/chat/completions",
])
def test_remote_url_rejects_untrusted_endpoint_shapes(url):
    with pytest.raises(ValueError):
        validate_remote_ai_url(url, {"example.com"})


def test_remote_url_requires_exact_allowlisted_hostname():
    assert validate_remote_ai_url(
        "https://api.example.com/v1/chat/completions", {"api.example.com"}
    ) == "https://api.example.com/v1/chat/completions"
    with pytest.raises(ValueError, match="allowlisted"):
        validate_remote_ai_url(
            "https://api.example.com.evil.test/v1/chat/completions",
            {"api.example.com"},
        )


def test_small_tier_never_calls_ai(monkeypatch):
    monkeypatch.setattr(
        "minisoc.ai_gateway.request_local_advisory",
        lambda *args, **kwargs: pytest.fail("AI must not run in small tier"),
    )
    alert, events = sample()
    result = request_tiered_advisories(alert, events, scale="small")
    assert result == {
        "mode": "deterministic_only", "local_advisory": None, "remote_advisory": None,
    }


def test_local_tier_uses_only_local_ollama(monkeypatch):
    monkeypatch.setattr(
        "minisoc.ai_gateway.request_local_advisory",
        lambda *args, **kwargs: "local analysis",
    )
    monkeypatch.setattr(
        "minisoc.ai_gateway.request_remote_advisory",
        lambda *args, **kwargs: pytest.fail("remote AI must not run in local tier"),
    )
    alert, events = sample()
    result = request_tiered_advisories(alert, events, scale="local")
    assert result["mode"] == "local_ai"
    assert result["local_advisory"] == "local analysis"
    assert result["remote_advisory"] is None


def test_industrial_tier_requires_explicit_remote_enable_and_consent(monkeypatch):
    alert, events = sample()
    monkeypatch.setattr(
        "minisoc.ai_gateway.request_local_advisory",
        lambda *a, **k: pytest.fail("local AI must not run before industrial consent"),
    )
    monkeypatch.delenv("MINISOC_REMOTE_AI_ENABLED", raising=False)
    with pytest.raises(AIAdvisoryError, match="disabled"):
        request_tiered_advisories(alert, events, scale="industrial")
    monkeypatch.setenv("MINISOC_REMOTE_AI_ENABLED", "true")
    with pytest.raises(AIAdvisoryError, match="opt-in"):
        request_tiered_advisories(alert, events, scale="industrial")


def test_industrial_tier_runs_local_and_remote_advisory(monkeypatch):
    alert, events = sample()
    monkeypatch.setenv("MINISOC_REMOTE_AI_ENABLED", "true")
    monkeypatch.setattr("minisoc.ai_gateway.request_local_advisory", lambda *a, **k: "local result")
    monkeypatch.setattr("minisoc.ai_gateway.request_remote_advisory", lambda *a, **k: "remote result")
    result = request_tiered_advisories(
        alert, events, scale="industrial", remote_evidence_opt_in=True,
        remote_endpoint="https://api.example.com/v1/chat/completions",
        remote_allowed_hosts={"api.example.com"}, remote_api_key="test-key",
        remote_model="test-model",
    )
    assert result == {
        "mode": "local_and_remote_ai",
        "local_advisory": "local result",
        "remote_advisory": "remote result",
    }


def test_remote_request_uses_bearer_auth_and_minimized_prompt(monkeypatch):
    import json

    alert, events = sample()
    captured = {}

    class FakeResponse:
        status = 200

        def read(self, limit):
            advisory = {
                "schema_version": 1,
                "summary": "Validated remote advice",
                "claims": [{
                    "kind": "observation",
                    "statement": "A failed login was observed.",
                    "evidence_event_ids": [str(events[0].event_id)],
                    "confidence": 0.8,
                }],
                "indicators": [],
                "uncertainty": [],
                "benign_alternatives": [],
                "safe_validation_steps": ["Review the identity-provider logs."],
                "data_gaps": [],
            }
            return json.dumps({
                "choices": [{"message": {"content": json.dumps(advisory)}}]
            }).encode()

    class FakeConnection:
        def __init__(self, host, port, address, timeout):
            captured["host"] = host
            captured["port"] = port
            captured["address"] = address
            captured["timeout"] = timeout

        def request(self, method, path, body, headers):
            captured["method"] = method
            captured["path"] = path
            captured["payload"] = json.loads(body)
            captured["headers"] = headers

        def getresponse(self):
            return FakeResponse()

        def close(self):
            captured["closed"] = True

    monkeypatch.setattr(
        "minisoc.ai_gateway._resolve_public_addresses",
        lambda host, port: ["93.184.216.34"],
    )
    monkeypatch.setattr(
        "minisoc.ai_gateway._PinnedHTTPSConnection", FakeConnection
    )
    result = request_remote_advisory(
        alert, events, endpoint="https://api.example.com/v1/chat/completions",
        allowed_hosts={"api.example.com"}, api_key="secret-test-key",
        model="test-model",
    )
    assert json.loads(result)["summary"] == "Validated remote advice"
    assert captured["headers"]["Authorization"] == "Bearer secret-test-key"
    assert captured["headers"]["Host"] == "api.example.com"
    assert captured["host"] == "api.example.com"
    assert captured["address"] == "93.184.216.34"
    assert captured["method"] == "POST"
    assert captured["path"] == "/v1/chat/completions"
    assert captured["closed"] is True
    prompt = captured["payload"]["messages"][1]["content"]
    assert "not forwarded" not in prompt
    assert "untrusted data" in prompt


def test_remote_dns_resolution_rejects_private_answers(monkeypatch):
    import socket

    monkeypatch.setattr(
        "minisoc.ai_gateway.socket.getaddrinfo",
        lambda *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.8", 443))
        ],
    )
    from minisoc.ai_gateway import _resolve_public_addresses

    with pytest.raises(ValueError, match="non-public"):
        _resolve_public_addresses("api.example.com", 443)


def test_remote_dns_resolution_returns_validated_public_addresses(monkeypatch):
    import socket

    monkeypatch.setattr(
        "minisoc.ai_gateway.socket.getaddrinfo",
        lambda *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
        ],
    )
    from minisoc.ai_gateway import _resolve_public_addresses

    assert _resolve_public_addresses("api.example.com", 443) == ["93.184.216.34"]


def test_remote_ai_redirect_is_rejected(monkeypatch):
    class RedirectResponse:
        status = 307

    class FakeConnection:
        def __init__(self, *args):
            pass
        def request(self, *args, **kwargs):
            return None
        def getresponse(self):
            return RedirectResponse()
        def close(self):
            return None

    monkeypatch.setattr(
        "minisoc.ai_gateway._resolve_public_addresses",
        lambda *args: ["93.184.216.34"],
    )
    monkeypatch.setattr(
        "minisoc.ai_gateway._PinnedHTTPSConnection", FakeConnection
    )
    alert, events = sample()
    with pytest.raises(AIAdvisoryError, match="redirects"):
        request_remote_advisory(
            alert, events,
            endpoint="https://api.example.com/v1/chat/completions",
            allowed_hosts={"api.example.com"},
            api_key="secret-test-key",
            model="test-model",
        )



def test_industrial_tier_validates_remote_configuration_before_local_ai(monkeypatch):
    alert, events = sample()
    monkeypatch.setenv("MINISOC_REMOTE_AI_ENABLED", "true")
    monkeypatch.setattr(
        "minisoc.ai_gateway.request_local_advisory",
        lambda *a, **k: pytest.fail("local AI must not run with incomplete remote config"),
    )
    with pytest.raises(AIAdvisoryError, match="configuration is incomplete"):
        request_tiered_advisories(
            alert, events, scale="industrial", remote_evidence_opt_in=True
        )



def test_industrial_tier_validates_allowlisted_endpoint_before_local_ai(monkeypatch):
    alert, events = sample()
    monkeypatch.setenv("MINISOC_REMOTE_AI_ENABLED", "true")
    monkeypatch.setattr(
        "minisoc.ai_gateway.request_local_advisory",
        lambda *a, **k: pytest.fail("local AI must not run with an invalid remote endpoint"),
    )
    with pytest.raises(ValueError, match="allowlisted"):
        request_tiered_advisories(
            alert,
            events,
            scale="industrial",
            remote_evidence_opt_in=True,
            remote_endpoint="https://attacker.example/v1/chat/completions",
            remote_allowed_hosts={"api.example.com"},
            remote_api_key="test-key",
            remote_model="test-model",
        )



def test_remote_ai_never_receives_raw_security_tool_output(monkeypatch):
    import json
    from datetime import UTC, datetime
    from uuid import uuid4

    event = SecurityEvent(
        event_id=uuid4(),
        source="minisoc-tool-runner",
        source_type="security_tool",
        event_type="security.tool_output",
        observed_at=datetime.now(UTC),
        host="10.20.30.40",
        message="Trivy secret output API_KEY=super-secret-value",
        raw={"stdout": "private report containing super-secret-value"},
    )
    alert = Alert(
        rule_id="MINISOC-TOOL-REVIEW",
        title="Security tool output review",
        severity=Severity.MEDIUM,
        description="Review bounded output from a defensive tool.",
        event_ids=[event.event_id],
        host="10.20.30.40",
    )
    captured = {}

    class FakeResponse:
        status = 200
        def read(self, limit):
            advisory = {
                "schema_version": 1,
                "summary": "A security tool completed and reported output for local review.",
                "claims": [],
                "indicators": [],
                "uncertainty": ["Raw findings were not transmitted to the remote model."],
                "benign_alternatives": [],
                "safe_validation_steps": ["Review the local report on the authorized host."],
                "data_gaps": [],
            }
            return json.dumps({
                "choices": [{"message": {"content": json.dumps(advisory)}}]
            }).encode()

    class FakeConnection:
        def __init__(self, *args):
            pass
        def request(self, method, path, body, headers):
            captured["body"] = body.decode()
        def getresponse(self):
            return FakeResponse()
        def close(self):
            pass

    monkeypatch.setattr(
        "minisoc.ai_gateway._resolve_public_addresses",
        lambda *args: ["93.184.216.34"],
    )
    monkeypatch.setattr(
        "minisoc.ai_gateway._PinnedHTTPSConnection", FakeConnection
    )
    result = request_remote_advisory(
        alert, [event],
        endpoint="https://api.example.com/v1/chat/completions",
        allowed_hosts={"api.example.com"},
        api_key="test-api-key",
        model="test-model",
    )
    assert json.loads(result)["summary"].startswith("A security tool completed")
    assert "super-secret-value" not in captured["body"]
    assert "10.20.30.40" not in captured["body"]
    assert "Raw security-tool output is retained locally" in captured["body"]
