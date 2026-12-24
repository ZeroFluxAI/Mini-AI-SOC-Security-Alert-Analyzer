from datetime import UTC, datetime
from uuid import uuid4
import json

import pytest

from minisoc.ai_contracts import AdvisoryValidationError, validate_advisory_output
from minisoc.data_sanitizer import redact_sensitive_text
from minisoc.models import SecurityEvent, Severity


def _event(message="connection to 203.0.113.10 observed"):
    return SecurityEvent(
        source="sensor-1",
        source_type="network",
        event_type="network.connection",
        observed_at=datetime.now(UTC),
        severity=Severity.MEDIUM,
        host="203.0.113.10",
        message=message,
    )


def _output(event_id):
    return {
        "schema_version": 1,
        "summary": "A network connection was observed.",
        "claims": [{
            "kind": "observation",
            "statement": "The event records a connection.",
            "evidence_event_ids": [str(event_id)],
            "confidence": 0.8,
        }],
        "indicators": [{
            "kind": "ipv4",
            "value": "203.0.113.10",
            "evidence_event_id": str(event_id),
        }],
        "uncertainty": [],
        "benign_alternatives": ["Approved service traffic."],
        "safe_validation_steps": ["Check the approved asset inventory."],
        "data_gaps": [],
    }


def test_advisory_schema_accepts_evidence_linked_claim_and_indicator():
    event = _event()
    result = validate_advisory_output(json.dumps(_output(event.event_id)), [event])
    assert result.schema_version == 1
    assert result.claims[0].evidence_event_ids == [event.event_id]
    assert result.indicators[0].value == "203.0.113.10"


def test_advisory_rejects_unknown_event_reference():
    event = _event()
    payload = _output(uuid4())
    with pytest.raises(AdvisoryValidationError, match="outside the supplied evidence"):
        validate_advisory_output(json.dumps(payload), [event])


def test_advisory_rejects_indicator_not_present_in_cited_event():
    event = _event()
    payload = _output(event.event_id)
    payload["indicators"][0]["value"] = "198.51.100.77"
    with pytest.raises(AdvisoryValidationError, match="does not occur"):
        validate_advisory_output(json.dumps(payload), [event])


def test_advisory_rejects_model_generated_attack_technique_ids():
    event = _event()
    payload = _output(event.event_id)
    payload["summary"] = "This activity matches T1059."
    with pytest.raises(AdvisoryValidationError, match="ATT&CK"):
        validate_advisory_output(json.dumps(payload), [event])


def test_advisory_rejects_unrecognized_fields_and_non_json_output():
    event = _event()
    payload = _output(event.event_id)
    payload["attck_id"] = "T1059"
    with pytest.raises(AdvisoryValidationError):
        validate_advisory_output(json.dumps(payload), [event])
    with pytest.raises(AdvisoryValidationError):
        validate_advisory_output("model says maybe malicious", [event])


def test_sensitive_text_redaction_covers_common_credentials_and_direct_identifiers():
    sample = (
        "password=topsecret session_token=supersecrettoken "
        "Authorization: Bearer abcdefghijklmnop "
        "analyst@example.com 10.12.3.4 fd00::1"
    )
    redacted = redact_sensitive_text(sample)
    assert "topsecret" not in redacted
    assert "supersecrettoken" not in redacted
    assert "abcdefghijklmnop" not in redacted
    assert "analyst@example.com" not in redacted
    assert "10.12.3.4" not in redacted
    assert "fd00::1" not in redacted



def test_advisory_rejects_indicator_with_wrong_declared_type():
    event = _event()
    payload = _output(event.event_id)
    payload["indicators"][0]["kind"] = "sha256"
    with pytest.raises(AdvisoryValidationError, match="declared type"):
        validate_advisory_output(json.dumps(payload), [event])


def test_advisory_rejects_invalid_domain_indicator():
    event = _event("contacted evil..example")
    payload = _output(event.event_id)
    payload["indicators"] = [{
        "kind": "domain",
        "value": "evil..example",
        "evidence_event_id": str(event.event_id),
    }]
    with pytest.raises(AdvisoryValidationError, match="declared type"):
        validate_advisory_output(json.dumps(payload), [event])
