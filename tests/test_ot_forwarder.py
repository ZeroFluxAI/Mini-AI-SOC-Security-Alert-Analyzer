import importlib.util
import json
from pathlib import Path
from unittest.mock import patch

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "agents" / "ot_sensor_forwarder.py"
SPEC = importlib.util.spec_from_file_location("ot_sensor_forwarder", SCRIPT)
forwarder = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(forwarder)


def zeek_record(uid="CZeekFlow01"):
    return {
        "ts": 1797930000.0,
        "uid": uid,
        "id.orig_h": "10.20.1.25",
        "id.orig_p": 53000,
        "id.resp_h": "10.20.5.10",
        "id.resp_p": 502,
        "proto": "tcp",
        "service": "modbus",
        "orig_pkts": 2,
        "resp_pkts": 3,
        "orig_bytes": 100,
        "resp_bytes": 300,
    }


def test_ot_forwarder_endpoint_and_batch_limits():
    assert forwarder.validate_endpoint("http://127.0.0.1:8765/") == "http://127.0.0.1:8765"
    with pytest.raises(ValueError, match="HTTPS"):
        forwarder.validate_endpoint("http://soc.example.org")
    with pytest.raises(ValueError, match="credentials"):
        embedded_credentials_url = "https://" + "user" + ":" + "pass" + "@soc.example.org"
        forwarder.validate_endpoint(embedded_credentials_url)
    with pytest.raises(ValueError, match="between 1 and 250"):
        list(forwarder.build_batches([{}], 251))


def test_ot_forwarder_reads_zeek_jsonl_and_enriches_configured_zones(tmp_path):
    source = tmp_path / "conn.jsonl"
    source.write_text(json.dumps(zeek_record()) + "\n", encoding="utf-8")
    observations = forwarder.read_observations(
        source, "zeek", source_zone="IT-OT-DMZ",
        destination_zone="OT-CELL-1", destination_segment="cell-1",
    )
    assert len(observations) == 1
    assert observations[0]["destination_port"] == 502
    assert observations[0]["source_zone"] == "IT-OT-DMZ"
    assert observations[0]["destination_zone"] == "OT-CELL-1"


def test_ot_forwarder_rejects_malformed_sensor_record_with_line_number(tmp_path):
    source = tmp_path / "bad.jsonl"
    source.write_text('{"event_type":"not-a-flow"}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="line 1"):
        forwarder.read_observations(source, "suricata")


def test_ot_forwarder_posts_bounded_batches_without_following_redirects():
    class Response:
        def __init__(self, batch_size):
            self.batch_size = batch_size

        @staticmethod
        def raise_for_status():
            return None

        def json(self):
            return {
                "accepted": self.batch_size, "duplicates": 0,
                "discovered_assets": 1, "alerts_created": 1,
            }

    class Session:
        def __init__(self):
            self.trust_env = True
            self.calls = []

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, url, **kwargs):
            self.calls.append((url, kwargs))
            return Response(len(kwargs["json"]["observations"]))

    observations = [{"flow_id": str(index)} for index in range(5)]
    session = Session()
    with patch.object(forwarder.requests, "Session", return_value=session):
        summary = forwarder.forward_batches(
            observations, "https://soc.example.org", "x" * 32, batch_size=2
        )
    assert session.trust_env is False
    assert summary == {
        "accepted": 5, "duplicates": 0,
        "discovered_assets": 3, "alerts_created": 3,
    }
    assert len(session.calls) == 3
    assert all(kwargs["allow_redirects"] is False for _, kwargs in session.calls)
    assert all(len(kwargs["json"]["observations"]) <= 2 for _, kwargs in session.calls)
