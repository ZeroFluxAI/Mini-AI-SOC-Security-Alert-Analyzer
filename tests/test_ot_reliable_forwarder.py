import importlib.util
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
import requests

SCRIPT = Path(__file__).resolve().parents[1] / "agents" / "ot_reliable_forwarder.py"
sys.path.insert(0, str(SCRIPT.parent))
SPEC = importlib.util.spec_from_file_location("ot_reliable_forwarder", SCRIPT)
reliable = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(reliable)


def observation(flow_id):
    return {"flow_id": flow_id, "observed_at": "2026-12-22T10:00:00+00:00"}


def test_spool_persists_before_send_and_recovers_after_sensor_collector_outage(tmp_path):
    path = tmp_path / "spool" / "ot.sqlite3"
    spool = reliable.OTSpool(path)
    assert spool.enqueue([observation("flow-1"), observation("flow-2")]) == 2
    spool.close()

    # Simulate an unavailable collector: no acknowledgement is received.
    spool = reliable.OTSpool(path)
    with patch.object(reliable.requests, "post", side_effect=requests.ConnectionError("offline")):
        with pytest.raises(requests.ConnectionError):
            reliable.flush_spool(spool, "http://127.0.0.1:8765", "x" * 32, 2)
    assert spool.count() == 2
    spool.close()

    # Collector recovers. One record is accepted; the other is an idempotent replay.
    class Response:
        @staticmethod
        def raise_for_status():
            return None

        @staticmethod
        def json():
            return {"accepted": 1, "duplicates": 1}

    spool = reliable.OTSpool(path)
    with patch.object(reliable.requests, "post", return_value=Response()) as post:
        result = reliable.flush_spool(spool, "http://127.0.0.1:8765", "x" * 32, 2)
    assert result == {"accepted": 1, "duplicates": 1, "batches": 1}
    assert spool.count() == 0
    assert post.call_count == 1
    spool.close()


def test_spool_deduplicates_repeated_source_file_and_rejects_bad_ack(tmp_path):
    spool = reliable.OTSpool(tmp_path / "spool.sqlite3")
    items = [observation("flow-1"), observation("flow-2")]
    assert spool.enqueue(items) == 2
    assert spool.enqueue(items) == 0

    class BadResponse:
        @staticmethod
        def raise_for_status():
            return None

        @staticmethod
        def json():
            return {"accepted": 1, "duplicates": 0}

    with patch.object(reliable.requests, "post", return_value=BadResponse()):
        with pytest.raises(RuntimeError, match="acknowledgement"):
            reliable.flush_spool(spool, "http://127.0.0.1:8765", "x" * 32, 2)
    assert spool.count() == 2
    spool.close()
