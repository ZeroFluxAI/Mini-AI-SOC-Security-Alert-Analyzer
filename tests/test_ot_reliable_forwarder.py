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
    with patch.object(reliable.requests.Session, "post", side_effect=requests.ConnectionError("offline")):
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
    with patch.object(reliable.requests.Session, "post", return_value=Response()) as post:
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

    with patch.object(reliable.requests.Session, "post", return_value=BadResponse()):
        with pytest.raises(RuntimeError, match="acknowledgement"):
            reliable.flush_spool(spool, "http://127.0.0.1:8765", "x" * 32, 2)
    assert spool.count() == 2
    spool.close()


def test_spool_recovers_after_api_acceptance_with_lost_ack(tmp_path):
    from datetime import UTC, datetime
    from uuid import uuid4

    from fastapi.testclient import TestClient

    from minisoc.api import create_app
    from minisoc.store import EventStore

    collector_key = "c" * 32
    viewer_key = "v" * 32
    with TestClient(create_app(
        EventStore(":memory:"),
        {collector_key: "collector:ot-lab", viewer_key: "viewer:ot-auditor"},
    )) as client:
        payload = {
            "flow_id": str(uuid4()),
            "observed_at": datetime.now(UTC).isoformat(),
            "source_ip": "10.20.1.10",
            "destination_ip": "10.30.1.10",
            "source_port": 45000,
            "destination_port": 502,
            "transport": "tcp",
            "source_zone": "IT-OT-DMZ",
            "destination_zone": "OT-CELL-1",
            "packet_count": 2,
            "byte_count": 120,
        }
        spool = reliable.OTSpool(tmp_path / "ot-spool.sqlite3")
        spool.enqueue([payload])

        def accept_then_drop_ack(url, **kwargs):
            response = client.post(
                "/api/v1/ot/flows", json=kwargs["json"], headers=kwargs["headers"]
            )
            assert response.status_code == 202
            raise requests.ConnectionError("simulated response loss after API commit")

        with patch.object(reliable.requests.Session, "post", side_effect=accept_then_drop_ack):
            with pytest.raises(requests.ConnectionError):
                reliable.flush_spool(spool, "http://127.0.0.1:8765", collector_key, 1)
        assert spool.count() == 1

        def replay(url, **kwargs):
            return client.post(
                "/api/v1/ot/flows", json=kwargs["json"], headers=kwargs["headers"]
            )

        with patch.object(reliable.requests.Session, "post", side_effect=replay):
            result = reliable.flush_spool(spool, "http://127.0.0.1:8765", collector_key, 1)
        assert result["accepted"] == 0
        assert result["duplicates"] == 1
        assert spool.count() == 0
        visible = client.get(
            "/api/v1/ot/flows", headers={"X-SOC-Token": viewer_key}
        )
        assert visible.status_code == 200
        assert len(visible.json()) == 1
        spool.close()


def test_spool_capacity_rejects_whole_enqueue_without_partial_commit(tmp_path):
    spool = reliable.OTSpool(tmp_path / "bounded.sqlite3", max_pending=2)
    assert spool.enqueue([observation("flow-1")]) == 1
    with pytest.raises(ValueError, match="capacity reached"):
        spool.enqueue([observation("flow-2"), observation("flow-3")])
    assert spool.count() == 1
    assert [item["flow_id"] for item in spool.pending()] == ["flow-1"]
    spool.close()


def test_spool_rejects_unbounded_batch_read_limits(tmp_path):
    spool = reliable.OTSpool(tmp_path / "limits.sqlite3")
    with pytest.raises(ValueError, match="between 1 and 250"):
        spool.pending(251)
    with pytest.raises(ValueError, match="between 1 and 250"):
        reliable.flush_spool(spool, "http://127.0.0.1:8765", "x" * 32, 0)
    spool.close()


def test_new_spool_database_uses_owner_only_permissions_on_posix(tmp_path):
    import os
    import stat

    if os.name != "posix":
        pytest.skip("POSIX file mode semantics are not available")
    path = tmp_path / "private" / "ot.sqlite3"
    spool = reliable.OTSpool(path)
    mode = stat.S_IMODE(path.stat().st_mode)
    assert mode == 0o600
    spool.close()


def test_main_reports_sqlite_open_failure_without_traceback(tmp_path, monkeypatch, capsys):
    import sqlite3

    source = tmp_path / "empty.jsonl"
    source.write_text("", encoding="utf-8")
    monkeypatch.setenv("MINISOC_API_TOKEN", "x" * 32)
    monkeypatch.setattr(
        sys, "argv",
        ["ot_reliable_forwarder.py", "--input", str(source), "--format", "zeek"],
    )

    def fail_open(_path):
        raise sqlite3.OperationalError("database is full")

    monkeypatch.setattr(reliable, "OTSpool", fail_open)
    assert reliable.main() == 1
    error = capsys.readouterr().err
    assert "SQLite" not in error
    assert "unknown record(s)" in error
    assert "database is full" in error


def test_spool_rejects_missing_or_invalid_flow_identity(tmp_path):
    spool = reliable.OTSpool(tmp_path / "identity.sqlite3")
    with pytest.raises(ValueError, match="non-empty string flow_id"):
        spool.enqueue([{"flow_id": ""}])
    with pytest.raises(ValueError, match="JSON object"):
        spool.enqueue(["not-an-object"])
    assert spool.count() == 0
    spool.close()


def test_spool_primary_key_is_authoritative_when_replaying(tmp_path):
    spool = reliable.OTSpool(tmp_path / "identity-authority.sqlite3")
    spool.enqueue([observation("canonical-flow-id")])
    spool.connection.execute(
        "UPDATE pending_flows SET payload=? WHERE flow_id=?",
        ('{"flow_id":"different-flow-id","value":1}', "canonical-flow-id"),
    )
    spool.connection.commit()
    assert spool.pending()[0]["flow_id"] == "canonical-flow-id"
    spool.close()


def test_spool_rejects_symlink_path_without_opening_target(tmp_path):
    import os

    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW"):
        pytest.skip("O_NOFOLLOW is unavailable")
    unrelated = tmp_path / "unrelated.sqlite3"
    unrelated.write_bytes(b"")
    link = tmp_path / "spool-link.sqlite3"
    link.symlink_to(unrelated)
    with pytest.raises(ValueError, match="must not be a symlink"):
        reliable.OTSpool(link)
    assert unrelated.read_bytes() == b""


def test_spool_acknowledge_returns_only_rows_deleted_by_that_call(tmp_path):
    spool = reliable.OTSpool(tmp_path / "ack-count.sqlite3")
    spool.enqueue([observation("flow-1"), observation("flow-2")])
    assert spool.acknowledge(["flow-1"]) == 1
    assert spool.acknowledge(["flow-1", "flow-2"]) == 1
    assert spool.acknowledge(["flow-1", "flow-2"]) == 0
    spool.close()


def test_spool_rejects_negative_acknowledgement_counts(tmp_path):
    spool = reliable.OTSpool(tmp_path / "negative-ack.sqlite3")
    spool.enqueue([observation("flow-1")])

    class NegativeResponse:
        @staticmethod
        def raise_for_status():
            return None

        @staticmethod
        def json():
            return {"accepted": -1, "duplicates": 2}

    with patch.object(reliable.requests.Session, "post", return_value=NegativeResponse()):
        with pytest.raises(RuntimeError, match="non-negative integers"):
            reliable.flush_spool(spool, "http://127.0.0.1:8765", "x" * 32, 1)
    assert spool.count() == 1
    spool.close()


def test_durable_forwarder_ignores_ambient_http_proxy(monkeypatch, tmp_path):
    import json
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread

    target_hits = []
    proxy_hits = []

    class TargetHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            target_hits.append(self.path)
            payload = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
            body = json.dumps({
                "accepted": len(payload["observations"]),
                "duplicates": 0,
            }).encode()
            self.send_response(202)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    class ProxyHandler(BaseHTTPRequestHandler):
        def do_POST(self):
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
    spool = reliable.OTSpool(tmp_path / "proxy-spool.sqlite3")
    try:
        spool.enqueue([observation("proxy-flow")])
        result = reliable.flush_spool(
            spool, f"http://127.0.0.1:{target.server_port}", "x" * 32, 1
        )
        assert result["accepted"] == 1
        assert spool.count() == 0
        assert target_hits == ["/api/v1/ot/flows"]
        assert proxy_hits == []
    finally:
        spool.close()
        target.shutdown()
        proxy.shutdown()
        for thread in threads:
            thread.join(timeout=3)
        target.server_close()
        proxy.server_close()



def test_spool_rejects_symlink_parent_directory(tmp_path):
    real_directory = tmp_path / "real-spool-directory"
    real_directory.mkdir()
    link_directory = tmp_path / "linked-spool-directory"
    link_directory.symlink_to(real_directory, target_is_directory=True)
    with pytest.raises(ValueError, match="directory must not be a symlink"):
        reliable.OTSpool(link_directory / "spool.sqlite3")
    assert list(real_directory.iterdir()) == []
