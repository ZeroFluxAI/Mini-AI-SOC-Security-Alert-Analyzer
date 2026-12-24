import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

AGENT_PATH = Path(__file__).resolve().parents[1] / "agents" / "linux_journald_forwarder.py"
SPEC = importlib.util.spec_from_file_location("linux_journald_forwarder", AGENT_PATH)
forwarder = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(forwarder)


def test_journald_record_normalizes_auth_failure_and_stable_cursor_id():
    record = {
        "_HOSTNAME": "linux-01",
        "SYSLOG_IDENTIFIER": "sshd",
        "MESSAGE": "Failed password for root",
        "__REALTIME_TIMESTAMP": "1797928200000000",
        "_CURSOR": "s=journal-cursor-1",
        "_PID": "432",
    }
    first = forwarder.journal_record_to_payload(record)
    replay = forwarder.journal_record_to_payload(record)
    assert first["platform"] == "linux"
    assert first["host"] == "linux-01"
    assert first["event_type"] == "authentication.failed"
    assert first["event_code"] == "auth.failure"
    assert first["event_id"] == replay["event_id"]
    assert first["raw"]["cursor"] == "s=journal-cursor-1"


def test_journald_forwarder_requires_https_for_remote_endpoint():
    with pytest.raises(ValueError, match="HTTPS"):
        forwarder.validate_endpoint("http://soc.example.org")
    assert forwarder.validate_endpoint("https://soc.example.org/") == "https://soc.example.org"


def test_read_journal_uses_argument_list_and_parses_json():
    line = json.dumps({"MESSAGE": "system started", "_HOSTNAME": "linux-01"})
    completed = SimpleNamespace(stdout=line + "\n")
    with patch.object(forwarder.subprocess, "run", return_value=completed) as run:
        records = forwarder.read_journal("5 minutes ago", 20)
    assert records == [{"MESSAGE": "system started", "_HOSTNAME": "linux-01"}]
    args = run.call_args.args[0]
    assert args[0] == "journalctl"
    assert "--since" in args
    assert run.call_args.kwargs["timeout"] == 20


def test_read_journal_rejects_excessive_line_limit():
    with pytest.raises(ValueError, match="between 1 and 500"):
        forwarder.read_journal("10 minutes ago", 501)


def test_journald_forwarder_ignores_ambient_http_proxy(monkeypatch):
    import json
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread

    target_hits = []
    proxy_hits = []

    class TargetHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            target_hits.append(self.path)
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            body = json.dumps({"inserted": True}).encode()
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
    try:
        accepted, duplicates = forwarder.forward(
            [{"MESSAGE": "Failed password", "_HOSTNAME": "linux-01"}],
            f"http://127.0.0.1:{target.server_port}",
            "x" * 32,
        )
        assert (accepted, duplicates) == (1, 0)
        assert target_hits == ["/api/v1/collectors/host"]
        assert proxy_hits == []
    finally:
        target.shutdown()
        proxy.shutdown()
        for thread in threads:
            thread.join(timeout=3)
        target.server_close()
        proxy.server_close()



def test_journald_authentication_payload_extracts_normalized_account():
    failed = forwarder.journal_record_to_payload({
        "MESSAGE": "Failed password for invalid user alice from 192.0.2.10 port 22",
        "_HOSTNAME": "linux-01",
        "_CURSOR": "cursor-fail-1",
    })
    assert failed["event_type"] == "authentication.failed"
    assert failed["user_identity"] == "alice"

    succeeded = forwarder.journal_record_to_payload({
        "MESSAGE": "Accepted publickey for bob from 192.0.2.11 port 22",
        "_HOSTNAME": "linux-01",
        "_CURSOR": "cursor-ok-1",
    })
    assert succeeded["event_type"] == "authentication.succeeded"
    assert succeeded["user_identity"] == "bob"

    pam = forwarder.journal_record_to_payload({
        "MESSAGE": "pam_unix(sshd:auth): authentication failure; user=carol",
        "_HOSTNAME": "linux-01",
        "_CURSOR": "cursor-pam-1",
    })
    assert pam["event_type"] == "authentication.failed"
    assert pam["user_identity"] == "carol"
