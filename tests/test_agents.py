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
