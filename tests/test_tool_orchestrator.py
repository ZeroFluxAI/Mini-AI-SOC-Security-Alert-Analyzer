from __future__ import annotations
import json
import pytest
from minisoc import tool_orchestrator as runner

def test_unknown_profile_is_rejected(tmp_path):
    with pytest.raises(ValueError, match="unsupported profile"):
        runner.run_profile("arbitrary-shell", str(tmp_path))

def test_host_profile_uses_fixed_commands_and_writes_report(tmp_path, monkeypatch):
    calls=[]
    monkeypatch.setattr(runner.shutil, "which", lambda binary: f"/usr/bin/{binary}")
    def fake_execute(command, timeout, cwd):
        calls.append((command, timeout, cwd))
        return "completed", 0, "safe output", ""
    monkeypatch.setattr(runner, "_execute_command", fake_execute)
    report=runner.run_profile("host-audit", str(tmp_path))
    assert report["summary"]["completed"] == 3
    assert all(isinstance(command, list) for command,_,_ in calls)
    assert all(cwd == tmp_path.resolve() for _,_,cwd in calls)
    assert (tmp_path/"minisoc-tool-results.json").is_file()
    assert (tmp_path/"minisoc-tool-report.md").is_file()
    assert json.loads((tmp_path/"minisoc-tool-results.json").read_text())["profile"] == "host-audit"

def test_missing_tools_are_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(runner.shutil, "which", lambda _binary: None)
    assert runner.run_profile("host-audit", str(tmp_path))["summary"]["not_installed"] == 3

def test_pcap_path_must_be_inside_evidence_root(tmp_path, monkeypatch):
    root = tmp_path / "evidence"
    root.mkdir()
    monkeypatch.setattr(runner, "EVIDENCE_ROOT", root)
    outside = tmp_path / "outside.pcap"
    outside.write_bytes(b"pcap")
    with pytest.raises(ValueError, match="inside configured evidence root"):
        runner.run_profile("offline-pcap", str(tmp_path/"out"), str(outside))

def test_pcap_requires_a_target(tmp_path):
    with pytest.raises(ValueError, match="requires --target"):
        runner.run_profile("offline-pcap", str(tmp_path/"out"))

@pytest.mark.parametrize("profile", ["filesystem-audit", "endpoint-audit", "malware-scan"])
def test_directory_profiles_require_directory(profile, tmp_path, monkeypatch):
    root = tmp_path / "evidence"
    root.mkdir()
    f = root / "file.txt"
    f.write_text("data")
    monkeypatch.setattr(runner, "EVIDENCE_ROOT", root)
    with pytest.raises(ValueError, match="directory"):
        runner.run_profile(profile, str(tmp_path/"out"), str(f))

def test_timeout_is_bounded(tmp_path):
    with pytest.raises(ValueError, match="timeout"):
        runner.run_profile("host-audit", str(tmp_path), timeout=9999)

def test_local_ai_receives_tool_output_and_report_includes_advisory(tmp_path, monkeypatch):
    monkeypatch.setattr(runner.shutil, "which", lambda binary: f"/usr/bin/{binary}")
    monkeypatch.setattr(
        runner, "_execute_command",
        lambda command, timeout, cwd: ("completed", 0, "", ""),
    )
    seen = {}
    def fake_advisory(alert, events, **kwargs):
        seen["title"] = alert.title
        seen["events"] = events
        seen["scale"] = kwargs["scale"]
        return {"mode": "local_ai", "local_advisory": "Review this evidence", "remote_advisory": None}
    monkeypatch.setattr(runner, "request_tiered_advisories", fake_advisory)
    report = runner.run_profile("host-audit", str(tmp_path), ai_tier="local")
    assert seen["scale"] == "local"
    assert seen["title"] == "Security tool output review"
    assert len(seen["events"]) == 3
    assert report["ai_analysis"]["local_advisory"] == "Review this evidence"
    assert "Review this evidence" in (tmp_path / "minisoc-tool-report.md").read_text()


def test_industrial_ai_does_not_send_evidence_without_explicit_consent(tmp_path, monkeypatch):
    monkeypatch.setattr(runner.shutil, "which", lambda _binary: None)
    monkeypatch.setattr(runner, "request_tiered_advisories", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("Remote evidence transfer requires explicit operator opt-in")))
    monkeypatch.setenv("MINISOC_REMOTE_AI_ENABLED", "true")
    report = runner.run_profile("host-audit", str(tmp_path), ai_tier="industrial")
    assert "explicit operator opt-in" in report["ai_analysis"]["error"]


def test_output_reader_caps_memory_and_marks_truncation():
    import io
    stream = io.BytesIO(b"x" * (runner.MAX_OUTPUT_BYTES + 10))
    output = runner._drain_bounded(stream)
    assert len(output.encode("utf-8")) < runner.MAX_OUTPUT_BYTES + 100
    assert output.endswith("[output truncated]")


def test_endpoint_audit_runs_fixed_host_queries_without_target(tmp_path, monkeypatch):
    commands = []
    monkeypatch.setattr(runner.shutil, "which", lambda binary: f"/usr/bin/{binary}")
    monkeypatch.setattr(
        runner, "_execute_command",
        lambda command, timeout, cwd: (commands.append(command) or ("completed", 0, "[]", "")),
    )
    report = runner.run_profile("endpoint-audit", str(tmp_path))
    assert report["summary"]["completed"] == 3
    assert all(command[0] == "/usr/bin/osqueryi" for command in commands)
    assert all(len(command) == 3 for command in commands)
    assert all(command[1] == "--json" for command in commands)
