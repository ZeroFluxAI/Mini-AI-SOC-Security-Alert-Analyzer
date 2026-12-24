from __future__ import annotations
import json, subprocess
import pytest
from minisoc import tool_orchestrator as runner

def test_unknown_profile_is_rejected(tmp_path):
    with pytest.raises(ValueError, match="unsupported profile"):
        runner.run_profile("arbitrary-shell", str(tmp_path))

def test_host_profile_uses_fixed_commands_and_writes_report(tmp_path, monkeypatch):
    calls=[]
    monkeypatch.setattr(runner.shutil, "which", lambda binary: f"/usr/bin/{binary}")
    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0, "safe output", "")
    monkeypatch.setattr(runner.subprocess, "run", fake_run)
    report=runner.run_profile("host-audit", str(tmp_path))
    assert report["summary"]["completed"] == 3
    assert all(kwargs["shell"] is False for _,kwargs in calls)
    assert (tmp_path/"minisoc-tool-results.json").is_file()
    assert (tmp_path/"minisoc-tool-report.md").is_file()
    assert json.loads((tmp_path/"minisoc-tool-results.json").read_text())["profile"] == "host-audit"

def test_missing_tools_are_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(runner.shutil, "which", lambda _binary: None)
    assert runner.run_profile("host-audit", str(tmp_path))["summary"]["not_installed"] == 3

def test_pcap_path_must_be_inside_evidence_root(tmp_path, monkeypatch):
    root=tmp_path/"evidence"; root.mkdir()
    monkeypatch.setattr(runner, "EVIDENCE_ROOT", root)
    outside=tmp_path/"outside.pcap"; outside.write_bytes(b"pcap")
    with pytest.raises(ValueError, match="inside configured evidence root"):
        runner.run_profile("offline-pcap", str(tmp_path/"out"), str(outside))

def test_pcap_requires_a_target(tmp_path):
    with pytest.raises(ValueError, match="requires --target"):
        runner.run_profile("offline-pcap", str(tmp_path/"out"))

def test_filesystem_profile_requires_directory(tmp_path, monkeypatch):
    root=tmp_path/"evidence"; root.mkdir()
    f=root/"file.txt"; f.write_text("data")
    monkeypatch.setattr(runner, "EVIDENCE_ROOT", root)
    with pytest.raises(ValueError, match="directory"):
        runner.run_profile("filesystem-audit", str(tmp_path/"out"), str(f))

def test_timeout_is_bounded(tmp_path):
    with pytest.raises(ValueError, match="timeout"):
        runner.run_profile("host-audit", str(tmp_path), timeout=9999)
