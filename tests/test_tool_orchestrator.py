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

@pytest.mark.parametrize("profile", ["filesystem-audit", "malware-scan"])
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



def test_output_directory_rejects_symlink(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "linked"
    link.symlink_to(real, target_is_directory=True)
    with pytest.raises(ValueError, match="must not be a symlink"):
        runner._prepare_output_directory(str(link))


def test_output_file_rejects_symlink_redirection(tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_text("keep me")
    link = tmp_path / "tool.stdout.txt"
    link.symlink_to(outside)
    with pytest.raises(ValueError, match="refusing symlink output file"):
        runner._write_private_file(link, "overwrite attempt")
    assert outside.read_text() == "keep me"


@pytest.mark.skipif(__import__("os").name != "posix", reason="POSIX file mode assertion")
def test_investigation_outputs_are_owner_only(tmp_path, monkeypatch):
    monkeypatch.setattr(runner.shutil, "which", lambda _binary: None)
    runner.run_profile("host-audit", str(tmp_path / "results"))
    output = tmp_path / "results"
    assert output.stat().st_mode & 0o777 == 0o700
    assert (output / "minisoc-tool-results.json").stat().st_mode & 0o777 == 0o600
    assert (output / "minisoc-tool-report.md").stat().st_mode & 0o777 == 0o600


def test_tool_launch_error_is_recorded_and_other_tools_continue(tmp_path, monkeypatch):
    monkeypatch.setattr(runner.shutil, "which", lambda binary: f"/usr/bin/{binary}")
    calls = []

    def fake_execute(command, timeout, cwd):
        calls.append(command[0])
        if command[0].endswith("lynis"):
            raise FileNotFoundError("tool disappeared after discovery")
        return "completed", 0, "ok", ""

    monkeypatch.setattr(runner, "_execute_command", fake_execute)
    report = runner.run_profile("host-audit", str(tmp_path))
    assert len(calls) == 3
    assert report["results"][0]["status"] == "launch_error"
    assert report["summary"]["errors"] == 1
    assert report["summary"]["completed"] == 2


def test_subprocess_does_not_inherit_mini_soc_secrets(tmp_path, monkeypatch):
    import sys

    monkeypatch.setenv("MINISOC_API_TOKEN", "must-not-reach-child")
    command = [
        sys.executable,
        "-c",
        "import os; print(os.getenv('MINISOC_API_TOKEN', 'not-present'))",
    ]
    status, code, stdout, _stderr = runner._execute_command(command, 5, tmp_path)
    assert status == "completed"
    assert code == 0
    assert stdout.strip() == "not-present"


def test_subprocess_timeout_is_bounded_and_reported(tmp_path):
    import sys

    command = [sys.executable, "-c", "import time; time.sleep(10)"]
    status, code, _stdout, _stderr = runner._execute_command(command, 1, tmp_path)
    assert status == "timeout"
    assert code is None



def test_markdown_report_escapes_untrusted_target_and_ai_html():
    report = {
        "generated_at": "2026-12-24T00:00:00+00:00",
        "profile": "offline-pcap",
        "execution_mode": "allowlisted_read_only",
        "target": "capture-`<script>alert(1)</script>.pcap",
        "summary": {
            "configured_tools": 0, "completed": 0,
            "not_installed": 0, "errors": 0,
        },
        "results": [],
        "ai_analysis": {
            "local_advisory": "</code></pre><script>alert(2)</script> ```",
        },
        "limitations": [],
    }
    rendered = runner.render_report(report)
    assert "<script>" not in rendered
    assert "&lt;script&gt;" in rendered
    assert "&#96;&#96;&#96;" in rendered



def test_subprocess_descendant_cannot_hold_report_pipes_open(tmp_path):
    import sys
    import time

    program = (
        "import subprocess, sys; "
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(10)']); "
        "print('parent finished')"
    )
    started = time.monotonic()
    status, code, stdout, _stderr = runner._execute_command(
        [sys.executable, "-c", program], 5, tmp_path
    )
    elapsed = time.monotonic() - started
    assert status == "completed"
    assert code == 0
    assert "parent finished" in stdout
    assert elapsed < 4
