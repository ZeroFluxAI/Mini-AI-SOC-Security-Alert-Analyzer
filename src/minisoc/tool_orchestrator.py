"""Safe, allowlisted local security-tool orchestration for Mini SOC."""
from __future__ import annotations

import argparse
import html
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from minisoc.ai_gateway import request_tiered_advisories
from minisoc.detection import Alert
from minisoc.models import SecurityEvent, Severity

MAX_OUTPUT_BYTES = 2 * 1024 * 1024
DEFAULT_TIMEOUT = 180
MAX_TIMEOUT = 900
EVIDENCE_ROOT = Path(
    os.environ.get("MINISOC_EVIDENCE_ROOT", "~/minisoc-evidence")
).expanduser().resolve()
DIRECTORY_PROFILES = {"filesystem-audit", "malware-scan"}
TARGET_REQUIRED_PROFILES = {"filesystem-audit", "malware-scan", "offline-pcap"}
PROFILES: dict[str, list[dict[str, Any]]] = {
    "host-audit": [
        {"name": "lynis", "binary": "lynis", "args": ["audit", "system", "--quick", "--no-colors"], "timeout": 600},
        {"name": "listening-services", "binary": "ss", "args": ["-tulpen"]},
        {"name": "recent-system-warnings", "binary": "journalctl", "args": ["-p", "warning", "-n", "200", "--no-pager"]},
    ],
    "filesystem-audit": [
        {"name": "trivy-filesystem", "binary": "trivy", "args": ["fs", "--scanners", "vuln,misconfig,secret", "--format", "json"]},
    ],
    "endpoint-audit": [
        {"name": "osquery-process-inventory", "binary": "osqueryi", "args": ["--json", "SELECT pid, name, path, cmdline FROM processes LIMIT 200;"]},
        {"name": "osquery-listening-ports", "binary": "osqueryi", "args": ["--json", "SELECT pid, address, port, protocol, family FROM listening_ports LIMIT 200;"]},
        {"name": "osquery-logged-in-users", "binary": "osqueryi", "args": ["--json", "SELECT user, type, host, time FROM logged_in_users LIMIT 100;"]},
    ],
    "malware-scan": [
        {"name": "clamav-scan", "binary": "clamscan", "args": ["--recursive", "--infected", "--no-summary"], "timeout": 900},
    ],
    "offline-pcap": [
        {"name": "zeek-offline", "binary": "zeek", "args": ["-r"]},
        {"name": "suricata-offline", "binary": "suricata", "args": ["-r"]},
        {"name": "tshark-offline-summary", "binary": "tshark", "args": ["-r", "-q", "-z", "io,phs"]},
    ],
}


def _safe_child_path(raw: str, must_be_dir: bool = False) -> Path:
    candidate = Path(raw).expanduser().resolve(strict=True)
    try:
        candidate.relative_to(EVIDENCE_ROOT)
    except ValueError as exc:
        raise ValueError(
            f"path must be inside configured evidence root: {EVIDENCE_ROOT}"
        ) from exc
    if must_be_dir and not candidate.is_dir():
        raise ValueError("filesystem-audit target must be a directory")
    if not must_be_dir and not candidate.is_file():
        raise ValueError("offline-pcap input must be a regular file")
    return candidate


def _drain_bounded(stream: Any) -> str:
    """Drain a child pipe fully while retaining at most MAX_OUTPUT_BYTES in memory."""
    chunks: list[bytes] = []
    retained = 0
    truncated = False
    while True:
        chunk = stream.read(65_536)
        if not chunk:
            break
        remaining = MAX_OUTPUT_BYTES - retained
        if remaining > 0:
            kept = chunk[:remaining]
            chunks.append(kept)
            retained += len(kept)
        if len(chunk) > remaining:
            truncated = True
    text = b"".join(chunks).decode("utf-8", errors="replace")
    return text + ("\n[output truncated]" if truncated else "")


def _tool_environment() -> dict[str, str]:
    """Do not expose Mini SOC/API/AI secrets to child security-tool processes."""
    allowed = (
        "PATH", "HOME", "LANG", "LC_ALL", "TMPDIR",
        "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "LD_LIBRARY_PATH",
    )
    environment = {key: os.environ[key] for key in allowed if key in os.environ}
    environment["NO_COLOR"] = "1"
    return environment


def _execute_command(
    command: list[str], timeout: int, cwd: Path
) -> tuple[str, int | None, str, str]:
    """Run a fixed command without a shell, bounded pipes, secrets or orphaned children."""
    if not command or any(not isinstance(part, str) or "\x00" in part for part in command):
        raise ValueError("tool command must contain valid argument strings")
    process = subprocess.Popen(
        command,
        shell=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=cwd,
        env=_tool_environment(),
        start_new_session=(os.name == "posix"),
    )
    assert process.stdout is not None and process.stderr is not None
    with ThreadPoolExecutor(max_workers=2) as pool:
        stdout_future = pool.submit(_drain_bounded, process.stdout)
        stderr_future = pool.submit(_drain_bounded, process.stderr)
        try:
            exit_code = process.wait(timeout=timeout)
            status = "completed" if exit_code == 0 else "tool_error"
        except subprocess.TimeoutExpired:
            if os.name == "posix":
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            else:
                process.kill()
            process.wait()
            exit_code, status = None, "timeout"
        try:
            stdout = stdout_future.result(timeout=1)
            stderr = stderr_future.result(timeout=1)
        except FutureTimeoutError:
            # A tool may exit while a child keeps inherited pipes open. Do not let
            # an orphaned descendant hold the investigation open indefinitely.
            if os.name == "posix":
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            stdout = stdout_future.result()
            stderr = stderr_future.result()
        return status, exit_code, stdout, stderr


def _write_private_file(path: Path, content: str) -> None:
    """Write owner-only regular files and refuse symlink redirection."""
    if path.is_symlink():
        raise ValueError(f"refusing symlink output file: {path.name}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    flags |= getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(path, flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise ValueError(f"refusing non-regular output file: {path.name}")
        if os.name == "posix":
            os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            descriptor = -1
            stream.write(content)
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _prepare_output_directory(raw: str) -> Path:
    requested = Path(raw).expanduser()
    if requested.is_symlink():
        raise ValueError("output directory must not be a symlink")
    requested.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not requested.is_dir():
        raise ValueError("output path must be a directory")
    if os.name == "posix":
        requested.chmod(0o700)
    return requested.resolve(strict=True)


def _escape_markdown_code(value: object) -> str:
    """Escape untrusted text for inline code without allowing delimiter breakout."""
    return html.escape(str(value)).replace("`", "&#96;")


def render_report(report: dict[str, Any]) -> str:
    lines = [
        "# Mini SOC Tool Investigation Report", "",
        f"- Generated: {report['generated_at']}", f"- Profile: {report['profile']}",
        f"- Execution: {report['execution_mode']}",
        f"- Target: <code>{_escape_markdown_code(report['target'] or 'Local host')}</code>", "",
        "## Execution summary", "",
        f"- Configured tools: {report['summary']['configured_tools']}",
        f"- Completed: {report['summary']['completed']}",
        f"- Not installed: {report['summary']['not_installed']}",
        f"- Errors/timeouts: {report['summary']['errors']}", "", "## Tool results", "",
    ]
    for result in report["results"]:
        lines.extend([f"### {result['tool']}", f"- Status: {result['status']}", f"- Exit code: {result['exit_code']}", ""])
    ai = report.get("ai_analysis")
    if ai:
        lines.extend(["## AI advisory (non-authoritative)", ""])
        if ai.get("error"):
            lines.append("AI analysis unavailable: " + html.escape(str(ai["error"])))
        else:
            for key, label in (("local_advisory", "Local model"), ("remote_advisory", "Enterprise API")):
                value = ai.get(key)
                if value:
                    safe_value = html.escape(str(value)).replace("```", "&#96;&#96;&#96;")
                    lines.extend([
                        "### " + label,
                        "<pre><code>",
                        safe_value,
                        "</code></pre>",
                        "",
                    ])
    lines.extend([
        "## Analyst validation", "",
        "Tool exit status is not a security verdict. Review raw output, verify asset ownership and scope, and validate each finding before response.",
        "", "## Safety limitations", "",
    ])
    lines.extend(f"- {item}" for item in report["limitations"])
    return "\n".join(lines) + "\n"


def run_profile(
    profile: str,
    output_dir: str,
    target: str | None = None,
    timeout: int = DEFAULT_TIMEOUT,
    ai_tier: str = "small",
    allow_remote_evidence: bool = False,
) -> dict[str, Any]:
    if profile not in PROFILES:
        raise ValueError(f"unsupported profile: {profile}")
    if ai_tier not in {"small", "local", "industrial"}:
        raise ValueError("AI tier must be small, local, or industrial")
    if not 1 <= timeout <= MAX_TIMEOUT:
        raise ValueError(f"timeout must be between 1 and {MAX_TIMEOUT} seconds")
    if profile in TARGET_REQUIRED_PROFILES and not target:
        raise ValueError(f"{profile} requires --target inside the evidence root")
    if profile not in TARGET_REQUIRED_PROFILES and target:
        raise ValueError(f"{profile} does not accept a target path")
    target_path = _safe_child_path(target, profile in DIRECTORY_PROFILES) if target else None
    destination = _prepare_output_directory(output_dir)

    results = []
    for spec in PROFILES[profile]:
        binary = shutil.which(spec["binary"])
        if not binary:
            result = {
                "tool": spec["name"], "status": "not_installed",
                "exit_code": None, "stdout": "", "stderr": "",
            }
        else:
            command = [binary, *spec["args"]]
            if target_path:
                command.append(str(target_path))
            try:
                status, exit_code, stdout, stderr = _execute_command(
                    command, min(timeout, spec.get("timeout", timeout)), destination,
                )
            except OSError as exc:
                status, exit_code = "launch_error", None
                stdout, stderr = "", f"Unable to launch tool: {type(exc).__name__}"
            result = {
                "tool": spec["name"], "status": status,
                "exit_code": exit_code, "stdout": stdout, "stderr": stderr,
            }
        results.append(result)
        _write_private_file(destination / f"{spec['name']}.stdout.txt", result["stdout"])
        _write_private_file(destination / f"{spec['name']}.stderr.txt", result["stderr"])

    report = {
        "schema_version": 1,
        "generated_at": datetime.now(UTC).isoformat(),
        "profile": profile,
        "execution_mode": "allowlisted_read_only",
        "target": str(target_path) if target_path else None,
        "results": results,
        "summary": {
            "configured_tools": len(results),
            "completed": sum(item["status"] == "completed" for item in results),
            "not_installed": sum(item["status"] == "not_installed" for item in results),
            "errors": sum(
                item["status"] in {"tool_error", "timeout", "launch_error"}
                for item in results
            ),
        },
        "limitations": [
            "Tool output is evidence, not a verified vulnerability finding.",
            "No active network scans, exploitation, remediation, or OT control operations are run.",
            "Analyst validation and authorized scope confirmation are required.",
        ],
    }
    if ai_tier != "small":
        try:
            evidence = [
                SecurityEvent(
                    source="minisoc-tool-runner",
                    source_type="security_tool",
                    event_type="security.tool_output",
                    severity=(
                        Severity.HIGH
                        if item["status"] in {"tool_error", "timeout", "launch_error"}
                        else Severity.INFO
                    ),
                    message=(item["stdout"] + "\n" + item["stderr"])[:500],
                    raw={},
                    tags=[item["tool"], item["status"]],
                )
                for item in results[:20]
            ]
            advisory_alert = Alert(
                rule_id="MINISOC-TOOL-REVIEW",
                title="Security tool output review",
                severity=Severity.MEDIUM,
                description=(
                    "Review bounded output from the selected defensive tool profile. "
                    "This advisory does not validate findings or authorize response."
                ),
                event_ids=[event.event_id for event in evidence],
            )
            report["ai_analysis"] = request_tiered_advisories(
                advisory_alert, evidence, scale=ai_tier,
                remote_evidence_opt_in=allow_remote_evidence,
            )
        except (OSError, ValueError, RuntimeError) as exc:
            report["ai_analysis"] = {"mode": ai_tier, "error": str(exc)}

    _write_private_file(
        destination / "minisoc-tool-results.json",
        json.dumps(report, indent=2),
    )
    _write_private_file(destination / "minisoc-tool-report.md", render_report(report))
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--profile", choices=sorted(PROFILES))
    parser.add_argument("--target")
    parser.add_argument("--output-dir", default="./minisoc-investigation")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    parser.add_argument("--ai-tier", choices=["small", "local", "industrial"], default="small")
    parser.add_argument(
        "--allow-remote-evidence",
        action="store_true",
        help="explicitly permit sending minimized tool evidence to the configured enterprise AI API",
    )
    args = parser.parse_args(argv)
    if args.list:
        for name, tools in PROFILES.items():
            print(
                name + ": " + ", ".join(
                    f"{item['name']}={'available' if shutil.which(item['binary']) else 'missing'}"
                    for item in tools
                )
            )
        return 0
    if not args.profile:
        parser.error("--profile is required unless --list is used")
    try:
        report = run_profile(
            args.profile, args.output_dir, args.target, args.timeout,
            args.ai_tier, args.allow_remote_evidence,
        )
    except (OSError, ValueError) as exc:
        print(f"Mini SOC: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report["summary"], indent=2))
    print(f"Report: {Path(args.output_dir).expanduser().resolve() / 'minisoc-tool-report.md'}")
    return 0 if report["summary"]["errors"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
