"""Safe, allowlisted local security-tool orchestration for Mini SOC."""
from __future__ import annotations
import argparse, json, os, shutil, subprocess, sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

MAX_OUTPUT_BYTES = 2 * 1024 * 1024
DEFAULT_TIMEOUT = 180
MAX_TIMEOUT = 900
EVIDENCE_ROOT = Path(os.environ.get("MINISOC_EVIDENCE_ROOT", "~/minisoc-evidence")).expanduser().resolve()
PROFILES: dict[str, list[dict[str, Any]]] = {
    "host-audit": [
        {"name": "lynis", "binary": "lynis", "args": ["audit", "system", "--quick", "--no-colors"], "timeout": 600},
        {"name": "listening-services", "binary": "ss", "args": ["-tulpen"]},
        {"name": "recent-system-warnings", "binary": "journalctl", "args": ["-p", "warning", "-n", "200", "--no-pager"]},
    ],
    "filesystem-audit": [
        {"name": "trivy-filesystem", "binary": "trivy", "args": ["fs", "--scanners", "vuln,misconfig,secret", "--format", "json"]},
    ],
    "offline-pcap": [
        {"name": "zeek-offline", "binary": "zeek", "args": ["-r"]},
        {"name": "suricata-offline", "binary": "suricata", "args": ["-r"]},
        {"name": "tshark-offline-summary", "binary": "tshark", "args": ["-r", "-q", "-z", "io,phs"]},
    ],
}

def _safe_child_path(raw: str, must_exist: bool) -> Path:
    candidate = Path(raw).expanduser().resolve(strict=must_exist)
    try:
        candidate.relative_to(EVIDENCE_ROOT)
    except ValueError as exc:
        raise ValueError(f"path must be inside configured evidence root: {EVIDENCE_ROOT}") from exc
    if must_exist and not candidate.is_file():
        raise ValueError("input must be a regular file")
    return candidate

def _bounded(value: str) -> str:
    encoded = value.encode("utf-8", errors="replace")
    return value if len(encoded) <= MAX_OUTPUT_BYTES else encoded[:MAX_OUTPUT_BYTES].decode("utf-8", errors="ignore") + "\n[output truncated]"

def render_report(report: dict[str, Any]) -> str:
    lines = [
        "# Mini SOC Tool Investigation Report", "",
        f"- Generated: {report['generated_at']}", f"- Profile: {report['profile']}",
        f"- Execution: {report['execution_mode']}", f"- Target: {report['target'] or 'Local host'}", "",
        "## Execution summary", "",
        f"- Configured tools: {report['summary']['configured_tools']}",
        f"- Completed: {report['summary']['completed']}",
        f"- Not installed: {report['summary']['not_installed']}",
        f"- Errors/timeouts: {report['summary']['errors']}", "", "## Tool results", "",
    ]
    for result in report["results"]:
        lines.extend([f"### {result['tool']}", f"- Status: {result['status']}", f"- Exit code: {result['exit_code']}", ""])
    lines.extend(["## Analyst validation", "", "Tool exit status is not a security verdict. Review raw output, verify asset ownership and scope, and validate each finding before response.", "", "## Safety limitations", ""])
    lines.extend(f"- {item}" for item in report["limitations"])
    return "\n".join(lines) + "\n"

def run_profile(profile: str, output_dir: str, target: str | None = None, timeout: int = DEFAULT_TIMEOUT) -> dict[str, Any]:
    if profile not in PROFILES:
        raise ValueError(f"unsupported profile: {profile}")
    if not 1 <= timeout <= MAX_TIMEOUT:
        raise ValueError(f"timeout must be between 1 and {MAX_TIMEOUT} seconds")
    if profile == "host-audit" and target:
        raise ValueError("host-audit does not accept a target path")
    if profile != "host-audit" and not target:
        raise ValueError(f"{profile} requires --target inside the evidence root")
    target_path = _safe_child_path(target, True) if target else None
    if profile == "filesystem-audit" and not target_path.is_dir():
        raise ValueError("filesystem-audit target must be a directory")
    destination = Path(output_dir).expanduser().resolve()
    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
    try: destination.chmod(0o700)
    except OSError: pass
    results = []
    for spec in PROFILES[profile]:
        binary = shutil.which(spec["binary"])
        if not binary:
            result = {"tool": spec["name"], "status": "not_installed", "exit_code": None, "stdout": "", "stderr": ""}
        else:
            command = [binary, *spec["args"]]
            if target_path: command.append(str(target_path))
            try:
                done = subprocess.run(command, shell=False, capture_output=True, text=True, errors="replace", timeout=min(timeout, spec.get("timeout", timeout)), check=False, env={**os.environ, "NO_COLOR": "1"})
                result = {"tool": spec["name"], "status": "completed" if done.returncode == 0 else "tool_error", "exit_code": done.returncode, "stdout": _bounded(done.stdout), "stderr": _bounded(done.stderr)}
            except subprocess.TimeoutExpired as exc:
                stdout = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
                stderr = exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
                result = {"tool": spec["name"], "status": "timeout", "exit_code": None, "stdout": _bounded(stdout), "stderr": _bounded(stderr)}
        results.append(result)
        (destination / f"{spec['name']}.stdout.txt").write_text(result["stdout"], encoding="utf-8")
        (destination / f"{spec['name']}.stderr.txt").write_text(result["stderr"], encoding="utf-8")
    report = {
        "schema_version": 1, "generated_at": datetime.now(UTC).isoformat(), "profile": profile,
        "execution_mode": "allowlisted_read_only", "target": str(target_path) if target_path else None,
        "results": results,
        "summary": {"configured_tools": len(results), "completed": sum(r["status"] == "completed" for r in results), "not_installed": sum(r["status"] == "not_installed" for r in results), "errors": sum(r["status"] in {"tool_error", "timeout"} for r in results)},
        "limitations": ["Tool output is evidence, not a verified vulnerability finding.", "No active network scans, exploitation, remediation, or OT control operations are run.", "Analyst validation and authorized scope confirmation are required."],
    }
    (destination / "minisoc-tool-results.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (destination / "minisoc-tool-report.md").write_text(render_report(report), encoding="utf-8")
    return report

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--profile", choices=sorted(PROFILES))
    parser.add_argument("--target")
    parser.add_argument("--output-dir", default="./minisoc-investigation")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    args = parser.parse_args(argv)
    if args.list:
        for name, tools in PROFILES.items():
            print(name + ": " + ", ".join(f"{x['name']}={'available' if shutil.which(x['binary']) else 'missing'}" for x in tools))
        return 0
    if not args.profile: parser.error("--profile is required unless --list is used")
    try: report = run_profile(args.profile, args.output_dir, args.target, args.timeout)
    except (OSError, ValueError) as exc:
        print(f"Mini SOC: {exc}", file=sys.stderr); return 2
    print(json.dumps(report["summary"], indent=2))
    print(f"Report: {Path(args.output_dir).expanduser().resolve() / 'minisoc-tool-report.md'}")
    return 0 if report["summary"]["errors"] == 0 else 1

if __name__ == "__main__":
    raise SystemExit(main())
