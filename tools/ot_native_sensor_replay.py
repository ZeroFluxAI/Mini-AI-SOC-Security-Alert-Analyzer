"""Run installed Zeek/Suricata binaries against a local PCAP in offline-read mode.

No live interface is opened, no packets are transmitted, and no Mini SOC API request is sent.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Callable, Sequence

from minisoc.ot_sensors import suricata_eve_to_flow, zeek_conn_to_flow
from minisoc.platform_tools import ToolUnavailable, resolve_tool_path

MAX_PCAP_BYTES = 2 * 1024 * 1024 * 1024
MAX_LOG_BYTES = 512 * 1024 * 1024
MAX_TIMEOUT_SECONDS = 900
PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x0a\x0d\x0d\x0a",
}


def validate_pcap(path: str | Path) -> Path:
    """Require a regular, bounded classic-PCAP or PCAPNG file."""
    capture = Path(path).expanduser().resolve()
    if not capture.is_file():
        raise ValueError("PCAP input must be an existing regular file")
    size = capture.stat().st_size
    if size < 4:
        raise ValueError("PCAP input is empty or truncated")
    if size > MAX_PCAP_BYTES:
        raise ValueError(f"PCAP input exceeds the {MAX_PCAP_BYTES}-byte safety limit")
    with capture.open("rb") as handle:
        magic = handle.read(4)
    if magic not in PCAP_MAGICS:
        raise ValueError("input does not have a recognized PCAP or PCAPNG header")
    return capture


def find_suricata_config(supplied: str | Path | None = None) -> Path:
    """Find an existing Suricata YAML config; do not create or modify one."""
    candidates: list[Path] = []
    if supplied:
        candidates.append(Path(supplied).expanduser())
    env_value = os.getenv("MINISOC_SURICATA_CONFIG")
    if env_value:
        candidates.append(Path(env_value).expanduser())
    candidates.extend((
        Path("/etc/suricata/suricata.yaml"),
        Path("/usr/local/etc/suricata/suricata.yaml"),
        Path("/usr/share/suricata/suricata.yaml"),
    ))
    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    raise ValueError(
        "Suricata configuration was not found; pass --suricata-config or set "
        "MINISOC_SURICATA_CONFIG. The utility will not generate or modify a sensor config."
    )


def _child_environment() -> dict[str, str]:
    """Avoid passing application/API secrets to local sensor subprocesses."""
    allowed = (
        "PATH", "HOME", "LANG", "LC_ALL", "TZ", "LD_LIBRARY_PATH",
        "ZEEKPATH", "ZEEK_PLUGIN_PATH",
    )
    return {key: os.environ[key] for key in allowed if key in os.environ}


def _run_command(
    command: list[str],
    *,
    cwd: Path,
    timeout: int,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> None:
    try:
        result = runner(
            command,
            cwd=str(cwd),
            env=_child_environment(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"{Path(command[0]).name} exceeded the {timeout}-second timeout") from exc
    except OSError as exc:
        raise RuntimeError(f"could not execute {Path(command[0]).name}: {exc}") from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "no diagnostic output").strip()
        raise RuntimeError(
            f"{Path(command[0]).name} exited with status {result.returncode}: {detail[-1200:]}"
        )


def _parse_flow_log(path: Path, sensor_format: str) -> dict[str, object]:
    """Count normalized flow metadata; discard raw records after each line."""
    if not path.is_file():
        raise RuntimeError(f"sensor did not produce the expected log file: {path}")
    if path.stat().st_size > MAX_LOG_BYTES:
        raise RuntimeError(f"sensor log exceeds the {MAX_LOG_BYTES}-byte safety limit")

    parser = zeek_conn_to_flow if sensor_format == "zeek" else suricata_eve_to_flow
    count = 0
    ignored = 0
    malformed = 0
    protocols: Counter[str] = Counter()
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            try:
                record = json.loads(line)
                if not isinstance(record, dict):
                    raise ValueError("sensor JSON line must be an object")
                if sensor_format == "suricata" and record.get("event_type") != "flow":
                    ignored += 1
                    continue
                flow = parser(record)
            except (json.JSONDecodeError, TypeError, ValueError, OverflowError):
                malformed += 1
                continue
            count += 1
            protocol = flow.application_protocol
            if protocol is not None:
                protocols[getattr(protocol, "value", str(protocol))] += 1

    return {
        "sensor": sensor_format,
        "flow_records": count,
        "ignored_non_flow_records": ignored,
        "malformed_records": malformed,
        "protocol_hints": dict(sorted(protocols.items())),
        "log_file": str(path),
    }


def run_zeek_replay(
    capture: Path,
    output_dir: Path,
    *,
    timeout: int = 300,
    resolver: Callable[[str], str] = resolve_tool_path,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> dict[str, object]:
    """Use the host's Zeek binary to read a PCAP and emit JSON conn.log."""
    output_dir.mkdir(parents=True, exist_ok=False)
    executable = resolver("zeek")
    config_script = output_dir / "minisoc-json-logs.zeek"
    config_script.write_text("redef LogAscii::use_json = T;\n", encoding="utf-8")
    command = [executable, "-C", "-r", str(capture), str(config_script)]
    _run_command(command, cwd=output_dir, timeout=timeout, runner=runner)
    return _parse_flow_log(output_dir / "conn.log", "zeek")


def run_suricata_replay(
    capture: Path,
    output_dir: Path,
    *,
    config: Path,
    timeout: int = 300,
    resolver: Callable[[str], str] = resolve_tool_path,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> dict[str, object]:
    """Use the host's Suricata binary in offline PCAP-read mode and parse EVE flow events."""
    output_dir.mkdir(parents=True, exist_ok=False)
    executable = resolver("suricata")
    command = [
        executable, "-r", str(capture), "-c", str(config), "-l", str(output_dir),
    ]
    _run_command(command, cwd=output_dir, timeout=timeout, runner=runner)
    return _parse_flow_log(output_dir / "eve.json", "suricata")


def run_replay(
    pcap_path: str | Path,
    *,
    sensor_format: str = "both",
    output_dir: str | Path | None = None,
    suricata_config: str | Path | None = None,
    timeout: int = 300,
    resolver: Callable[[str], str] = resolve_tool_path,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> list[dict[str, object]]:
    if sensor_format not in {"zeek", "suricata", "both"}:
        raise ValueError("sensor_format must be zeek, suricata or both")
    if not 1 <= timeout <= MAX_TIMEOUT_SECONDS:
        raise ValueError(f"timeout must be between 1 and {MAX_TIMEOUT_SECONDS} seconds")
    capture = validate_pcap(pcap_path)
    formats = ("zeek", "suricata") if sensor_format == "both" else (sensor_format,)
    config = find_suricata_config(suricata_config) if "suricata" in formats else None

    if output_dir is None:
        with tempfile.TemporaryDirectory(prefix="minisoc-ot-replay-") as temp:
            return _run_formats(
                capture, formats, Path(temp), config, timeout, resolver, runner
            )
    destination = Path(output_dir).expanduser().resolve()
    destination.mkdir(parents=True, exist_ok=True)
    return _run_formats(capture, formats, destination, config, timeout, resolver, runner)


def _run_formats(
    capture: Path,
    formats: tuple[str, ...],
    base_dir: Path,
    config: Path | None,
    timeout: int,
    resolver: Callable[[str], str],
    runner: Callable[..., subprocess.CompletedProcess[str]],
) -> list[dict[str, object]]:
    results: list[dict[str, object]] = []
    if "zeek" in formats:
        results.append(run_zeek_replay(
            capture, base_dir / "zeek", timeout=timeout, resolver=resolver, runner=runner
        ))
    if "suricata" in formats:
        if config is None:
            raise ValueError("Suricata config is required for Suricata replay")
        results.append(run_suricata_replay(
            capture, base_dir / "suricata", config=config,
            timeout=timeout, resolver=resolver, runner=runner,
        ))
    return results


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pcap", required=True, help="Existing local PCAP/PCAPNG lab capture")
    parser.add_argument("--format", choices=("zeek", "suricata", "both"), default="both")
    parser.add_argument("--suricata-config", help="Existing Suricata YAML configuration")
    parser.add_argument("--output-dir", help="Keep sensor logs under this new/empty directory")
    parser.add_argument("--timeout", type=int, default=300)
    args = parser.parse_args(argv)
    try:
        results = run_replay(
            args.pcap,
            sensor_format=args.format,
            output_dir=args.output_dir,
            suricata_config=args.suricata_config,
            timeout=args.timeout,
        )
    except (OSError, ValueError, RuntimeError, ToolUnavailable) as exc:
        print(f"Mini SOC offline sensor replay failed: {exc}", file=sys.stderr)
        return 1

    print(json.dumps({
        "mode": "offline PCAP replay using host-installed sensor binaries",
        "network_capture_started": False,
        "traffic_transmitted": False,
        "mini_soc_api_contacted": False,
        "results": results,
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
