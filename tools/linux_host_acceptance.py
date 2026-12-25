"""Run native sensor acceptance on an operator-managed Linux host.

Requires installed Zeek and Suricata plus an operator-supplied benign PCAP.
No packages are installed and no live interface is opened.
"""
from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path


def main() -> int:
    capture = os.getenv("MINISOC_ACCEPTANCE_PCAP", "").strip()
    if not capture:
        print("FAIL: set MINISOC_ACCEPTANCE_PCAP to an approved benign PCAP.", file=sys.stderr)
        return 2
    path = Path(capture).expanduser()
    if not path.is_file():
        print("FAIL: acceptance PCAP does not exist.", file=sys.stderr)
        return 2
    os_release = platform.freedesktop_os_release()
    distro_id = os_release.get("ID", "").casefold()
    supported_ids = {"kali", "parrot", "blackarch", "arch"}
    if distro_id not in supported_ids:
        print(f"FAIL: expected Kali, Parrot, BlackArch or Arch; detected {distro_id or 'unknown'}.", file=sys.stderr)
        return 1
    zeek_path = shutil.which("zeek")
    suricata_path = shutil.which("suricata")
    print(json.dumps({
        "host": platform.node(),
        "distribution": os_release.get("PRETTY_NAME", distro_id),
        "distribution_id": distro_id,
        "kernel": platform.release(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "zeek": zeek_path,
        "suricata": suricata_path,
        "tshark": shutil.which("tshark"),
    }, indent=2))
    if not zeek_path or not suricata_path:
        print("FAIL: both Zeek and Suricata must already be installed.", file=sys.stderr)
        return 1

    discovery = subprocess.run(
        [sys.executable, "-m", "minisoc.platform_tools", "--json"],
        check=False, capture_output=True, text=True, timeout=30,
    )
    if discovery.returncode:
        print(discovery.stdout)
        print(discovery.stderr, file=sys.stderr)
        return discovery.returncode
    print(discovery.stdout)
    zeek_version = subprocess.run(
        [zeek_path, "--version"], check=False, capture_output=True, text=True, timeout=15
    )
    suricata_version = subprocess.run(
        [suricata_path, "--build-info"], check=False, capture_output=True, text=True, timeout=15
    )
    if zeek_version.returncode or suricata_version.returncode:
        print("FAIL: could not obtain native sensor version/build information.", file=sys.stderr)
        return 1
    print(json.dumps({
        "zeek_version": zeek_version.stdout.strip() or zeek_version.stderr.strip(),
        "suricata_build": "\\n".join(suricata_version.stdout.splitlines()[:8]),
    }, indent=2))
    print("Native tool discovery: PASS")
    try:
        from ot_native_sensor_replay import run_replay
        output = run_replay(
            path,
            sensor_format="both",
            output_dir=os.getenv("MINISOC_ACCEPTANCE_OUTPUT", "artifacts/linux-host-acceptance"),
            timeout=int(os.getenv("MINISOC_ACCEPTANCE_TIMEOUT", "900")),
        )
    except Exception as exc:  # surfaced as a failed acceptance result, not swallowed
        print(f"Native offline replay failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"status": "passed", "replay": output}, indent=2, default=str))
    if not output or any(int(item.get("flow_records", 0)) < 1 for item in output):
        print("FAIL: one or both sensors produced no normalized flow records.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
