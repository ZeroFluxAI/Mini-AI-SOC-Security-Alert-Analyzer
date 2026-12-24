"""Read-only discovery of native Linux security tools.

This module never installs packages, downloads binaries, starts sensors, or captures traffic.
It resolves tools already present on the host and can be used by sensor integrations.
"""
from __future__ import annotations

import argparse
import json
import platform as host_platform
import shlex
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, Sequence


@dataclass(frozen=True)
class PlatformInfo:
    system: str
    distro_id: str
    distro_name: str
    distro_variant: str
    version_id: str
    id_like: tuple[str, ...]
    family: str
    package_manager: str | None
    package_manager_path: str | None
    supported: bool


@dataclass(frozen=True)
class ToolSpec:
    name: str
    executable: str
    debian_package: str
    arch_package: str
    purpose: str


@dataclass(frozen=True)
class ToolAvailability:
    name: str
    executable: str
    path: str | None
    package: str | None
    package_installed: bool | None
    install_hint: str | None
    purpose: str

    @property
    def available(self) -> bool:
        return self.path is not None


class ToolUnavailable(RuntimeError):
    """Raised when a requested native executable is not installed or not on PATH."""


TOOL_SPECS: tuple[ToolSpec, ...] = (
    ToolSpec("zeek", "zeek", "zeek", "zeek", "Passive network metadata analysis"),
    ToolSpec("suricata", "suricata", "suricata", "suricata", "Network IDS and EVE flow output"),
    ToolSpec("tcpdump", "tcpdump", "tcpdump", "tcpdump", "Packet capture inspection"),
    ToolSpec("tshark", "tshark", "tshark", "wireshark-cli", "Packet metadata inspection"),
    ToolSpec("jq", "jq", "jq", "jq", "JSON sensor-log inspection"),
    ToolSpec("ip", "ip", "iproute2", "iproute2", "Linux interface and route metadata"),
    ToolSpec("ss", "ss", "iproute2", "iproute2", "Local socket metadata"),
    ToolSpec("journalctl", "journalctl", "systemd", "systemd", "Local service log inspection"),
)
_TOOL_BY_NAME = {item.name: item for item in TOOL_SPECS}


def _parse_os_release(path: str | Path) -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return values
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, raw_value = stripped.split("=", 1)
        try:
            parts = shlex.split(raw_value, comments=False, posix=True)
            value = parts[0] if parts else ""
        except ValueError:
            value = raw_value.strip().strip("\"'")
        values[key] = value
    return values


def detect_platform(
    os_release_path: str | Path = "/etc/os-release",
    *,
    marker_dir: str | Path = "/etc",
    system_name: str | None = None,
    which: Callable[[str], str | None] = shutil.which,
) -> PlatformInfo:
    """Identify Kali, Parrot, BlackArch/Arch and apt/pacman Linux families."""
    system = system_name or host_platform.system()
    values = _parse_os_release(os_release_path) if system == "Linux" else {}
    distro_id = values.get("ID", "unknown").strip().lower() or "unknown"
    pretty_name = values.get("PRETTY_NAME", distro_id.capitalize())
    version_id = values.get("VERSION_ID", "")
    id_like = tuple(
        token.strip().lower()
        for token in values.get("ID_LIKE", "").split()
        if token.strip()
    )
    marker_root = Path(marker_dir)
    blackarch_marker = any(
        (marker_root / name).is_file()
        for name in ("blackarch-release", "blackarch-release")
    )
    blackarch = distro_id == "blackarch" or blackarch_marker

    family = "unknown"
    if system == "Linux":
        identity = {distro_id, *id_like}
        if blackarch or identity.intersection({"arch", "archlinux", "blackarch"}):
            family = "arch"
        elif identity.intersection({"kali", "parrot", "debian", "ubuntu"}):
            family = "debian"
        elif which("pacman"):
            family = "arch"
        elif which("apt-get") or which("apt"):
            family = "debian"

    package_manager: str | None = None
    package_manager_path: str | None = None
    if family == "arch":
        package_manager = "pacman"
        package_manager_path = which("pacman")
    elif family == "debian":
        package_manager = "apt"
        package_manager_path = which("apt-get") or which("apt")

    variant = "blackarch" if blackarch else distro_id
    return PlatformInfo(
        system=system,
        distro_id=distro_id,
        distro_name=pretty_name,
        distro_variant=variant,
        version_id=version_id,
        id_like=id_like,
        family=family,
        package_manager=package_manager,
        package_manager_path=package_manager_path,
        supported=system == "Linux" and family in {"debian", "arch"},
    )


def _package_state(
    platform_info: PlatformInfo,
    package: str,
    *,
    which: Callable[[str], str | None],
    runner: Callable[..., subprocess.CompletedProcess[str]],
) -> bool | None:
    """Return package state using read-only dpkg-query or pacman -Q calls."""
    if platform_info.package_manager == "apt":
        query_path = which("dpkg-query")
        if not query_path:
            return None
        command = [query_path, "-W", "-f=\${db:Status-Abbrev}", package]
    elif platform_info.package_manager == "pacman":
        query_path = platform_info.package_manager_path or which("pacman")
        if not query_path:
            return None
        command = [query_path, "-Q", package]
    else:
        return None

    try:
        result = runner(
            command,
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if platform_info.package_manager == "apt":
        return result.returncode == 0 and result.stdout.strip().startswith("ii")
    return result.returncode == 0


def discover_tools(
    platform_info: PlatformInfo | None = None,
    *,
    tool_names: Sequence[str] | None = None,
    which: Callable[[str], str | None] = shutil.which,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    query_packages: bool = True,
) -> list[ToolAvailability]:
    """Locate supported host tools; package queries are read-only and optional."""
    detected = platform_info or detect_platform(which=which)
    selected = tuple(tool_names) if tool_names is not None else tuple(_TOOL_BY_NAME)
    unknown = sorted(set(selected) - set(_TOOL_BY_NAME))
    if unknown:
        raise ValueError(f"unknown tool name(s): {', '.join(unknown)}")

    results: list[ToolAvailability] = []
    for name in selected:
        spec = _TOOL_BY_NAME[name]
        path = which(spec.executable)
        if detected.family == "debian":
            package = spec.debian_package
        elif detected.family == "arch":
            package = spec.arch_package
        else:
            package = None
        installed = (
            _package_state(detected, package, which=which, runner=runner)
            if query_packages and package
            else None
        )
        hint = None
        if not path and package and detected.package_manager:
            if detected.package_manager == "apt":
                hint = f"sudo apt install {package}"
            elif detected.package_manager == "pacman":
                hint = f"sudo pacman -S {package}"
        results.append(ToolAvailability(
            name=name,
            executable=spec.executable,
            path=path,
            package=package,
            package_installed=installed,
            install_hint=hint,
            purpose=spec.purpose,
        ))
    return results


def resolve_tool_path(
    name: str,
    *,
    which: Callable[[str], str | None] = shutil.which,
    platform_info: PlatformInfo | None = None,
) -> str:
    """Resolve an already-installed executable without invoking a package manager."""
    spec = _TOOL_BY_NAME.get(name)
    if spec is None:
        raise ValueError(f"unknown tool name: {name}")
    path = which(spec.executable)
    if path:
        return path

    detected = platform_info or detect_platform(which=which)
    package = (
        spec.debian_package if detected.family == "debian"
        else spec.arch_package if detected.family == "arch"
        else None
    )
    hint = ""
    if package and detected.package_manager == "apt":
        hint = f" Suggested package command: sudo apt install {package}."
    elif package and detected.package_manager == "pacman":
        hint = f" Suggested package command: sudo pacman -S {package}."
    raise ToolUnavailable(
        f"'{spec.executable}' was not found on PATH; install it from your distribution's "
        f"repositories or add its existing binary directory to PATH.{hint}"
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only inventory of native security tools already installed on this host."
    )
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON.")
    parser.add_argument(
        "--require",
        action="append",
        choices=tuple(_TOOL_BY_NAME),
        default=[],
        help="Return exit code 1 if a requested executable is unavailable; repeat as needed.",
    )
    parser.add_argument(
        "--skip-package-query",
        action="store_true",
        help="Only inspect PATH; do not query dpkg or pacman package databases.",
    )
    args = parser.parse_args(argv)

    detected = detect_platform()
    tools = discover_tools(detected, query_packages=not args.skip_package_query)
    payload = {
        "platform": asdict(detected),
        "tools": [
            {**asdict(item), "available": item.available}
            for item in tools
        ],
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"Platform: {detected.distro_name} ({detected.distro_variant})")
        print(f"Package family: {detected.family}")
        manager = detected.package_manager_path or "not found"
        print(f"Package manager: {detected.package_manager or 'unknown'} ({manager})")
        print("Native tools:")
        for item in tools:
            status = "FOUND" if item.available else "MISSING"
            package_state = (
                "yes" if item.package_installed is True
                else "no" if item.package_installed is False
                else "unknown"
            )
            print(
                f"  [{status}] {item.name}: {item.path or 'not on PATH'} "
                f"(package={item.package or 'unknown'}, package-installed={package_state})"
            )
            if item.install_hint and not item.available:
                print(f"           optional hint: {item.install_hint}")
        print("No packages were installed and no sensor process was started.")

    missing = {item.name for item in tools if not item.available}
    return 1 if any(name in missing for name in args.require) else 0


if __name__ == "__main__":
    raise SystemExit(main())
