from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from minisoc.platform_tools import (
    ToolUnavailable,
    detect_platform,
    discover_tools,
    resolve_tool_path,
)


def _release(tmp_path: Path, content: str) -> Path:
    path = tmp_path / "os-release"
    path.write_text(content, encoding="utf-8")
    return path


@pytest.mark.parametrize(
    ("os_release", "expected_variant", "expected_family", "manager"),
    [
        ('ID=kali\nPRETTY_NAME="Kali GNU/Linux"\nID_LIKE=debian\n', "kali", "debian", "apt"),
        ('ID=parrot\nPRETTY_NAME="Parrot Security"\nID_LIKE=debian\n', "parrot", "debian", "apt"),
        ('ID=blackarch\nPRETTY_NAME="BlackArch Linux"\nID_LIKE=archlinux\n', "blackarch", "arch", "pacman"),
    ],
)
def test_detects_supported_security_distributions(
    tmp_path, os_release, expected_variant, expected_family, manager
):
    lookup = {"apt-get": "/usr/bin/apt-get", "pacman": "/usr/bin/pacman"}
    detected = detect_platform(
        _release(tmp_path, os_release),
        marker_dir=tmp_path,
        system_name="Linux",
        which=lambda name: lookup.get(name),
    )
    assert detected.distro_variant == expected_variant
    assert detected.family == expected_family
    assert detected.package_manager == manager
    assert detected.supported is True


def test_detects_blackarch_marker_on_arch_base(tmp_path):
    release = _release(tmp_path, 'ID=arch\nPRETTY_NAME="Arch Linux"\nID_LIKE=arch\n')
    (tmp_path / "blackarch-release").write_text("BlackArch", encoding="utf-8")
    detected = detect_platform(
        release,
        marker_dir=tmp_path,
        system_name="Linux",
        which=lambda name: "/usr/bin/pacman" if name == "pacman" else None,
    )
    assert detected.distro_variant == "blackarch"
    assert detected.family == "arch"


def test_unknown_linux_can_fall_back_to_detected_package_manager(tmp_path):
    release = _release(tmp_path, 'ID=custom-linux\nPRETTY_NAME="Custom Linux"\n')
    detected = detect_platform(
        release,
        marker_dir=tmp_path,
        system_name="Linux",
        which=lambda name: "/usr/bin/pacman" if name == "pacman" else None,
    )
    assert detected.family == "arch"
    assert detected.package_manager == "pacman"


def test_non_linux_platform_is_not_misidentified_as_supported(tmp_path):
    detected = detect_platform(
        _release(tmp_path, 'ID=kali\nID_LIKE=debian\n'),
        system_name="Windows",
        which=lambda _name: None,
    )
    assert detected.system == "Windows"
    assert detected.family == "unknown"
    assert detected.supported is False


def test_discovers_native_binary_and_queries_debian_package_read_only(tmp_path):
    release = _release(tmp_path, 'ID=kali\nID_LIKE=debian\n')
    paths = {
        "apt-get": "/usr/bin/apt-get",
        "dpkg-query": "/usr/bin/dpkg-query",
        "zeek": "/usr/bin/zeek",
    }
    calls = []

    def runner(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0, "ii \n", "")

    detected = detect_platform(
        release, marker_dir=tmp_path, system_name="Linux",
        which=lambda name: paths.get(name),
    )
    tools = discover_tools(
        detected, tool_names=("zeek",), which=lambda name: paths.get(name), runner=runner
    )
    assert tools[0].path == "/usr/bin/zeek"
    assert tools[0].package == "zeek"
    assert tools[0].package_installed is True
    assert calls[0][0][0] == "/usr/bin/dpkg-query"
    assert calls[0][1]["timeout"] <= 3


def test_discovers_arch_package_name_and_missing_tool_hint(tmp_path):
    release = _release(tmp_path, 'ID=blackarch\nID_LIKE=archlinux\n')
    paths = {"pacman": "/usr/bin/pacman", "dpkg-query": None}
    detected = detect_platform(
        release, marker_dir=tmp_path, system_name="Linux",
        which=lambda name: paths.get(name),
    )
    tools = discover_tools(
        detected,
        tool_names=("tshark",),
        which=lambda name: paths.get(name),
        query_packages=False,
    )
    assert tools[0].package == "wireshark-cli"
    assert tools[0].path is None
    assert tools[0].install_hint == "sudo pacman -S wireshark-cli"


def test_resolves_existing_tool_without_package_manager_execution():
    path = resolve_tool_path("suricata", which=lambda name: "/opt/suricata/bin/suricata")
    assert path == "/opt/suricata/bin/suricata"


def test_missing_tool_error_has_safe_distribution_hint(tmp_path):
    release = _release(tmp_path, 'ID=parrot\nID_LIKE=debian\n')
    detected = detect_platform(
        release, marker_dir=tmp_path, system_name="Linux",
        which=lambda name: "/usr/bin/apt" if name == "apt" else None,
    )
    with pytest.raises(ToolUnavailable, match="sudo apt install suricata"):
        resolve_tool_path("suricata", which=lambda _name: None, platform_info=detected)


def test_unknown_tool_name_is_rejected():
    with pytest.raises(ValueError, match="unknown tool"):
        resolve_tool_path("nmap", which=lambda _name: None)
