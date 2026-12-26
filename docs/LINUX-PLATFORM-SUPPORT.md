# Linux-native tool integration

Mini SOC Center supports read-only discovery of native security utilities on Kali Linux, Parrot Security OS, BlackArch Linux, Arch Linux and compatible Debian/Ubuntu distributions.

**The host remains the source of the tools.** Mini SOC resolves executables already installed on the operating system. It does not bundle binaries, download tools, run package installation commands, start sensor daemons, change network interfaces or perform active discovery.

## Supported distribution families

| Distribution | Detection | Package manager |
|---|---|---|
| Kali Linux | `ID=kali` | apt / dpkg |
| Parrot Security OS | `ID=parrot` | apt / dpkg |
| BlackArch Linux | `ID=blackarch`, or Arch plus `/etc/blackarch-release` | pacman |
| Arch Linux | `ID=arch` or Arch-like `ID_LIKE` | pacman |
| Debian / Ubuntu derivatives | `ID` or `ID_LIKE` | apt / dpkg |

The detector reads `/etc/os-release`, resolves executable paths through `PATH`, and can query the local package database using read-only `dpkg-query` or `pacman -Q` commands.

## Discover installed tools

Run from the repository root inside the project virtual environment:

```bash
python -m minisoc.platform_tools
python -m minisoc.platform_tools --json
python -m minisoc.platform_tools --require zeek --require suricata
```

The report includes detected distribution, package family, executable path, package mapping, and package-installed state when available. `--require` returns a non-zero exit code if a requested executable is missing.

Supported tools include Zeek, Suricata, tcpdump, TShark, jq, ip, ss and journalctl. The `resolve_tool_path(name)` helper is available to adapters that need the real executable path. Missing-tool installation hints are informational only; an administrator must install tools through the distribution's own trusted repositories.

## Offline PCAP replay

The replay utility uses already-installed Zeek and/or Suricata binaries in offline-read mode:

```bash
python tools/ot_native_sensor_replay.py --pcap ./lab-capture.pcap --format both
```

Suricata can be given an explicit existing configuration:

```bash
python tools/ot_native_sensor_replay.py \
  --pcap ./lab-capture.pcap \
  --format suricata \
  --suricata-config /etc/suricata/suricata.yaml \
  --output-dir ./data/sensor-replay
```

The utility validates the PCAP header and size, bounds execution time and parsed log size, and uses fixed argument arrays with `shell=False`. It strips Mini SOC API/AI credentials from the child environment. Zeek uses `zeek -r`; Suricata uses `suricata -r`. Non-flow Suricata EVE events are ignored by the flow adapter, and raw packet payloads are not retained.

This is offline real-binary software integration. It does not open a live capture interface, transmit packets, contact PLCs, or send results to the Mini SOC API. It does not establish physical sensor placement, TAP/SPAN isolation or PLC/SCADA compatibility.

## Forward existing passive sensor output

The durable forwarder can send existing JSONL records to an authenticated Mini SOC collector:

```bash
export MINISOC_API_URL="http://127.0.0.1:8765"
export MINISOC_API_TOKEN="<collector-secret>"
python agents/ot_reliable_forwarder.py \
  --format zeek \
  --input /var/log/zeek/current/conn.log \
  --spool ./data/ot-spool.sqlite3
```

Configure Zeek to write JSON logs using an approved local configuration. Configure Suricata EVE flow events using the site's approved sensor configuration. Remote API endpoints require HTTPS. Protect API keys, logs and spool files with restrictive host permissions and encrypted storage.

## Validation and safety boundary

CI tests distribution detection for Kali, Parrot and BlackArch, read-only package-state lookup, missing-tool handling, command construction and offline replay parsing. CI does not claim to run the native binaries on every supported distribution. Execute the replay on each target OS with approved sample PCAPs before operational use.

Live Zeek/Suricata daemon feeds, receive-only sensor validation, representative PLC/SCADA endpoints, physical outage/recovery drills and target-hardware capacity measurements remain external isolated-lab acceptance gates. Use the [OT physical-lab acceptance plan](OT-PHYSICAL-LAB-ACCEPTANCE-PLAN.md).

Never use active scans, packet injection, PLC writes, controller commands or automated intervention against production OT. The Mini SOC OT path remains passive metadata-only.
