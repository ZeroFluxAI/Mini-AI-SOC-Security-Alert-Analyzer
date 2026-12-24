# Linux-native tool integration

Mini SOC Center supports Kali Linux, Parrot Security OS, BlackArch Linux and compatible Debian/Arch Linux distributions. It **uses executables already installed on the host**. It does not bundle, download, compile, or install Zeek, Suricata, tcpdump, TShark or other system tools.

## Supported host families

| Distribution | Detection | Package database |
|---|---|---|
| Kali Linux | \`ID=kali\` | dpkg / apt |
| Parrot Security OS | \`ID=parrot\` | dpkg / apt |
| BlackArch Linux | \`ID=blackarch\`, or Arch plus the BlackArch release marker | pacman |
| Arch Linux | \`ID=arch\` / Arch-like | pacman |
| Debian/Ubuntu derivatives | \`ID\` / \`ID_LIKE\` | dpkg / apt |

The detector reads \`/etc/os-release\`, resolves executable paths through \`PATH\`, and optionally queries the local package database with read-only commands. It never runs \`apt install\`, \`pacman -S\`, downloads binaries, starts sensors, or changes interfaces.

## Discover what is already installed

From the repository root, with the project environment active:

\`\`\`bash
python -m minisoc.platform_tools
python -m minisoc.platform_tools --json
python -m minisoc.platform_tools --require zeek --require suricata
\`\`\`

The command reports the detected distribution, package manager, executable path, package mapping and whether the package database reports the package as installed. The \`--require\` form returns a non-zero exit status when a requested executable is missing.

Supported native tools include Zeek, Suricata, tcpdump, TShark, jq, ip, ss and journalctl. The Python integration resolves the host executable at runtime; there is no vendored copy of these tools. The \`resolve_tool_path(name)\` helper is available to adapters that need the real executable path.

If a tool is not present, the output may show a package-manager hint. That hint is informational only; installation remains an explicit administrator action through the distribution's own repositories.

## Offline sensor replay using installed tools

The native replay utility executes the installed Zeek and/or Suricata binaries against a local PCAP file using offline-read mode. It does not open a live capture interface, transmit packets, connect to PLCs, or post data to the Mini SOC API.

\`\`\`bash
python tools/ot_native_sensor_replay.py --pcap ./lab-capture.pcap --format both
\`\`\`

For Suricata, provide a local configuration if it is not at the standard path:

\`\`\`bash
python tools/ot_native_sensor_replay.py \\
  --pcap ./lab-capture.pcap \\
  --format suricata \\
  --suricata-config /etc/suricata/suricata.yaml \\
  --output-dir ./data/sensor-replay
\`\`\`

For Zeek, the utility generates a temporary script setting JSON log output and reads the PCAP with \`zeek -r\`. For Suricata, it uses \`suricata -r\` with the supplied or detected configuration and reads the resulting EVE JSON flow records. Non-flow EVE event types are ignored by the flow adapter; raw packet payloads are not retained. Output logs are temporary unless \`--output-dir\` is provided.

The replay is a real-binary software integration check. It is not a live network sensor test and does not validate TAP/SPAN isolation or physical PLC/SCADA compatibility.

## Forwarding existing sensor output

The existing one-shot and durable forwarders continue to accept JSONL sensor output:

\`\`\`bash
export MINISOC_API_URL="http://127.0.0.1:8765"
export MINISOC_API_TOKEN="<collector-secret>"
python agents/ot_reliable_forwarder.py \\
  --format zeek \\
  --input /var/log/zeek/current/conn.log \\
  --spool ./data/ot-spool.sqlite3
\`\`\`

Zeek must be configured to write JSON records (for example, \`redef LogAscii::use_json = T;\` in the approved local Zeek script). Suricata must have EVE flow events enabled in its local configuration. Remote API endpoints require HTTPS. Protect API keys, sensor logs and the SQLite spool with host permissions and encrypted storage.

## Phase 3 validation boundary

The repository includes fixture-based adapters, durable outbox/replay tests, a controlled FastAPI/SQLite loss-accounting harness, and now an optional native-binary offline PCAP replay. These are software validations. Live daemon output on a receive-only sensor, representative PLC/SCADA endpoint checks, physical sensor outage drills and target-hardware capacity measurements still require the approved isolated OT lab described in [the physical-lab acceptance plan](OT-PHYSICAL-LAB-ACCEPTANCE-PLAN.md). Synthetic data and offline PCAP replay must not be reported as those physical acceptance tests.
