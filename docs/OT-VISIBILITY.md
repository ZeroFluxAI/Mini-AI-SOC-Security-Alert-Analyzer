# Passive OT Visibility

Phase 3 adds passive industrial network visibility to Mini SOC Center. It consumes metadata produced by an independently deployed network sensor. It does not capture packets, open industrial network sockets, probe endpoints, send PLC commands or modify network controls.

## Supported flow metadata

The ingestion contract accepts one bounded flow record with:
- A stable flow UUID and timezone-aware observation timestamp.
- Source/destination IP addresses, TCP/UDP ports and transport.
- Optional source/destination network segment and OT zone labels.
- Packet and byte counters.
- Optional protocol identification supplied by a trusted sensor.

Protocol identification uses sensor service metadata where available, otherwise known service ports. The currently recognized protocol set is:

| Protocol | Transport / service port |
|---|---|
| Modbus TCP | TCP 502 |
| EtherNet/IP | TCP 44818 |
| EtherNet/IP CIP implicit messaging | UDP 2222 |
| Siemens S7comm | TCP 102 |
| OPC UA | TCP 4840 |
| DNP3 | TCP or UDP 20000 |
| BACnet/IP | UDP 47808 |
| IEC 60870-5-104 | TCP 2404 |

Port matching is a visibility hint, not deep packet inspection or protocol conformance validation. Non-standard ports require the sensor to provide an application protocol label. The system does not inspect Modbus function codes or infer read/write operations from flow metadata.

## Sensor adapters and forwarders

src/minisoc/ot_sensors.py provides adapters for Zeek JSON conn.log records and Suricata EVE JSON flow events.

The one-shot `agents/ot_sensor_forwarder.py` reads an existing JSONL export, validates it and sends bounded batches. Remote API URLs require HTTPS. It does not start a sensor or capture traffic.

For interruption-safe delivery, use `agents/ot_reliable_forwarder.py`. It:
- Writes normalized flow records to a local SQLite outbox before network transmission.
- Uses a primary-key flow ID to deduplicate repeated input files.
- Uses SQLite WAL and FULL synchronous commits.
- Deletes records only after the API acknowledges each as accepted or an idempotent duplicate.
- Retains records when the collector is unreachable or returns an incomplete acknowledgement; rerunning the same command replays the backlog.
- Keeps the same 250-record API maximum and HTTPS requirement for remote endpoints.

Example:

```bash
export MINISOC_API_URL="https://soc.example.org"
export MINISOC_API_TOKEN="<collector-secret>"
python agents/ot_reliable_forwarder.py \
  --format zeek --input /var/log/zeek/current/conn.log \
  --spool /var/lib/minisoc/ot-spool.sqlite3 \
  --source-zone IT-OT-DMZ --destination-zone OT-CELL-1
```

For Suricata, use `--format suricata --input /var/log/suricata/eve.json`. Protect the spool directory with OS permissions and encrypted host storage. The spool is durable local buffering, not a replicated queue; disk loss, full disks and host loss remain deployment risks. Use one spool file per sensor identity.

## Host-native sensor binaries and offline PCAP replay

On Kali, Parrot, BlackArch or compatible Debian/Arch systems, use the [Linux platform support guide](LINUX-PLATFORM-SUPPORT.md) to inventory the Zeek and Suricata binaries already installed by the operating system. The detector resolves them from `PATH`; the project does not bundle or auto-install operating-system tools.

For a local, approved PCAP file, the native replay tool can run the installed sensors in offline read mode:

```bash
python tools/ot_native_sensor_replay.py --pcap ./approved-lab-capture.pcap --format both
```

Suricata replay uses an existing YAML configuration; supply it with `--suricata-config` if it is not in a standard location. Zeek and Suricata output is parsed through the same maintained flow adapters. Non-flow Suricata EVE events (for example alert, DNS and stats records) are ignored by the OT flow forwarder rather than treated as malformed OT flows.

This is a useful real-binary, offline software integration test. It does **not** verify receive-only TAP/SPAN wiring, live daemon operation, PLC/SCADA endpoint behavior or target-hardware capacity. Those remain physical Phase 3 gates.

## API

- POST /api/v1/ot/flows: collector-only ingestion; maximum 250 observations per request.
- GET /api/v1/ot/flows?limit=200: viewer/analyst read access to persisted flow records.
- GET /api/v1/ot/topology?limit=1000: viewer/analyst zone-to-zone communication aggregates.
- GET /api/v1/assets: passively discovered service endpoints appear in the existing inventory.
- GET /api/v1/alerts: cross-zone industrial protocol observations create evidence-linked alerts.

Flow IDs are idempotent. Flow evidence, normalized security events, optional alerts and audit records are committed together. Replayed flow IDs are counted as duplicates and do not create a second event or alert.

## Inventory and detections

The platform passively enriches the endpoint associated with the recognized industrial service port. It preserves analyst-managed asset identity, environment, ownership and criticality. Newly discovered endpoints are explicitly tagged classification-unverified and criticality-unassessed; the default medium criticality is not an assessment. Validate asset identity and business criticality against approved engineering records.

Rule MINISOC-OT-001 creates a medium-severity review alert when known industrial-protocol metadata crosses two different sensor-supplied zones. This is not proof of malicious or unauthorized traffic. Analysts must compare the observed path with approved conduits and change records. No automatic containment or control action follows.

Zone topology is only as accurate as the sensor's source/destination zone labels. Unknown-protocol flows remain visible in topology when both zones are supplied, but they do not create an OT protocol alert or auto-discovered OT asset.

## PLC, SCADA and engineering-workstation event logs

Collectors can also submit structured device-log events through:
- POST /api/v1/ot/logs: collector-only, maximum 250 observations per request.
- GET /api/v1/ot/logs?limit=200: viewer/analyst access to validated OT device-log events.

Each event includes a stable event UUID, timezone-aware observation time, host, device role (PLC, SCADA or engineering workstation), normalized event code, severity, message and optional inventory asset ID. The authenticated collector identity is attached server-side. Duplicate event UUIDs are ignored. Events, optional alerts and audit records are persisted transactionally.

Rule MINISOC-OT-LOG-001 raises analyst-review alerts for selected codes such as program downloads, logic changes, firmware updates, mode changes, safety trips, controller faults, unexpected stops and remote engineering sessions. Controller faults, safety trips and unexpected stops are high severity; other listed changes are medium severity. These are review signals, not proof of unauthorized activity or automatic commands.

This is a generic normalized event contract, not a vendor-specific PLC/SCADA parser. Map source-system event codes to the documented normalized codes in an approved upstream integration. No controller configuration or control operation is performed.

## Controlled software-lab validation

Run:

```bash
python tools/ot_lab_harness.py --records 1000 --batch-size 100 --format both
```

The harness exercises both maintained sensor adapters, authenticated API ingestion, SQLite persistence, a simulated period in which half the records are held back, recovery ingestion, and a complete duplicate replay. It reports batch latency and persisted/loss counts. CI runs this harness on Python 3.11, 3.12 and 3.13. See the [recorded results and limits](OT-SOFTWARE-VALIDATION-REPORT.md).

**Interpretation boundary:** this is an in-process FastAPI/SQLite software-lab test using generated sensor-shaped records. It is not a live Zeek or Suricata daemon test, a PLC/SCADA endpoint test, or a production network throughput benchmark. Its zero-loss result applies only to the controlled run. Physical sensor and controller validation still requires an isolated approved lab.

## Safety and validation boundary

- Passive metadata only; no active scanning, PLC writes, protocol commands, firewall changes or automated production response.
- No payload capture, deep packet inspection, industrial command/function-code analysis or write-operation classification.
- No vendor-specific PLC/SCADA log connector is claimed.
- Zeek and Suricata adapters are exercised through generated sensor-format records in CI; live daemon output remains an external lab gate.
- Durable spool replay, duplicate acknowledgement, bounded batches and API persistence are covered by automated tests and the controlled harness.
- Physical PLC/SCADA validation and deployment-specific capacity testing require an approved isolated lab. Do not connect this code-only milestone directly to production OT networks.
