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

## Sensor adapters

src/minisoc/ot_sensors.py provides fixture-tested adapters for:
- Zeek JSON conn.log records.
- Suricata EVE JSON flow events.

agents/ot_sensor_forwarder.py reads an existing JSONL export and forwards normalized observations in batches. It has file-size, record-count and batch-size limits. Remote API URLs require HTTPS. It does not start Zeek/Suricata, capture traffic or change sensor configuration. Zone/segment labels can be supplied as CLI arguments when the source file does not carry an approved mapping.

Example:

```bash
export MINISOC_API_URL="https://soc.example.org"
export MINISOC_API_TOKEN="<collector-secret>"
python agents/ot_sensor_forwarder.py \
  --format zeek --input /var/log/zeek/current/conn.log \
  --source-zone IT-OT-DMZ --destination-zone OT-CELL-1
```

Use a collector-role credential. The authenticated collector subject is assigned by the API; clients cannot spoof the sensor identity in a flow record.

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

## Safety and validation boundary

- Passive metadata only; no active scanning, PLC writes, protocol commands, firewall changes or automated production response.
- No payload capture, deep packet inspection, industrial command/function-code analysis or write-operation classification.
- No vendor-specific PLC/SCADA log connector is claimed in this release.
- Zeek and Suricata adapters are tested against representative JSON fixtures in CI; this is not a live sensor lab integration test.
- The maximum API batch, idempotent replay, asset-enrichment behavior and SQLite backup/restore are covered by automated tests.
- Live sensor integration, representative capacity/failure-mode benchmarking and real industrial network validation require a separately approved isolated lab. Do not connect this code-only milestone directly to production OT networks.
