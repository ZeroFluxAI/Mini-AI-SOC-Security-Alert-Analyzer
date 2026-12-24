# OT Physical-Lab Acceptance Plan

## Purpose and status

This plan defines the evidence required to close the physical Phase 3 acceptance gates. It is a test procedure, not evidence that a physical lab run has occurred. The repository's existing software harness uses generated sensor-shaped records and an in-process API/SQLite store; it does not validate real sensor capture, industrial equipment behavior, or deployment capacity.

**Execution status:** Not run — requires an approved, isolated OT lab, passive sensor feed, representative equipment, and an operator-approved test window.

## Safety boundary and authorization

- Use a physically or logically isolated lab with no route to production control networks.
- Obtain written authorization from the lab owner and OT safety lead before connecting any sensor or endpoint.
- Sensor placement is receive-only through an approved network TAP or a switch mirror/SPAN port. Do not bridge, route, or transmit from the monitoring interface.
- Do not issue PLC writes, control commands, protocol mutations, active discovery probes, vulnerability scans, packet injection, or denial-of-service traffic.
- Use pre-approved benign process traffic and vendor-approved test procedures. If traffic generation is required, generate it only with an isolated simulator or vendor-approved test rig.
- Keep a separate management interface for administration; restrict it to the lab management segment and approved hosts.
- Stop immediately on unexpected control-system alarms, process instability, production-network reachability, sensor transmission from the capture interface, or loss of the approved isolation boundary.

## Prerequisites and evidence

Record before testing:
- Lab topology diagram, VLAN/subnet boundaries, TAP/SPAN configuration, and proof of isolation.
- Asset register: PLC/RTU/SCADA/HMI/engineering workstation models and firmware, simulator versions, and approved test endpoints.
- Zeek and Suricata versions, configuration hashes, capture interface mode, host OS/kernel, CPU/RAM, storage type/capacity, and clock synchronization source.
- Mini SOC commit SHA, Python version, configuration, sensor identity, collector identity, and spool path/capacity.
- Expected traffic profile, safe test duration, retention target, and agreed event-loss/latency thresholds.

Store sanitized logs, command output, timestamps, configuration hashes, screenshots of passive interface settings, and test operator sign-off. Do not store credentials, packet payloads, process secrets, or sensitive production data in the evidence bundle.

## Test A — Live Zeek and Suricata passive ingestion

1. Confirm the sensor capture interface has no IP address and no transmit-capable path into the monitored segment, where supported by the platform and lab policy.
2. Verify TAP/SPAN receive-only behavior using switch/TAP configuration evidence and the lab operator's independent check.
3. Start Zeek and Suricata with approved passive configurations. Do not enable active scanning, inline IPS, packet modification, or response actions.
4. Confirm Zeek conn.log JSON and Suricata EVE flow events are emitted for benign, pre-approved simulator traffic.
5. Run the maintained adapters and durable forwarder against the lab Mini SOC collector.
6. Compare source sensor flow identifiers and timestamps with ingested flow IDs, endpoint tuples, protocol hints, and persisted records.

Acceptance:
- Both sensors emit records without any active traffic from the monitoring interface.
- Required fields map correctly; malformed records are rejected with an actionable error.
- No packet payload or application content is persisted by the flow adapters.
- Duplicate replays do not create duplicate flow records.
- Sensor and collector timestamps are within the lab's agreed clock-skew tolerance.

## Test B — Representative PLC/SCADA endpoint visibility

Use only equipment and traffic scenarios explicitly approved by the vendor and lab owner. Prefer simulator-generated or recorded benign traffic; do not invent vendor register writes or issue commands to a physical controller.

For each representative PLC/RTU, SCADA server, HMI, and engineering workstation:
- Record model/firmware and the approved protocol/service profile.
- Observe benign connection establishment and normal polling/telemetry flows.
- Confirm endpoint direction, ports, transport, observed service hints, zones, and segments.
- Compare the passive observation with vendor documentation and the lab's approved communication matrix.
- Mark protocol classification as a port/service hint unless independently verified by protocol-aware sensor metadata.

Acceptance:
- Every tested endpoint is accounted for in the lab asset register.
- No unapproved communication path is inferred as authorized solely from a port number.
- Unknown or ambiguous services remain marked unknown rather than receiving a fabricated protocol classification.
- Any unexpected cross-zone flow is surfaced as a visibility finding, not automatically labeled malicious.

## Test C — Sensor and forwarder failure/recovery

Run each case separately, with a clean baseline and a known benign event count:
- Stop and restart the Zeek process.
- Stop and restart the Suricata process.
- Restart the forwarder while records are queued.
- Disconnect the collector route for a bounded, approved interval, then restore it.
- Restart the sensor host using the lab's approved maintenance procedure.
- Simulate a full spool filesystem using a disposable test volume or quota; never fill a shared or production filesystem.
- Test a read-only or unavailable spool path using a disposable test directory.

Acceptance:
- The forwarder reports the failure and retains unacknowledged records.
- Restart/reconnect replays queued records; collector idempotency prevents duplicate persisted flows.
- Capacity exhaustion fails closed: it does not silently discard already queued records or claim success.
- Recovery behavior, remaining queue count, and any event gap are measurable and reported.
- Any gap caused by the sensor not recording during its own downtime is explicitly distinguished from forwarder/collector loss.

## Test D — Event loss and integrity accounting

Use a deterministic, pre-approved simulator workload with a source-side sequence number or independently countable flow manifest.

For each sensor separately, calculate:
- emitted records at the sensor;
- records read by the adapter;
- records durably enqueued;
- records acknowledged as newly accepted;
- records acknowledged as duplicates;
- records still pending;
- unexplained loss = emitted unique records minus accepted unique records minus pending unique records.

Acceptance:
- Unexplained loss is zero for the bounded test interval, or every nonzero gap is explained by a documented sensor capture drop or explicitly excluded test interval.
- Replayed records remain idempotent.
- The counts reconcile across sensor, spool, API response, and persisted store.
- The evidence identifies the exact test interval and configuration.

## Test E — Capacity, latency, and retention

Run on the actual intended deployment hardware. Use benign simulator traffic and an agreed stepped-rate profile; do not stress production systems.

Measure separately for each sensor and the combined workload:
- sustained and peak events/flows per second;
- CPU and memory utilization;
- disk write rate, database growth, WAL growth, and spool growth;
- API request latency p50/p95/p99;
- end-to-end sensor-to-store latency;
- queue depth and drain rate after a bounded outage;
- storage retained per hour/day and the configured retention period;
- behavior at the agreed peak rate and recovery rate.

Acceptance thresholds must be agreed before the test and recorded here; do not infer production capacity from GitHub-hosted CI results. A successful result requires the target host to meet the agreed rate, latency, retention, and recovery objectives with no unexplained loss.

## Results record

Complete this table for every run:

| Field | Result |
|---|---|
| Date/time and test operator | Not run |
| Lab approval / change reference | Not run |
| Mini SOC commit SHA | Not run |
| Zeek version/config hash | Not run |
| Suricata version/config hash | Not run |
| PLC/SCADA simulator or device set | Not run |
| Sensor emitted unique records | Not run |
| Adapter records read | Not run |
| Spool enqueued / pending | Not run |
| API accepted / duplicate counts | Not run |
| Persisted unique records | Not run |
| Unexplained loss | Not run |
| Peak and sustained throughput | Not run |
| p50 / p95 / p99 latency | Not run |
| Disk, CPU, memory observations | Not run |
| Safety stop or deviations | Not run |
| Operator sign-off | Not run |

## Closure rule

Phase 3 physical acceptance may be marked complete only after all applicable tests above have executed in the approved isolated lab, evidence is attached, deviations are resolved or formally accepted by the OT owner, and the operator signs off. Until then, report Phase 3 as software-implemented with physical validation pending.
