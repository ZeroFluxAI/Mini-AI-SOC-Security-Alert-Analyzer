# Industrial Dashboard

The API-backed Streamlit console includes a read-only industrial visibility view alongside IT/SOC workflows.

## Current view

- Collector/sensor registry health metadata: name, site, active/revoked status and last heartbeat timestamp.
- Passive OT flow counts and protocol distribution chart.
- Protocol and zone filters for stored flow records.
- Zone-to-zone communication table derived from sensor-reported metadata.
- PLC, SCADA and engineering-workstation event summaries.
- Passive endpoint inventory enriched from observations, with classification-unverified and criticality-unassessed warnings.

The overview also reports active collector count, open findings, OT flow count and core SOC workflow counts.

## Data freshness and interpretation

The console uses manual refresh and displays persisted records. A collector's last heartbeat is an indication of authenticated collector activity, not proof that a sensor is correctly positioned, receiving all packets or producing complete telemetry. No heartbeat is shown distinctly from a recent heartbeat; deployment-specific stale thresholds and alerting are not yet implemented.

Protocol labels are adapter classifications from submitted metadata, not deep packet inspection or validation of PLC function codes. Zone edges are based on the metadata supplied by collectors.

## Safety boundary

This dashboard is passive and read-only for OT observations. It does not scan, connect to, configure, block or issue commands to PLC/SCADA equipment. Any operational response remains outside Mini SOC and under the site's approved OT change process.

## Remaining dashboard work

Advanced time-window controls, saved filters, sensor-loss/staleness alerting, topology visualization, trend retention, accessibility review and a dedicated industrial analyst usability evaluation remain open.
