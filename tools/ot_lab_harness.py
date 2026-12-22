"""Controlled software-lab validation for Mini SOC passive OT ingestion.

Uses the real Zeek/Suricata adapters and FastAPI routes with an in-memory store.
It simulates sensor outage/recovery and duplicate replay. It does not launch
physical sensors or connect to PLC/SCADA hardware; benchmark figures are
in-process API measurements, not production capacity claims.
"""
from __future__ import annotations

import argparse
import json
import math
import statistics
import time
from datetime import UTC, datetime
from uuid import NAMESPACE_URL, uuid5

from fastapi.testclient import TestClient

from minisoc.api import create_app
from minisoc.ot_sensors import suricata_eve_to_flow, zeek_conn_to_flow
from minisoc.store import EventStore

COLLECTOR = "c" * 32
ADMIN = "a" * 32
TOKENS = {COLLECTOR: "collector:ot-lab-sensor", ADMIN: "admin:ot-lab-admin"}


def sensor_observation(index: int, sensor_format: str) -> dict:
    observed = datetime.now(UTC).isoformat()
    if sensor_format == "zeek":
        flow = zeek_conn_to_flow({
            "ts": time.time(), "uid": f"OTLAB-ZEEK-{index}",
            "id.orig_h": f"10.20.{index % 200 + 1}.10", "id.orig_p": 40000 + index % 20000,
            "id.resp_h": "10.30.1.10", "id.resp_p": 502, "proto": "tcp",
            "service": "modbus", "orig_pkts": 3, "resp_pkts": 4,
            "orig_bytes": 180, "resp_bytes": 240,
        }, source_zone="IT-OT-DMZ", destination_zone="OT-CELL-1")
    else:
        flow = suricata_eve_to_flow({
            "timestamp": observed, "flow_id": index + 1, "event_type": "flow",
            "src_ip": f"10.20.{index % 200 + 1}.10", "src_port": 40000 + index % 20000,
            "dest_ip": "10.30.1.10", "dest_port": 502, "proto": "TCP",
            "app_proto": "modbus",
            "flow": {"pkts_toserver": 3, "pkts_toclient": 4,
                     "bytes_toserver": 180, "bytes_toclient": 240},
        }, source_zone="IT-OT-DMZ", destination_zone="OT-CELL-1")
    # Stable deterministic ID makes replay checks reproducible across harness runs.
    flow.flow_id = uuid5(NAMESPACE_URL, f"ot-lab:{sensor_format}:{index}")
    return flow.model_dump(mode="json")


def run_validation(records: int = 1000, batch_size: int = 100, sensor_format: str = "zeek") -> dict:
    if records < 1 or records > 50_000:
        raise ValueError("records must be between 1 and 50000")
    if batch_size < 1 or batch_size > 250:
        raise ValueError("batch size must be between 1 and 250")
    observations = [sensor_observation(i, sensor_format) for i in range(records)]
    store = EventStore(":memory:")
    latencies: list[float] = []
    accepted = duplicates = 0
    outage_queued = observations[records // 2:]
    online_batch = observations[:records // 2]

    with TestClient(create_app(store, TOKENS)) as client:
        headers = {"X-SOC-Token": COLLECTOR}
        # Normal operation: measure real API route and persistence path.
        measurement_started = time.perf_counter()
        for offset in range(0, len(online_batch), batch_size):
            batch = online_batch[offset:offset + batch_size]
            start = time.perf_counter()
            response = client.post("/api/v1/ot/flows",
                                   json={"observations": batch}, headers=headers)
            latencies.append((time.perf_counter() - start) * 1000)
            response.raise_for_status()
            accepted += response.json()["accepted"]
        measured_seconds = max(time.perf_counter() - measurement_started, 1e-9)

        # Simulated sensor/collector outage: records are held, not discarded.
        # Recovery replays the queued records through the same authenticated API.
        recovered = 0
        for offset in range(0, len(outage_queued), batch_size):
            batch = outage_queued[offset:offset + batch_size]
            response = client.post("/api/v1/ot/flows",
                                   json={"observations": batch}, headers=headers)
            response.raise_for_status()
            recovered += response.json()["accepted"]

        # Replay all records to prove idempotent duplicate handling.
        for offset in range(0, records, batch_size):
            batch = observations[offset:offset + batch_size]
            response = client.post("/api/v1/ot/flows",
                                   json={"observations": batch}, headers=headers)
            response.raise_for_status()
            duplicates += response.json()["duplicates"]

        metrics = client.get("/metrics", headers={"X-SOC-Token": ADMIN})
        metrics.raise_for_status()
        persisted = int(next(
            line.split()[-1] for line in metrics.text.splitlines()
            if line.startswith("minisoc_ot_flows_total ")
        ))

    loss = records - persisted
    if loss != 0 or duplicates != records or accepted + recovered != records:
        raise AssertionError(
            f"validation mismatch: expected={records}, persisted={persisted}, "
            f"duplicates={duplicates}, initially_accepted={accepted}, recovered={recovered}"
        )
    return {
        "mode": "in-process FastAPI/SQLite controlled software lab",
        "sensor_format": sensor_format,
        "records_submitted": records,
        "batch_size": batch_size,
        "initially_accepted": accepted,
        "accepted_after_simulated_outage": recovered,
        "duplicate_replay_count": duplicates,
        "persisted_records": persisted,
        "unexplained_loss": loss,
        "measured_batches": len(latencies),
        "measured_ingest_records_per_second": round(accepted / measured_seconds, 2),
        "measured_ingest_seconds": round(measured_seconds, 4),
        "batch_latency_ms_p50": round(statistics.median(latencies), 3) if latencies else 0,
        "batch_latency_ms_p95": round(sorted(latencies)[max(0, math.ceil(len(latencies) * .95) - 1)], 3)
            if latencies else 0,
        "measurement_scope": "in-process only; not a live sensor or production capacity benchmark",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--records", type=int, default=1000)
    parser.add_argument("--batch-size", type=int, default=100)
    parser.add_argument("--format", choices=("zeek", "suricata", "both"), default="both")
    args = parser.parse_args()
    formats = ("zeek", "suricata") if args.format == "both" else (args.format,)
    results = [run_validation(args.records, args.batch_size, item) for item in formats]
    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
