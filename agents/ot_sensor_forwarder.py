"""One-shot forwarder for existing Zeek conn.log or Suricata EVE flow JSONL files.

This script reads passive sensor output; it does not capture packets or initiate network probes.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sys
from pathlib import Path
from urllib.parse import urlparse

import requests

from minisoc.ot_sensors import suricata_eve_to_flow, zeek_conn_to_flow


MAX_SENSOR_FILE_BYTES = 16 * 1024 * 1024
MAX_SENSOR_RECORDS = 10_000
DEFAULT_BATCH_SIZE = 100


def validate_endpoint(value: str) -> str:
    parsed = urlparse(value.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("API endpoint must be an absolute HTTP(S) URL")
    try:
        loopback = ipaddress.ip_address(parsed.hostname).is_loopback
    except ValueError:
        loopback = parsed.hostname.casefold() == "localhost"
    if parsed.scheme != "https" and not loopback:
        raise ValueError("remote collector endpoints must use HTTPS")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("API endpoint must not contain credentials, query or fragment")
    return value.strip().rstrip("/")


def read_observations(
    path: str | Path,
    sensor_format: str,
    *,
    source_zone: str | None = None,
    destination_zone: str | None = None,
    source_segment: str | None = None,
    destination_segment: str | None = None,
):
    source = Path(path)
    if source.stat().st_size > MAX_SENSOR_FILE_BYTES:
        raise ValueError("sensor file exceeds the 16 MiB safety limit")
    parser = zeek_conn_to_flow if sensor_format == "zeek" else suricata_eve_to_flow
    observations = []
    with source.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            if len(observations) >= MAX_SENSOR_RECORDS:
                raise ValueError("sensor file exceeds the 10000-record safety limit")
            try:
                record = json.loads(line)
                if not isinstance(record, dict):
                    raise ValueError("JSON line must contain an object")
                observations.append(parser(
                    record,
                    source_zone=source_zone,
                    destination_zone=destination_zone,
                    source_segment=source_segment,
                    destination_segment=destination_segment,
                ).model_dump(mode="json"))
            except (json.JSONDecodeError, TypeError, ValueError, OverflowError) as exc:
                raise ValueError(f"invalid {sensor_format} record on line {line_number}: {exc}") from exc
    return observations


def build_batches(observations: list[dict], batch_size: int = DEFAULT_BATCH_SIZE):
    if not 1 <= batch_size <= 250:
        raise ValueError("batch size must be between 1 and 250")
    for offset in range(0, len(observations), batch_size):
        yield {"observations": observations[offset:offset + batch_size]}


def forward_batches(
    observations: list[dict], endpoint: str, token: str, batch_size: int = DEFAULT_BATCH_SIZE
) -> dict[str, int]:
    url = validate_endpoint(endpoint) + "/api/v1/ot/flows"
    headers = {"X-SOC-Token": token, "Accept": "application/json"}
    summary = {
        "accepted": 0, "duplicates": 0, "discovered_assets": 0, "alerts_created": 0,
    }
    # Do not let ambient HTTP_PROXY settings redirect loopback collector traffic
    # (or expose collector credentials/telemetry) to an unrelated proxy.
    with requests.Session() as session:
        session.trust_env = False
        for batch in build_batches(observations, batch_size):
            response = session.post(
                url, json=batch, headers=headers, timeout=(3, 20), allow_redirects=False,
            )
            response.raise_for_status()
            result = response.json()
            if not isinstance(result, dict):
                raise RuntimeError("collector acknowledgement must be a JSON object")
            accepted = result.get("accepted")
            duplicates = result.get("duplicates")
            if (
                type(accepted) is not int or accepted < 0
                or type(duplicates) is not int or duplicates < 0
                or accepted + duplicates != len(batch["observations"])
            ):
                raise RuntimeError(
                    "collector acknowledgement counts are invalid or do not match the submitted batch"
                )
            for key in summary:
                value = result.get(key, 0)
                if type(value) is not int or value < 0:
                    raise RuntimeError(
                        f"collector acknowledgement field {key} must be a non-negative integer"
                    )
                summary[key] += value
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, help="Existing JSONL sensor output file")
    parser.add_argument("--format", choices=("zeek", "suricata"), required=True)
    parser.add_argument("--batch-size", type=int, default=DEFAULT_BATCH_SIZE)
    parser.add_argument("--source-zone")
    parser.add_argument("--destination-zone")
    parser.add_argument("--source-segment")
    parser.add_argument("--destination-segment")
    args = parser.parse_args()
    endpoint = os.getenv("MINISOC_API_URL", "http://127.0.0.1:8765")
    token = os.getenv("MINISOC_API_TOKEN", "")
    if len(token) < 24:
        parser.error("MINISOC_API_TOKEN must contain at least 24 characters")
    try:
        observations = read_observations(
            args.input, args.format,
            source_zone=args.source_zone,
            destination_zone=args.destination_zone,
            source_segment=args.source_segment,
            destination_segment=args.destination_segment,
        )
        if not observations:
            print("No sensor flow records found.")
            return 0
        summary = forward_batches(observations, endpoint, token, args.batch_size)
    except (OSError, ValueError, requests.RequestException) as exc:
        print(f"Mini SOC OT sensor forwarder failed: {exc}", file=sys.stderr)
        return 1
    print(
        f"OT sensor forward complete: {summary['accepted']} new, "
        f"{summary['duplicates']} duplicates, {summary['discovered_assets']} new assets, "
        f"{summary['alerts_created']} alerts."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
