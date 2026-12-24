"""Durable at-least-once OT flow forwarder with a local SQLite spool.

Reads existing Zeek/Suricata JSONL exports through the maintained adapters. Flow
records remain in the spool until the collector acknowledges each item as newly
accepted or an idempotent duplicate. Re-running after an outage safely replays
unacknowledged records.
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import stat
import sys
from datetime import UTC, datetime
from pathlib import Path

import requests

from ot_sensor_forwarder import (
    DEFAULT_BATCH_SIZE, read_observations, validate_endpoint,
)

MAX_PENDING_FLOWS = 100_000


class OTSpool:
    """Small durable outbox; SQLite FULL synchronous commits before network send."""

    def __init__(self, path: str | Path, max_pending: int = MAX_PENDING_FLOWS):
        if max_pending < 1:
            raise ValueError("max_pending must be at least 1")
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.path.parent.is_symlink():
            raise ValueError("OT spool directory must not be a symlink")
        if os.name == "posix":
            self.path.parent.chmod(0o700)
        if self.path.is_symlink():
            raise ValueError("OT spool path must not be a symlink")
        # Create private regular files before SQLite opens them. O_NOFOLLOW prevents
        # a caller-controlled spool path from redirecting writes through a symlink.
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(self.path, flags, 0o600)
        try:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                raise ValueError("OT spool path must be a regular file")
            if os.name == "posix":
                os.fchmod(descriptor, 0o600)
        finally:
            os.close(descriptor)
        self.max_pending = max_pending
        self.connection = sqlite3.connect(self.path, timeout=30)
        self.connection.execute("PRAGMA busy_timeout=30000")
        self.connection.execute("PRAGMA journal_mode=WAL")
        self.connection.execute("PRAGMA synchronous=FULL")
        self.connection.execute("""
            CREATE TABLE IF NOT EXISTS pending_flows (
                flow_id TEXT PRIMARY KEY,
                payload TEXT NOT NULL,
                enqueued_at TEXT NOT NULL
            )
        """)
        self.connection.commit()
        if os.name == "posix":
            os.chmod(self.path, 0o600)

    def enqueue(self, observations: list[dict]) -> int:
        before = self.connection.total_changes
        now = datetime.now(UTC).isoformat()
        rows = []
        for item in observations:
            if not isinstance(item, dict):
                raise ValueError("each spooled flow must be a JSON object")
            flow_id = item.get("flow_id")
            if not isinstance(flow_id, str) or not flow_id.strip():
                raise ValueError("each spooled flow must have a non-empty string flow_id")
            rows.append((
                flow_id,
                json.dumps(item, separators=(",", ":"), sort_keys=True),
                now,
            ))
        # The capacity check and inserts share one transaction: a full spool never
        # accepts only a prefix of a source file.
        with self.connection:
            self.connection.executemany(
                "INSERT OR IGNORE INTO pending_flows(flow_id,payload,enqueued_at) VALUES(?,?,?)",
                rows,
            )
            pending = int(self.connection.execute(
                "SELECT COUNT(*) FROM pending_flows"
            ).fetchone()[0])
            if pending > self.max_pending:
                raise ValueError(
                    f"OT spool capacity reached ({self.max_pending} pending flows); "
                    "records were not committed"
                )
        return self.connection.total_changes - before

    def pending(self, limit: int = DEFAULT_BATCH_SIZE) -> list[dict]:
        if not 1 <= limit <= 250:
            raise ValueError("pending batch limit must be between 1 and 250")
        rows = self.connection.execute(
            "SELECT flow_id,payload FROM pending_flows ORDER BY rowid LIMIT ?", (limit,)
        ).fetchall()
        return [{**json.loads(row[1]), "flow_id": row[0]} for row in rows]

    def acknowledge(self, flow_ids: list[str]) -> int:
        if not flow_ids:
            return 0
        before = self.connection.total_changes
        self.connection.executemany(
            "DELETE FROM pending_flows WHERE flow_id=?", [(item,) for item in flow_ids]
        )
        self.connection.commit()
        return self.connection.total_changes - before

    def count(self) -> int:
        return int(self.connection.execute("SELECT COUNT(*) FROM pending_flows").fetchone()[0])

    def close(self) -> None:
        self.connection.close()


def flush_spool(
    spool: OTSpool, endpoint: str, token: str, batch_size: int = DEFAULT_BATCH_SIZE
) -> dict[str, int]:
    if not 1 <= batch_size <= 250:
        raise ValueError("batch size must be between 1 and 250")
    url = validate_endpoint(endpoint) + "/api/v1/ot/flows"
    headers = {"X-SOC-Token": token, "Accept": "application/json"}
    summary = {"accepted": 0, "duplicates": 0, "batches": 0}
    # Bypass ambient proxies so loopback traffic and collector credentials remain
    # on the intended path. Remote endpoints must use HTTPS.
    with requests.Session() as session:
        session.trust_env = False
        while True:
            batch = spool.pending(batch_size)
            if not batch:
                break
            response = session.post(
                url, json={"observations": batch}, headers=headers,
                timeout=(3, 20), allow_redirects=False,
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
            ):
                raise RuntimeError("collector acknowledgement counts must be non-negative integers")
            if accepted + duplicates != len(batch):
                raise RuntimeError(
                    "collector acknowledgement count does not match submitted batch; "
                    "spooled records were retained for safe replay"
                )
            spool.acknowledge([item["flow_id"] for item in batch])
            summary["accepted"] += accepted
            summary["duplicates"] += duplicates
            summary["batches"] += 1
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, help="Existing Zeek/Suricata JSONL export")
    parser.add_argument("--format", choices=("zeek", "suricata"), required=True)
    parser.add_argument("--spool", default="data/ot-forwarder-spool.sqlite3")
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
    spool: OTSpool | None = None
    try:
        spool = OTSpool(args.spool)
        observations = read_observations(
            args.input, args.format,
            source_zone=args.source_zone, destination_zone=args.destination_zone,
            source_segment=args.source_segment, destination_segment=args.destination_segment,
        )
        queued = spool.enqueue(observations)
        summary = flush_spool(spool, endpoint, token, args.batch_size)
        pending = spool.count()
        print(
            f"OT durable forward complete: {queued} newly queued, "
            f"{summary['accepted']} accepted, {summary['duplicates']} duplicates, "
            f"{pending} still pending."
        )
        return 0 if pending == 0 else 2
    except (OSError, ValueError, RuntimeError, sqlite3.Error, requests.RequestException) as exc:
        pending: int | str = "unknown"
        if spool is not None:
            try:
                pending = spool.count()
            except sqlite3.Error:
                pass
        print(
            f"OT forwarder interrupted; {pending} record(s) remain durably queued: {exc}",
            file=sys.stderr,
        )
        return 1
    finally:
        if spool is not None:
            spool.close()


if __name__ == "__main__":
    raise SystemExit(main())
