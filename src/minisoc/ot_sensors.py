"""Passive network-sensor event adapters for Zeek conn.log and Suricata EVE flow records."""
import hashlib
import json
from datetime import UTC, datetime
from typing import Any
from uuid import NAMESPACE_URL, uuid5

from minisoc.ot_visibility import OTFlowObservation, OTProtocol


def _timestamp(value: Any) -> datetime:
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=UTC)
    if isinstance(value, str):
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError("sensor timestamp must include a timezone")
        return parsed
    raise ValueError("sensor timestamp is missing or invalid")


def _flow_id(namespace: str, identity: str) -> str:
    digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()
    return str(uuid5(NAMESPACE_URL, f"minisoc:{namespace}:{digest}"))


def zeek_conn_to_flow(
    record: dict[str, Any],
    *,
    source_zone: str | None = None,
    destination_zone: str | None = None,
    source_segment: str | None = None,
    destination_segment: str | None = None,
) -> OTFlowObservation:
    """Convert a Zeek JSON conn.log record without retaining packet contents."""
    required = ("id.orig_h", "id.resp_h", "id.orig_p", "id.resp_p", "proto", "ts")
    if any(key not in record for key in required):
        raise ValueError("Zeek conn.log record is missing required connection fields")
    uid = str(record.get("uid") or "")
    identity = uid or json.dumps(record, sort_keys=True, separators=(",", ":"), default=str)
    protocol = str(record["proto"]).lower()
    if protocol not in {"tcp", "udp"}:
        raise ValueError("Zeek connection transport must be tcp or udp")
    packets = int(record.get("orig_pkts") or 0) + int(record.get("resp_pkts") or 0)
    return OTFlowObservation(
        flow_id=_flow_id("zeek", identity),
        observed_at=_timestamp(record["ts"]),
        source_ip=str(record["id.orig_h"]),
        destination_ip=str(record["id.resp_h"]),
        source_port=int(record["id.orig_p"]),
        destination_port=int(record["id.resp_p"]),
        transport=protocol,
        source_segment=source_segment or record.get("source_segment"),
        destination_segment=destination_segment or record.get("destination_segment"),
        source_zone=source_zone or record.get("source_zone"),
        destination_zone=destination_zone or record.get("destination_zone"),
        packet_count=max(1, packets),
        byte_count=int(record.get("orig_bytes") or 0) + int(record.get("resp_bytes") or 0),
        application_protocol=_zeek_service(str(record.get("service") or "")),
    )


def _zeek_service(value: str) -> OTProtocol | None:
    services = {
        "modbus": OTProtocol.MODBUS_TCP,
        "dnp3": OTProtocol.DNP3,
        "bacnet": OTProtocol.BACNET_IP,
        "s7comm": OTProtocol.S7COMM,
        "enip": OTProtocol.ETHERNET_IP,
        "opcua": OTProtocol.OPC_UA,
    }
    return services.get(value.casefold())


def suricata_eve_to_flow(
    record: dict[str, Any],
    *,
    source_zone: str | None = None,
    destination_zone: str | None = None,
    source_segment: str | None = None,
    destination_segment: str | None = None,
) -> OTFlowObservation:
    """Convert a Suricata EVE flow event; packet/alert payloads are not accepted."""
    if record.get("event_type") != "flow" or not isinstance(record.get("flow"), dict):
        raise ValueError("Suricata EVE record must be a flow event")
    flow = record["flow"]
    required = ("src_ip", "dest_ip", "src_port", "dest_port", "proto")
    if any(key not in record for key in required):
        raise ValueError("Suricata EVE flow is missing required connection fields")
    protocol = str(record["proto"]).lower()
    if protocol not in {"tcp", "udp"}:
        raise ValueError("Suricata transport must be tcp or udp")
    identity = "|".join(str(record.get(key, "")) for key in (
        "flow_id", "timestamp", "src_ip", "src_port", "dest_ip", "dest_port",
    ))
    packets = int(flow.get("pkts_toserver") or 0) + int(flow.get("pkts_toclient") or 0)
    byte_count = int(flow.get("bytes_toserver") or 0) + int(flow.get("bytes_toclient") or 0)
    return OTFlowObservation(
        flow_id=_flow_id("suricata", identity),
        observed_at=_timestamp(record.get("timestamp")),
        source_ip=str(record["src_ip"]),
        destination_ip=str(record["dest_ip"]),
        source_port=int(record["src_port"]),
        destination_port=int(record["dest_port"]),
        transport=protocol,
        source_segment=source_segment or record.get("source_segment"),
        destination_segment=destination_segment or record.get("destination_segment"),
        source_zone=source_zone or record.get("source_zone"),
        destination_zone=destination_zone or record.get("destination_zone"),
        packet_count=max(1, packets),
        byte_count=byte_count,
        application_protocol=_zeek_service(str(record.get("app_proto") or "")),
    )
