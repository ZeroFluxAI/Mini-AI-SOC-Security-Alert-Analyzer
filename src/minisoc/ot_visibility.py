"""Passive OT network metadata contracts and deterministic visibility analysis.

This module never opens sockets, captures packets, probes endpoints or sends control traffic.
It accepts bounded flow metadata from an independently deployed passive sensor.
"""
import ipaddress
from datetime import UTC, datetime
from enum import StrEnum
from uuid import NAMESPACE_URL, UUID, uuid5

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from minisoc.detection import Alert
from minisoc.models import SecurityEvent, Severity


class OTProtocol(StrEnum):
    MODBUS_TCP = "modbus-tcp"
    ETHERNET_IP = "ethernet-ip"
    ETHERNET_IP_CIP = "ethernet-ip-cip"
    S7COMM = "s7comm"
    OPC_UA = "opc-ua"
    DNP3 = "dnp3"
    BACNET_IP = "bacnet-ip"
    IEC_104 = "iec-104"
    UNKNOWN = "unknown"


# Port-based identification is a hint from flow metadata, not protocol validation.
_PORT_PROTOCOLS: dict[tuple[str, int], OTProtocol] = {
    ("tcp", 502): OTProtocol.MODBUS_TCP,
    ("tcp", 44818): OTProtocol.ETHERNET_IP,
    ("udp", 2222): OTProtocol.ETHERNET_IP_CIP,
    ("tcp", 102): OTProtocol.S7COMM,
    ("tcp", 4840): OTProtocol.OPC_UA,
    ("tcp", 20000): OTProtocol.DNP3,
    ("udp", 20000): OTProtocol.DNP3,
    ("udp", 47808): OTProtocol.BACNET_IP,
    ("tcp", 2404): OTProtocol.IEC_104,
}


class OTFlowObservation(BaseModel):
    """A sensor-reported flow summary; no packet payload or control data is accepted."""

    model_config = ConfigDict(extra="forbid")

    flow_id: UUID
    observed_at: datetime
    source_ip: str
    destination_ip: str
    source_port: int = Field(ge=1, le=65535)
    destination_port: int = Field(ge=1, le=65535)
    transport: str = Field(pattern="^(tcp|udp)$")
    source_segment: str | None = Field(default=None, max_length=160)
    destination_segment: str | None = Field(default=None, max_length=160)
    source_zone: str | None = Field(default=None, max_length=80)
    destination_zone: str | None = Field(default=None, max_length=80)
    packet_count: int = Field(default=1, ge=1, le=10_000_000)
    byte_count: int = Field(default=0, ge=0, le=1_000_000_000_000)
    application_protocol: OTProtocol | None = None

    @field_validator("observed_at")
    @classmethod
    def require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("observed_at must include a timezone")
        return value

    @field_validator("source_ip", "destination_ip")
    @classmethod
    def normalize_ip(cls, value: str) -> str:
        return str(ipaddress.ip_address(value.strip()))

    @field_validator(
        "source_segment", "destination_segment", "source_zone", "destination_zone"
    )
    @classmethod
    def normalize_labels(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip()
        if not normalized:
            raise ValueError("network labels must not be blank")
        return normalized

    @model_validator(mode="after")
    def require_distinct_endpoints(self) -> "OTFlowObservation":
        if self.source_ip == self.destination_ip and self.source_port == self.destination_port:
            raise ValueError("flow endpoints must not be identical")
        return self


class OTFlowBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    observations: list[OTFlowObservation] = Field(min_length=1, max_length=250)


class OTFlowRecord(BaseModel):
    flow: OTFlowObservation
    sensor_id: str = Field(min_length=1, max_length=128)
    protocol: OTProtocol
    received_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class OTIngestResult(BaseModel):
    accepted: int
    duplicates: int
    discovered_assets: int
    alerts_created: int
    protocols: dict[str, int]


class OTTopologyEdge(BaseModel):
    source_zone: str
    destination_zone: str
    protocol: OTProtocol
    observations: int
    total_bytes: int


def identify_protocol(flow: OTFlowObservation) -> OTProtocol:
    if flow.application_protocol and flow.application_protocol != OTProtocol.UNKNOWN:
        return flow.application_protocol
    return (
        _PORT_PROTOCOLS.get((flow.transport, flow.destination_port))
        or _PORT_PROTOCOLS.get((flow.transport, flow.source_port))
        or OTProtocol.UNKNOWN
    )



def service_endpoint_ip(flow: OTFlowObservation) -> str:
    """Return the endpoint using the known industrial service port, when identifiable."""
    if (flow.transport, flow.destination_port) in _PORT_PROTOCOLS:
        return flow.destination_ip
    if (flow.transport, flow.source_port) in _PORT_PROTOCOLS:
        return flow.source_ip
    return flow.destination_ip

def to_event(record: OTFlowRecord) -> SecurityEvent:
    flow = record.flow
    event_id = uuid5(NAMESPACE_URL, f"minisoc-ot-flow:{flow.flow_id}")
    crossing = (
        flow.source_zone is not None
        and flow.destination_zone is not None
        and flow.source_zone != flow.destination_zone
    )
    source_context = f"{flow.source_zone or ''} {flow.source_segment or ''}".casefold()
    tags = ["ot", "passive-network-metadata", record.protocol.value]
    if "engineering" in source_context:
        tags.append("engineering-workstation-candidate")
    return SecurityEvent(
        event_id=event_id,
        observed_at=flow.observed_at,
        received_at=record.received_at,
        source=record.sensor_id,
        source_type="passive-ot-network-sensor",
        event_type="ot.network.flow",
        severity=Severity.MEDIUM if crossing else Severity.INFO,
        host=flow.destination_ip,
        message=(
            f"Passive {record.protocol.value} flow {flow.source_ip}:{flow.source_port} "
            f"to {flow.destination_ip}:{flow.destination_port}"
        ),
        raw={
            "flow_id": str(flow.flow_id),
            "source_ip": flow.source_ip,
            "destination_ip": flow.destination_ip,
            "source_port": flow.source_port,
            "destination_port": flow.destination_port,
            "transport": flow.transport,
            "protocol": record.protocol.value,
            "source_segment": flow.source_segment,
            "destination_segment": flow.destination_segment,
            "source_zone": flow.source_zone,
            "destination_zone": flow.destination_zone,
            "packet_count": flow.packet_count,
            "byte_count": flow.byte_count,
            "zone_boundary_observed": crossing,
        },
        tags=tags,
    )


def detect_ot_alert(record: OTFlowRecord, event: SecurityEvent) -> Alert | None:
    flow = record.flow
    if (
        flow.source_zone is None
        or flow.destination_zone is None
        or flow.source_zone == flow.destination_zone
        or record.protocol == OTProtocol.UNKNOWN
    ):
        return None
    stable_id = uuid5(
        NAMESPACE_URL,
        f"minisoc-ot-zone-crossing:{flow.flow_id}:{flow.source_zone}:{flow.destination_zone}",
    )
    return Alert(
        alert_id=stable_id,
        rule_id="MINISOC-OT-001",
        title="Industrial protocol observed across OT zones",
        severity=Severity.MEDIUM,
        description=(
            f"Passive sensor {record.sensor_id} observed {record.protocol.value} traffic "
            f"from zone {flow.source_zone} to zone {flow.destination_zone}. "
            "This is a visibility finding, not proof of unauthorized activity; compare "
            "the observed conduit with the approved OT network policy."
        ),
        event_ids=[event.event_id],
        host=flow.destination_ip,
    )
