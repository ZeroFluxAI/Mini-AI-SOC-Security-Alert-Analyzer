from minisoc.ot_sensors import suricata_eve_to_flow, zeek_conn_to_flow
from minisoc.ot_visibility import OTProtocol, identify_protocol


def test_zeek_conn_log_adapter_maps_passive_modbus_metadata():
    record = {
        "ts": 1797930000.0,
        "uid": "CZeekFixture123",
        "id.orig_h": "10.20.1.25",
        "id.orig_p": 53000,
        "id.resp_h": "10.20.5.10",
        "id.resp_p": 1502,
        "proto": "tcp",
        "service": "modbus",
        "orig_pkts": 4,
        "resp_pkts": 8,
        "orig_bytes": 400,
        "resp_bytes": 1648,
    }
    flow = zeek_conn_to_flow(
        record, source_zone="IT-OT-DMZ", destination_zone="OT-CELL-1"
    )
    assert flow.source_ip == "10.20.1.25"
    assert flow.destination_ip == "10.20.5.10"
    assert flow.packet_count == 12
    assert flow.byte_count == 2048
    assert identify_protocol(flow) == OTProtocol.MODBUS_TCP
    assert zeek_conn_to_flow(record).flow_id == flow.flow_id


def test_suricata_eve_flow_adapter_maps_supported_metadata_only():
    record = {
        "timestamp": "2026-12-22T09:00:00.000000+00:00",
        "flow_id": 98765,
        "event_type": "flow",
        "src_ip": "10.20.1.25",
        "src_port": 53000,
        "dest_ip": "10.20.5.10",
        "dest_port": 1502,
        "proto": "TCP",
        "app_proto": "modbus",
        "flow": {
            "pkts_toserver": 4,
            "pkts_toclient": 8,
            "bytes_toserver": 400,
            "bytes_toclient": 1648,
        },
    }
    flow = suricata_eve_to_flow(record)
    assert identify_protocol(flow) == OTProtocol.MODBUS_TCP
    assert flow.packet_count == 12
    assert flow.byte_count == 2048
    assert suricata_eve_to_flow(record).flow_id == flow.flow_id


def test_sensor_adapters_reject_non_flow_or_non_tcp_udp_records():
    import pytest

    with pytest.raises(ValueError, match="flow event"):
        suricata_eve_to_flow({"event_type": "alert"})
    with pytest.raises(ValueError, match="tcp or udp"):
        zeek_conn_to_flow({
            "ts": 1797930000, "id.orig_h": "10.0.0.1", "id.orig_p": 1,
            "id.resp_h": "10.0.0.2", "id.resp_p": 2, "proto": "icmp",
        })


def test_sensor_embedded_zone_labels_are_preserved():
    zeek = zeek_conn_to_flow({
        **{
            "ts": 1797930000.0, "uid": "zone-flow-01",
            "id.orig_h": "10.20.1.25", "id.orig_p": 53000,
            "id.resp_h": "10.20.5.10", "id.resp_p": 502, "proto": "tcp",
        },
        "source_zone": "IT-OT-DMZ",
        "destination_zone": "OT-CELL-1",
        "source_segment": "engineering",
        "destination_segment": "cell-1",
    })
    assert zeek.source_zone == "IT-OT-DMZ"
    assert zeek.destination_segment == "cell-1"

    suricata = suricata_eve_to_flow({
        "timestamp": "2026-12-22T09:00:00+00:00",
        "event_type": "flow",
        "src_ip": "10.20.1.25", "src_port": 53000,
        "dest_ip": "10.20.5.10", "dest_port": 502, "proto": "TCP",
        "flow_id": 1001, "flow": {},
        "source_zone": "IT-OT-DMZ",
        "destination_zone": "OT-CELL-1",
    })
    assert suricata.source_zone == "IT-OT-DMZ"
    assert suricata.destination_zone == "OT-CELL-1"
