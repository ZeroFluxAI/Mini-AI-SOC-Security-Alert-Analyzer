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


def test_one_shot_forwarder_rejects_mismatched_collector_acknowledgement():
    import importlib.util
    from pathlib import Path
    from unittest.mock import patch

    import pytest

    script = Path(__file__).resolve().parents[1] / "agents" / "ot_sensor_forwarder.py"
    spec = importlib.util.spec_from_file_location("ot_sensor_forwarder_ack_test", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    class Response:
        @staticmethod
        def raise_for_status():
            return None

        @staticmethod
        def json():
            return {"accepted": 1, "duplicates": 0}

    batch = {
        "flow_id": "flow-1",
        "observed_at": "2026-12-24T00:00:00+00:00",
    }
    with patch.object(module.requests.Session, "post", return_value=Response()):
        with pytest.raises(RuntimeError, match="do not match"):
            module.forward_batches(
                [batch, {**batch, "flow_id": "flow-2"}],
                "http://127.0.0.1:8765",
                "x" * 32,
                batch_size=2,
            )


def test_one_shot_forwarder_rejects_negative_collector_acknowledgement():
    import importlib.util
    from pathlib import Path
    from unittest.mock import patch

    import pytest

    script = Path(__file__).resolve().parents[1] / "agents" / "ot_sensor_forwarder.py"
    spec = importlib.util.spec_from_file_location("ot_sensor_forwarder_negative_ack_test", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    class Response:
        @staticmethod
        def raise_for_status():
            return None

        @staticmethod
        def json():
            return {"accepted": -1, "duplicates": 2}

    batch = {"flow_id": "flow-1"}
    with patch.object(module.requests.Session, "post", return_value=Response()):
        with pytest.raises(RuntimeError, match="invalid"):
            module.forward_batches(
                [batch], "http://127.0.0.1:8765", "x" * 32, batch_size=1,
            )


def test_one_shot_forwarder_ignores_ambient_http_proxy(monkeypatch):
    import importlib.util
    import json
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from pathlib import Path
    from threading import Thread

    script = Path(__file__).resolve().parents[1] / "agents" / "ot_sensor_forwarder.py"
    spec = importlib.util.spec_from_file_location("ot_sensor_forwarder_proxy_test", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    target_hits = []
    proxy_hits = []

    class TargetHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            target_hits.append(self.path)
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            body = json.dumps({
                "accepted": 1, "duplicates": 0,
                "discovered_assets": 0, "alerts_created": 0,
            }).encode()
            self.send_response(202)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    class ProxyHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            proxy_hits.append(self.path)
            self.send_response(502)
            self.end_headers()

        def log_message(self, format, *args):
            return

    target = ThreadingHTTPServer(("127.0.0.1", 0), TargetHandler)
    proxy = ThreadingHTTPServer(("127.0.0.1", 0), ProxyHandler)
    threads = [
        Thread(target=target.serve_forever, daemon=True),
        Thread(target=proxy.serve_forever, daemon=True),
    ]
    for thread in threads:
        thread.start()
    monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{proxy.server_port}")
    monkeypatch.setenv("http_proxy", f"http://127.0.0.1:{proxy.server_port}")
    monkeypatch.setenv("NO_PROXY", "")
    monkeypatch.setenv("no_proxy", "")
    try:
        result = module.forward_batches(
            [{"flow_id": "proxy-test"}],
            f"http://127.0.0.1:{target.server_port}",
            "x" * 32,
            1,
        )
        assert result["accepted"] == 1
        assert target_hits == ["/api/v1/ot/flows"]
        assert proxy_hits == []
    finally:
        target.shutdown()
        proxy.shutdown()
        for thread in threads:
            thread.join(timeout=3)
        target.server_close()
        proxy.server_close()
