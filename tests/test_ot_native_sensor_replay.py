from __future__ import annotations

import importlib.util
import json
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "tools" / "ot_native_sensor_replay.py"
SPEC = importlib.util.spec_from_file_location("ot_native_sensor_replay", SCRIPT)
replay = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(replay)
_parse_flow_log = replay._parse_flow_log
run_replay = replay.run_replay
validate_pcap = replay.validate_pcap


ZEEK_FLOW = {
    "ts": 1797930000.0,
    "uid": "native-zeek-flow-1",
    "id.orig_h": "10.20.1.10",
    "id.orig_p": 41000,
    "id.resp_h": "10.30.1.20",
    "id.resp_p": 502,
    "proto": "tcp",
    "service": "modbus",
    "orig_pkts": 3,
    "resp_pkts": 4,
    "orig_bytes": 120,
    "resp_bytes": 240,
}

SURICATA_FLOW = {
    "timestamp": "2026-12-22T09:00:00+00:00",
    "flow_id": 98765,
    "event_type": "flow",
    "src_ip": "10.20.1.10",
    "src_port": 41000,
    "dest_ip": "10.30.1.20",
    "dest_port": 502,
    "proto": "TCP",
    "app_proto": "modbus",
    "flow": {"pkts_toserver": 3, "pkts_toclient": 4,
             "bytes_toserver": 120, "bytes_toclient": 240},
}


def _pcap(path: Path) -> Path:
    path.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    return path


def test_validate_pcap_accepts_classic_and_pcapng_headers(tmp_path):
    classic = _pcap(tmp_path / "classic.pcap")
    pcapng = tmp_path / "capture.pcapng"
    pcapng.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 20)
    assert validate_pcap(classic) == classic.resolve()
    assert validate_pcap(pcapng) == pcapng.resolve()


@pytest.mark.parametrize("payload", [b"", b"nope", b"\x00\x01"])
def test_validate_pcap_rejects_empty_truncated_or_non_capture_file(tmp_path, payload):
    path = tmp_path / "bad.pcap"
    path.write_bytes(payload)
    with pytest.raises(ValueError):
        validate_pcap(path)


def test_parse_suricata_eve_ignores_non_flow_events(tmp_path):
    path = tmp_path / "eve.json"
    records = [
        {"event_type": "alert", "alert": {"signature": "example"}},
        SURICATA_FLOW,
        {"event_type": "dns", "dns": {"rrname": "example.invalid"}},
    ]
    path.write_text("".join(json.dumps(item) + "\n" for item in records), encoding="utf-8")
    result = _parse_flow_log(path, "suricata")
    assert result["flow_records"] == 1
    assert result["ignored_non_flow_records"] == 2
    assert result["malformed_records"] == 0
    assert result["protocol_hints"] == {"modbus_tcp": 1}


def test_native_replay_uses_installed_binaries_in_offline_read_mode(tmp_path):
    capture = _pcap(tmp_path / "lab.pcap")
    config = tmp_path / "suricata.yaml"
    config.write_text("outputs: []\n", encoding="utf-8")
    output = tmp_path / "replay-output"
    calls = []

    def resolver(name):
        return f"/usr/bin/{name}"

    def runner(command, **kwargs):
        calls.append((command, kwargs))
        cwd = Path(kwargs["cwd"])
        if Path(command[0]).name == "zeek":
            assert "redef LogAscii::use_json = T;" in (cwd / "minisoc-json-logs.zeek").read_text()
            (cwd / "conn.log").write_text(json.dumps(ZEEK_FLOW) + "\n", encoding="utf-8")
        else:
            log_dir = Path(command[command.index("-l") + 1])
            # EVE may contain many event types; only flow events enter the SOC adapter.
            (log_dir / "eve.json").write_text(
                json.dumps({"event_type": "stats"}) + "\n" +
                json.dumps(SURICATA_FLOW) + "\n",
                encoding="utf-8",
            )
        return subprocess.CompletedProcess(command, 0, "", "")

    results = run_replay(
        capture,
        sensor_format="both",
        output_dir=output,
        suricata_config=config,
        resolver=resolver,
        runner=runner,
    )
    assert [result["sensor"] for result in results] == ["zeek", "suricata"]
    assert all(result["flow_records"] == 1 for result in results)
    assert calls[0][0][1:3] == ["-C", "-r"]
    assert "-i" not in calls[0][0]
    assert "-r" in calls[1][0]
    assert "-i" not in calls[1][0]
    assert calls[0][1]["stdin"] == subprocess.DEVNULL
    assert calls[0][1]["timeout"] == 300


def test_native_replay_requires_existing_suricata_config(tmp_path):
    capture = _pcap(tmp_path / "lab.pcap")
    with pytest.raises(ValueError, match="Suricata configuration"):
        run_replay(capture, sensor_format="suricata", suricata_config=tmp_path / "missing.yaml")
