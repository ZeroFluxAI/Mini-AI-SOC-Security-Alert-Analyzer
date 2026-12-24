from datetime import UTC, datetime
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from minisoc.api import create_app
from minisoc.ot_visibility import (
    OTFlowObservation, OTProtocol, identify_protocol, service_endpoint_ip,
)
from minisoc.store import EventStore


ADMIN = "a" * 32
ANALYST = "n" * 32
VIEWER = "v" * 32
COLLECTOR = "c" * 32
TOKENS = {
    ADMIN: "admin:ot-admin",
    ANALYST: "analyst:ot-analyst",
    VIEWER: "viewer:ot-viewer",
    COLLECTOR: "collector:passive-sensor-01",
}
HEADERS = {
    "admin": {"X-SOC-Token": ADMIN},
    "analyst": {"X-SOC-Token": ANALYST},
    "viewer": {"X-SOC-Token": VIEWER},
    "collector": {"X-SOC-Token": COLLECTOR},
}


def flow_payload(**overrides):
    value = {
        "flow_id": str(uuid4()),
        "observed_at": datetime(2026, 12, 22, 9, 0, tzinfo=UTC).isoformat(),
        "source_ip": "10.20.1.25",
        "destination_ip": "10.20.5.10",
        "source_port": 53000,
        "destination_port": 502,
        "transport": "tcp",
        "source_segment": "engineering",
        "destination_segment": "control-cell",
        "source_zone": "IT-OT-DMZ",
        "destination_zone": "OT-CELL-1",
        "packet_count": 12,
        "byte_count": 2048,
    }
    value.update(overrides)
    return value


def test_protocol_identification_and_service_endpoint_are_metadata_only():
    observation = OTFlowObservation.model_validate(flow_payload())
    assert identify_protocol(observation) == OTProtocol.MODBUS_TCP
    assert service_endpoint_ip(observation) == "10.20.5.10"

    reverse = OTFlowObservation.model_validate(flow_payload(
        source_ip="10.20.5.10", destination_ip="10.20.1.25",
        source_port=502, destination_port=53000,
    ))
    assert identify_protocol(reverse) == OTProtocol.MODBUS_TCP
    assert service_endpoint_ip(reverse) == "10.20.5.10"


@pytest.mark.parametrize(
    ("transport", "port", "expected"),
    [
        ("tcp", 44818, OTProtocol.ETHERNET_IP),
        ("udp", 2222, OTProtocol.ETHERNET_IP_CIP),
        ("tcp", 102, OTProtocol.S7COMM),
        ("tcp", 4840, OTProtocol.OPC_UA),
        ("tcp", 20000, OTProtocol.DNP3),
        ("udp", 47808, OTProtocol.BACNET_IP),
        ("tcp", 2404, OTProtocol.IEC_104),
    ],
)
def test_supported_industrial_service_ports(transport, port, expected):
    observation = OTFlowObservation.model_validate(flow_payload(
        transport=transport, destination_port=port,
    ))
    assert identify_protocol(observation) == expected


def test_flow_schema_rejects_packet_payload_and_invalid_addresses():
    with pytest.raises(ValidationError):
        OTFlowObservation.model_validate(flow_payload(packet_payload="not accepted"))
    with pytest.raises(ValidationError):
        OTFlowObservation.model_validate(flow_payload(source_ip="not-an-ip"))
    with pytest.raises(ValidationError):
        OTFlowObservation.model_validate(flow_payload(observed_at="2026-12-22T09:00:00"))


def test_authenticated_passive_ingestion_is_idempotent_and_builds_ot_visibility():
    store = EventStore(":memory:")
    payload = flow_payload()
    with TestClient(create_app(store, TOKENS)) as client:
        denied = client.post(
            "/api/v1/ot/flows", json={"observations": [payload]},
            headers=HEADERS["viewer"],
        )
        assert denied.status_code == 403

        accepted = client.post(
            "/api/v1/ot/flows", json={"observations": [payload]},
            headers=HEADERS["collector"],
        )
        assert accepted.status_code == 202
        assert accepted.json() == {
            "accepted": 1,
            "duplicates": 0,
            "discovered_assets": 1,
            "alerts_created": 1,
            "protocols": {"modbus-tcp": 1},
        }

        duplicate = client.post(
            "/api/v1/ot/flows", json={"observations": [payload]},
            headers=HEADERS["collector"],
        )
        assert duplicate.status_code == 202
        assert duplicate.json()["accepted"] == 0
        assert duplicate.json()["duplicates"] == 1
        assert duplicate.json()["alerts_created"] == 0

        flows = client.get("/api/v1/ot/flows", headers=HEADERS["viewer"])
        assert flows.status_code == 200
        assert len(flows.json()) == 1
        assert flows.json()[0]["sensor_id"] == "passive-sensor-01"
        assert flows.json()[0]["protocol"] == "modbus-tcp"

        topology = client.get("/api/v1/ot/topology", headers=HEADERS["viewer"])
        assert topology.status_code == 200
        assert topology.json()[0]["source_zone"] == "IT-OT-DMZ"
        assert topology.json()[0]["destination_zone"] == "OT-CELL-1"
        assert topology.json()[0]["observations"] == 1

        assets = client.get("/api/v1/assets", headers=HEADERS["viewer"]).json()
        ot_assets = [asset for asset in assets if asset["environment"] == "ot"]
        assert len(ot_assets) == 1
        assert ot_assets[0]["ip_addresses"] == ["10.20.5.10"]
        assert "modbus-tcp" in ot_assets[0]["protocols"]
        assert "criticality-unassessed" in ot_assets[0]["tags"]

        alerts = client.get("/api/v1/alerts", headers=HEADERS["viewer"]).json()
        ot_alerts = [item for item in alerts if item["alert"]["rule_id"] == "MINISOC-OT-001"]
        assert len(ot_alerts) == 1
        assert ot_alerts[0]["alert"]["event_ids"]

        events = client.get("/api/v1/events", headers=HEADERS["viewer"]).json()
        flow_events = [event for event in events if event["event_type"] == "ot.network.flow"]
        assert len(flow_events) == 1
        assert "tags" not in flow_events[0]

        analyst_events = client.get(
            "/api/v1/events", headers=HEADERS["analyst"]
        ).json()
        analyst_flow_events = [
            event for event in analyst_events
            if event["event_type"] == "ot.network.flow"
        ]
        assert len(analyst_flow_events) == 1
        assert "engineering-workstation-candidate" in analyst_flow_events[0]["tags"]

        assert client.get("/api/v1/ot/flows", headers=HEADERS["collector"]).status_code == 403


def test_unknown_protocol_is_kept_as_evidence_without_invented_ot_asset_or_alert():
    store = EventStore(":memory:")
    payload = flow_payload(destination_port=65000, source_zone="zone-a", destination_zone="zone-b")
    with TestClient(create_app(store, TOKENS)) as client:
        response = client.post(
            "/api/v1/ot/flows", json={"observations": [payload]},
            headers=HEADERS["collector"],
        )
        assert response.status_code == 202
        assert response.json()["protocols"] == {"unknown": 1}
        assert response.json()["discovered_assets"] == 0
        assert response.json()["alerts_created"] == 0
        topology = client.get("/api/v1/ot/topology", headers=HEADERS["viewer"]).json()
        assert len(topology) == 1
        assert topology[0]["protocol"] == "unknown"


def test_ot_flow_batch_limit_is_enforced():
    from minisoc.ot_visibility import OTFlowBatch

    with pytest.raises(ValidationError):
        OTFlowBatch(observations=[flow_payload() for _ in range(251)])


def test_passive_observation_enriches_existing_asset_without_overwriting_classification():
    from minisoc.assets import Asset

    store = EventStore(":memory:")
    manual = Asset(
        name="Engineering workstation",
        asset_type="workstation",
        environment="it",
        criticality="high",
        ip_addresses=["10.20.5.10"],
        owner="Operations Engineering",
    )
    assert store.add_asset(manual) is True

    enriched, created = store.upsert_passive_ot_asset(
        "10.20.5.10", OTProtocol.MODBUS_TCP, "control-cell", "OT-CELL-1", "sensor-01"
    )
    assert created is False
    assert enriched.asset_id == manual.asset_id
    assert enriched.environment == "it"
    assert enriched.criticality == "high"
    assert enriched.owner == "Operations Engineering"
    assert "modbus-tcp" in enriched.protocols
    assert enriched.version == 2

    replay, created = store.upsert_passive_ot_asset(
        "10.20.5.10", OTProtocol.MODBUS_TCP, "control-cell", "OT-CELL-1", "sensor-01"
    )
    assert created is False
    assert replay.version == 2


def test_maximum_batch_ingests_250_flows_without_loss_or_asset_churn():
    store = EventStore(":memory:")
    observations = [
        flow_payload(
            flow_id=str(uuid4()),
            source_port=53000 + index,
            source_zone="OT-CELL-1",
            destination_zone="OT-CELL-1",
        )
        for index in range(250)
    ]
    with TestClient(create_app(store, TOKENS)) as client:
        response = client.post(
            "/api/v1/ot/flows", json={"observations": observations},
            headers=HEADERS["collector"],
        )
        assert response.status_code == 202
        assert response.json()["accepted"] == 250
        assert response.json()["duplicates"] == 0
        assert response.json()["discovered_assets"] == 1
        assert len(client.get(
            "/api/v1/ot/flows?limit=1000", headers=HEADERS["viewer"]
        ).json()) == 250
        assets = client.get("/api/v1/assets", headers=HEADERS["viewer"]).json()
        observed = [asset for asset in assets if "10.20.5.10" in asset["ip_addresses"]]
        assert len(observed) == 1
        assert observed[0]["version"] == 1
        metrics = client.get("/metrics", headers=HEADERS["admin"])
        assert metrics.status_code == 200
        assert "minisoc_ot_flows_total 250" in metrics.text
        assert 'minisoc_ot_flows{protocol="modbus-tcp"} 250' in metrics.text


def test_ot_flow_backup_restore_preserves_flows_and_audit_integrity(tmp_path):
    store = EventStore(tmp_path / "live.db")
    observation = OTFlowObservation.model_validate(flow_payload())
    from minisoc.ot_visibility import OTFlowRecord

    record = OTFlowRecord(
        flow=observation, sensor_id="sensor-backup",
        protocol=identify_protocol(observation),
    )
    inserted, alert_created = store.ingest_ot_flow(record)
    assert inserted is True
    assert alert_created is True

    backup = store.backup_to(tmp_path / "backup.sqlite3")
    restored = EventStore(backup)
    assert len(restored.list_ot_flows()) == 1
    assert restored.list_ot_flows()[0].flow.flow_id == observation.flow_id
    assert restored.verify_audit_chain().valid is True
    assert restored.verify_audit_chain().entries >= 1



def test_passive_asset_ip_lookup_uses_index_and_updates_with_asset_changes():
    from minisoc.assets import Asset, AssetUpdate

    store = EventStore(":memory:")
    asset = Asset(
        name="OT controller",
        asset_type="plc",
        environment="ot",
        criticality="high",
        ip_addresses=["10.99.0.10"],
    )
    assert store.add_asset(asset) is True
    plan = store._keeper.execute(
        """EXPLAIN QUERY PLAN
           SELECT assets.payload FROM asset_ip_addresses
           JOIN assets ON assets.asset_id = asset_ip_addresses.asset_id
           WHERE asset_ip_addresses.ip_address = ?
           ORDER BY assets.asset_id LIMIT 1""",
        ("10.99.0.10",),
    ).fetchall()
    assert any("asset_ip_addresses" in row[3] for row in plan)

    updated = store.update_asset(
        asset.asset_id,
        AssetUpdate(ip_addresses=["10.99.0.11"], expected_version=1),
        "admin",
    )
    assert updated is not None
    assert store._keeper.execute(
        "SELECT 1 FROM asset_ip_addresses WHERE ip_address=?",
        ("10.99.0.10",),
    ).fetchone() is None
    assert store._keeper.execute(
        "SELECT 1 FROM asset_ip_addresses WHERE ip_address=? AND asset_id=?",
        ("10.99.0.11", str(asset.asset_id)),
    ).fetchone() is not None

    enriched, created = store.upsert_passive_ot_asset(
        "10.99.0.11", OTProtocol.MODBUS_TCP, "cell-1", "OT-CELL-1", "sensor-01"
    )
    assert created is False
    assert enriched.asset_id == asset.asset_id


def test_existing_asset_ip_index_is_backfilled_once_during_schema_migration(tmp_path):
    from minisoc.assets import Asset
    import sqlite3

    database = tmp_path / "ip-index-migration.db"
    original = EventStore(database)
    asset = Asset(
        name="Legacy endpoint",
        asset_type="server",
        environment="it",
        criticality="medium",
        ip_addresses=["192.0.2.44"],
    )
    original.add_asset(asset)
    original.close()

    with sqlite3.connect(database) as connection:
        connection.execute("DROP TABLE asset_ip_addresses")
        connection.execute("DROP TABLE schema_metadata")

    migrated = EventStore(database)
    with sqlite3.connect(database) as connection:
        row = connection.execute(
            "SELECT asset_id FROM asset_ip_addresses WHERE ip_address=?",
            ("192.0.2.44",),
        ).fetchone()
    assert row is not None
    assert row[0] == str(asset.asset_id)
    enriched, created = migrated.upsert_passive_ot_asset(
        "192.0.2.44", OTProtocol.MODBUS_TCP, "legacy-cell", "OT-CELL-2", "sensor-02"
    )
    assert created is False
    assert enriched.asset_id == asset.asset_id



def test_replayed_flow_repairs_passive_asset_after_post_commit_enrichment_failure(monkeypatch):
    store = EventStore(":memory:")
    payload = flow_payload()
    original = EventStore.upsert_passive_ot_asset
    calls = 0

    def fail_once(self, address, protocol, segment, zone, sensor_id):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("simulated transient passive-inventory failure")
        return original(self, address, protocol, segment, zone, sensor_id)

    monkeypatch.setattr(EventStore, "upsert_passive_ot_asset", fail_once)

    with TestClient(
        create_app(store, TOKENS),
        raise_server_exceptions=False,
    ) as client:
        first = client.post(
            "/api/v1/ot/flows",
            json={"observations": [payload]},
            headers=HEADERS["collector"],
        )
        assert first.status_code == 500

        # The flow/event/alert transaction committed before asset enrichment
        # failed. A replay is a duplicate for telemetry but must repair inventory.
        replay = client.post(
            "/api/v1/ot/flows",
            json={"observations": [payload]},
            headers=HEADERS["collector"],
        )
        assert replay.status_code == 202
        assert replay.json()["accepted"] == 0
        assert replay.json()["duplicates"] == 1
        assert replay.json()["discovered_assets"] == 1

        flows = client.get(
            "/api/v1/ot/flows",
            headers=HEADERS["viewer"],
        )
        assert len(flows.json()) == 1
        assets = client.get(
            "/api/v1/assets",
            headers=HEADERS["viewer"],
        ).json()
        discovered = [
            item for item in assets
            if "10.20.5.10" in item["ip_addresses"]
        ]
        assert len(discovered) == 1

        alerts = client.get(
            "/api/v1/alerts",
            headers=HEADERS["viewer"],
        ).json()
        assert len([
            item for item in alerts
            if item["alert"]["rule_id"] == "MINISOC-OT-001"
        ]) == 1
    store.close()
