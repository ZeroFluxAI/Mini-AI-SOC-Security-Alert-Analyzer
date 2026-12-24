from fastapi.testclient import TestClient

from minisoc.api import create_app
from minisoc.findings import parse_finding_csv
from minisoc.store import EventStore


ADMIN = "a" * 32
ANALYST = "n" * 32
VIEWER = "v" * 32
TOKENS = {
    ADMIN: "admin:findings-admin",
    ANALYST: "analyst:findings-analyst",
    VIEWER: "viewer:findings-viewer",
}


def create_asset(client):
    response = client.post(
        "/api/v1/assets",
        headers={"X-SOC-Token": ANALYST},
        json={"name": "Linux application server", "asset_type": "server", "environment": "it"},
    )
    assert response.status_code == 201
    return response.json()["asset_id"]


def sample_batch(asset_id):
    return {
        "findings": [
            {
                "asset_id": asset_id,
                "category": "vulnerability",
                "source": "approved-scanner-import",
                "external_id": "CVE-2026-12345",
                "title": "Example vulnerable package",
                "severity": "high",
                "description": "Imported finding from an approved external assessment.",
                "remediation": "Review vendor guidance and plan an approved update.",
            },
            {
                "asset_id": asset_id,
                "category": "configuration",
                "source": "configuration-baseline-import",
                "external_id": "CFG-SSH-001",
                "title": "SSH baseline deviation",
                "severity": "medium",
                "description": "Imported configuration deviation.",
                "remediation": "Review the approved host baseline.",
            },
        ]
    }


def test_asset_findings_import_deduplication_and_remediation_lifecycle():
    store = EventStore(":memory:")
    with TestClient(create_app(store, TOKENS)) as client:
        asset_id = create_asset(client)
        payload = sample_batch(asset_id)
        imported = client.post(
            "/api/v1/findings/import",
            headers={"X-SOC-Token": ANALYST},
            json=payload,
        )
        assert imported.status_code == 202
        assert imported.json()["accepted"] == 2
        assert imported.json()["duplicates"] == 0

        repeated = client.post(
            "/api/v1/findings/import",
            headers={"X-SOC-Token": ANALYST},
            json=payload,
        )
        assert repeated.status_code == 202
        assert repeated.json()["accepted"] == 0
        assert repeated.json()["duplicates"] == 2
        assert repeated.json()["finding_ids"] == imported.json()["finding_ids"]

        listed = client.get("/api/v1/findings", headers={"X-SOC-Token": VIEWER})
        assert listed.status_code == 200
        assert len(listed.json()) == 2
        assert {item["category"] for item in listed.json()} == {"vulnerability", "configuration"}

        finding_id = imported.json()["finding_ids"][0]
        updated = client.patch(
            f"/api/v1/findings/{finding_id}",
            headers={"X-SOC-Token": ANALYST},
            json={
                "status": "remediation_in_progress",
                "assigned_to": "security-analyst",
                "expected_version": 1,
            },
        )
        assert updated.status_code == 200
        assert updated.json()["version"] == 2
        assert updated.json()["status"] == "remediation_in_progress"
        assert updated.json()["assigned_to"] == "security-analyst"

        stale = client.patch(
            f"/api/v1/findings/{finding_id}",
            headers={"X-SOC-Token": ANALYST},
            json={"status": "remediated", "expected_version": 1},
        )
        assert stale.status_code == 409

        audit = client.get("/api/v1/audit", headers={"X-SOC-Token": ADMIN})
        actions = [item["action"] for item in audit.json()]
        assert "finding.imported" in actions
        assert "finding.updated" in actions
    store.close()


def test_findings_import_rejects_viewers_and_unknown_assets_without_partial_write():
    store = EventStore(":memory:")
    with TestClient(create_app(store, TOKENS)) as client:
        asset_id = create_asset(client)
        payload = sample_batch(asset_id)
        denied = client.post(
            "/api/v1/findings/import",
            headers={"X-SOC-Token": VIEWER},
            json=payload,
        )
        assert denied.status_code == 403

        payload["findings"][1]["asset_id"] = "99999999-9999-4999-8999-999999999999"
        invalid = client.post(
            "/api/v1/findings/import",
            headers={"X-SOC-Token": ANALYST},
            json=payload,
        )
        assert invalid.status_code == 422
        assert client.get("/api/v1/findings", headers={"X-SOC-Token": VIEWER}).json() == []
    store.close()


def test_findings_import_rejects_duplicate_batch_identity():
    store = EventStore(":memory:")
    with TestClient(create_app(store, TOKENS)) as client:
        asset_id = create_asset(client)
        item = sample_batch(asset_id)["findings"][0]
        response = client.post(
            "/api/v1/findings/import",
            headers={"X-SOC-Token": ANALYST},
            json={"findings": [item, item]},
        )
        assert response.status_code == 422
    store.close()



def test_finding_csv_parser_validates_headers_rows_and_limits():
    asset_id = "77777777-7777-4777-8777-777777777777"
    csv_text = (
        "asset_id,category,source,external_id,title,severity,description,remediation\n"
        f'{asset_id},vulnerability,scanner,CVE-2026-54321,"Example CVE",high,Imported,Review patch\n'
    )
    parsed = parse_finding_csv(csv_text)
    assert len(parsed) == 1
    assert parsed[0].external_id == "CVE-2026-54321"
    assert parsed[0].severity.value == "high"

    import pytest

    with pytest.raises(ValueError, match="headers"):
        parse_finding_csv("asset_id,category,source,title,unexpected\n")
    with pytest.raises(ValueError, match="duplicate"):
        parse_finding_csv("asset_id,asset_id,category,source,title\n")


def test_findings_csv_import_api_is_authenticated_and_asset_linked():
    store = EventStore(":memory:")
    with TestClient(create_app(store, TOKENS)) as client:
        asset_id = create_asset(client)
        csv_text = (
            "asset_id,category,source,external_id,title,severity\n"
            f'{asset_id},configuration,baseline,CFG-001,"Weak SSH setting",medium\n'
        )
        denied = client.post(
            "/api/v1/findings/import-csv",
            headers={"X-SOC-Token": VIEWER},
            json={"csv_text": csv_text},
        )
        assert denied.status_code == 403

        imported = client.post(
            "/api/v1/findings/import-csv",
            headers={"X-SOC-Token": ANALYST},
            json={"csv_text": csv_text},
        )
        assert imported.status_code == 202
        assert imported.json()["accepted"] == 1
        assert imported.json()["duplicates"] == 0

        repeated = client.post(
            "/api/v1/findings/import-csv",
            headers={"X-SOC-Token": ANALYST},
            json={"csv_text": csv_text},
        )
        assert repeated.status_code == 202
        assert repeated.json()["accepted"] == 0
        assert repeated.json()["duplicates"] == 1
    store.close()


def sample_sarif(asset_uri="asset://app-server"):
    import json

    return json.dumps({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {
                "name": "Approved SARIF Scanner",
                "rules": [{
                    "id": "RULE-001",
                    "shortDescription": {"text": "Vulnerable application package"},
                }],
            }},
            "results": [{
                "ruleId": "RULE-001",
                "level": "error",
                "message": {"text": "The application package is affected by a known vulnerability."},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": asset_uri},
                    },
                }],
                "properties": {"security-severity": "8.1"},
                "fixes": [{"description": {"text": "Review the vendor fix and schedule an approved update."}}],
            }],
        }],
    })


def test_sarif_2_1_import_requires_explicit_asset_mapping_and_normalizes_severity():
    from uuid import UUID

    import pytest

    from minisoc.findings import parse_finding_sarif

    asset_id = UUID("77777777-7777-4777-8777-777777777777")
    parsed = parse_finding_sarif(
        sample_sarif(),
        {"asset://app-server": asset_id},
    )
    assert len(parsed) == 1
    assert parsed[0].asset_id == asset_id
    assert parsed[0].source == "Approved SARIF Scanner"
    assert parsed[0].external_id.startswith("RULE-001:")
    assert parsed[0].severity.value == "high"
    assert parsed[0].title == "Vulnerable application package"
    assert "known vulnerability" in parsed[0].description
    assert "approved update" in parsed[0].remediation

    with pytest.raises(ValueError, match="not mapped"):
        parse_finding_sarif(sample_sarif(), {"asset://different-host": asset_id})
    with pytest.raises(ValueError, match="version"):
        parse_finding_sarif('{"version":"2.0.0","runs":[]}', {"asset://app-server": asset_id})


def test_sarif_import_api_is_analyst_only_asset_linked_and_idempotent():
    store = EventStore(":memory:")
    with TestClient(create_app(store, TOKENS)) as client:
        asset_id = create_asset(client)
        payload = {
            "sarif_json": sample_sarif(),
            "asset_mapping": {"asset://app-server": asset_id},
        }
        denied = client.post(
            "/api/v1/findings/import-sarif",
            headers={"X-SOC-Token": VIEWER},
            json=payload,
        )
        assert denied.status_code == 403

        imported = client.post(
            "/api/v1/findings/import-sarif",
            headers={"X-SOC-Token": ANALYST},
            json=payload,
        )
        assert imported.status_code == 202
        assert imported.json()["accepted"] == 1
        assert imported.json()["duplicates"] == 0

        repeated = client.post(
            "/api/v1/findings/import-sarif",
            headers={"X-SOC-Token": ANALYST},
            json=payload,
        )
        assert repeated.status_code == 202
        assert repeated.json()["accepted"] == 0
        assert repeated.json()["duplicates"] == 1

        unknown = client.post(
            "/api/v1/findings/import-sarif",
            headers={"X-SOC-Token": ANALYST},
            json={
                "sarif_json": sample_sarif(),
                "asset_mapping": {
                    "asset://app-server": "99999999-9999-4999-8999-999999999999",
                },
            },
        )
        assert unknown.status_code == 422
    store.close()


def test_sarif_parser_rejects_excessive_json_nesting():
    import pytest

    from minisoc.findings import parse_finding_sarif

    nested = "[" * 2000 + "0" + "]" * 2000
    with pytest.raises(ValueError, match="bounded JSON"):
        parse_finding_sarif(
            nested,
            {"asset://app-server": "77777777-7777-4777-8777-777777777777"},
        )
