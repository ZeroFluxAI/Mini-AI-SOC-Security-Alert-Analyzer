import json
import logging

from fastapi.testclient import TestClient

from minisoc.api import create_app
from minisoc.store import EventStore


ADMIN = "m" * 40


def test_request_id_metrics_and_privacy_safe_structured_access_log(caplog):
    store = EventStore(":memory:")
    app = create_app(store, {ADMIN: "admin:observability-admin"})

    with caplog.at_level(logging.INFO, logger="minisoc.api.access"):
        with TestClient(app) as client:
            response = client.get(
                "/api/v1/me?do_not_log=this-query-is-sensitive",
                headers={"X-SOC-Token": ADMIN},
            )
            assert response.status_code == 200
            request_id = response.headers.get("x-request-id")
            assert request_id is not None
            assert len(request_id) == 32

            metrics = client.get("/metrics", headers={"X-SOC-Token": ADMIN})
            assert metrics.status_code == 200
            assert 'minisoc_http_requests_total{method="GET",status="200"} 1' in metrics.text
            assert "minisoc_http_request_duration_seconds_sum" in metrics.text

    access_records = [
        json.loads(record.message)
        for record in caplog.records
        if record.name == "minisoc.api.access" and record.message.startswith("{")
    ]
    matching = [item for item in access_records if item.get("request_id") == request_id]
    assert len(matching) == 1
    record = matching[0]
    assert record["event"] == "http.request"
    assert record["method"] == "GET"
    assert record["route"] == "/api/v1/me"
    assert record["status_code"] == 200
    serialized = json.dumps(record)
    assert "this-query-is-sensitive" not in serialized
    assert ADMIN not in serialized
    assert "X-SOC-Token" not in serialized
    store.close()


def test_request_metrics_bound_unrecognized_http_methods():
    from minisoc.observability import RequestMetrics

    metrics = RequestMetrics()
    metrics.observe("CUSTOM-SECRET-METHOD", 400, 0.5)
    lines = metrics.prometheus_lines()
    assert any('method="OTHER",status="400"' in line for line in lines)
    assert all("CUSTOM-SECRET-METHOD" not in line for line in lines)
