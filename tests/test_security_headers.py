from fastapi.testclient import TestClient

from minisoc.api import create_app
from minisoc.store import EventStore


def test_api_responses_include_conservative_security_headers():
    store = EventStore(":memory:")
    with TestClient(create_app(store, {})) as client:
        response = client.get("/health")
        assert response.status_code == 200
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["x-frame-options"] == "DENY"
        assert response.headers["referrer-policy"] == "no-referrer"
        assert response.headers["cache-control"] == "no-store"
        assert "default-src 'none'" in response.headers["content-security-policy"]
        assert response.headers["permissions-policy"] == (
            "camera=(), microphone=(), geolocation=()"
        )
        assert response.headers["cross-origin-resource-policy"] == "same-origin"

        missing = client.get("/api/v1/not-a-route")
        assert missing.status_code == 404
        assert missing.headers["x-content-type-options"] == "nosniff"
    store.close()
