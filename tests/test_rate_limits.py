import asyncio

import pytest
from fastapi.testclient import TestClient

from minisoc.api import create_app
from minisoc.rate_limits import RequestRateLimitMiddleware
from minisoc.store import EventStore


def invoke(middleware, client_host="192.0.2.10", headers=None):
    sent = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    scope = {
        "type": "http",
        "method": "GET",
        "path": "/health",
        "headers": headers or [],
        "client": (client_host, 12345),
    }
    asyncio.run(middleware(scope, receive, send))
    return sent


def test_token_bucket_limits_requests_and_recovers_with_retry_after():
    now = [100.0]
    middleware = RequestRateLimitMiddleware(
        lambda scope, receive, send: None,
        requests_per_minute=60,
        burst=2,
        clock=lambda: now[0],
    )
    # Replace the app with a minimal async ASGI responder.
    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})
    middleware.app = app

    assert invoke(middleware)[0]["status"] == 200
    assert invoke(middleware)[0]["status"] == 200
    limited = invoke(middleware)
    assert limited[0]["status"] == 429
    assert dict(limited[0]["headers"])[b"retry-after"] == b"1"
    assert b"request rate limit exceeded" in limited[1]["body"]

    now[0] += 1.0
    assert invoke(middleware)[0]["status"] == 200


def test_rate_limit_is_per_peer_and_does_not_trust_forwarded_for():
    middleware = RequestRateLimitMiddleware(
        lambda scope, receive, send: None,
        requests_per_minute=60,
        burst=1,
    )

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})
    middleware.app = app

    forwarded = [(b"x-forwarded-for", b"203.0.113.99")]
    assert invoke(middleware, "192.0.2.10", forwarded)[0]["status"] == 200
    assert invoke(middleware, "192.0.2.11", forwarded)[0]["status"] == 200
    assert invoke(middleware, "192.0.2.10", forwarded)[0]["status"] == 429


def test_rate_limiter_bounds_client_state_and_skips_non_http():
    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    middleware = RequestRateLimitMiddleware(
        app,
        requests_per_minute=60,
        burst=1,
        max_clients=2,
    )
    assert invoke(middleware, "192.0.2.1")[0]["status"] == 200
    assert invoke(middleware, "192.0.2.2")[0]["status"] == 200
    assert invoke(middleware, "192.0.2.3")[0]["status"] == 200
    assert len(middleware._buckets) == 2

    called = []

    async def lifespan_app(scope, receive, send):
        called.append(scope["type"])

    middleware.app = lifespan_app
    asyncio.run(middleware({"type": "lifespan"}, lambda: None, lambda _: None))
    assert called == ["lifespan"]


def test_api_rate_limit_is_configurable_and_disabled_by_default(monkeypatch):
    token = "rate-limit-admin-token-with-more-than-32-bytes"
    monkeypatch.setenv("MINISOC_RATE_LIMIT_PER_MINUTE", "60")
    monkeypatch.setenv("MINISOC_RATE_LIMIT_BURST", "1")
    app = create_app(EventStore(":memory:"), {token: "admin:rate-limit-test"})
    with TestClient(app) as client:
        assert client.get("/health").status_code == 200
        assert client.get("/health").status_code == 429

    monkeypatch.delenv("MINISOC_RATE_LIMIT_PER_MINUTE")
    monkeypatch.delenv("MINISOC_RATE_LIMIT_BURST")
    app = create_app(EventStore(":memory:"), {token: "admin:rate-limit-test"})
    with TestClient(app) as client:
        for _ in range(3):
            assert client.get("/health").status_code == 200


def test_invalid_api_rate_limit_configuration_fails_at_startup(monkeypatch):
    monkeypatch.setenv("MINISOC_RATE_LIMIT_PER_MINUTE", "-1")
    with pytest.raises(RuntimeError, match="outside valid bounds"):
        create_app(EventStore(":memory:"), {})
