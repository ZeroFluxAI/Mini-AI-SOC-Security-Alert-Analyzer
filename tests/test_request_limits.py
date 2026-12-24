import asyncio

from fastapi.testclient import TestClient

from minisoc.api import create_app
from minisoc.request_limits import (
    DEFAULT_MAX_REQUEST_BODY_BYTES,
    RequestBodyLimitMiddleware,
)
from minisoc.store import EventStore


TOKEN = "request-limit-admin-token-with-32-bytes"


def test_api_rejects_declared_oversized_body_before_route_parsing():
    app = create_app(EventStore(":memory:"), {TOKEN: "admin:request-limit-test"})
    with TestClient(app) as client:
        response = client.post(
            "/api/v1/events",
            content=b"x" * (DEFAULT_MAX_REQUEST_BODY_BYTES + 1),
            headers={"X-SOC-Token": TOKEN, "Content-Type": "application/json"},
        )
    assert response.status_code == 413
    assert response.json()["detail"] == "request body exceeds configured limit"


def test_streamed_body_limit_rejects_chunked_body_without_content_length():
    chunks = [
        {"type": "http.request", "body": b"12345", "more_body": True},
        {"type": "http.request", "body": b"67890", "more_body": False},
    ]
    sent = []

    async def receive():
        return chunks.pop(0)

    async def send(message):
        sent.append(message)

    async def app(scope, receive, send):
        await receive()
        await receive()

    middleware = RequestBodyLimitMiddleware(app, max_bytes=8)
    scope = {"type": "http", "method": "POST", "path": "/", "headers": []}
    asyncio.run(middleware(scope, receive, send))

    assert sent[0]["type"] == "http.response.start"
    assert sent[0]["status"] == 413
    assert b"configured limit" in sent[1]["body"]


def test_request_body_middleware_rejects_invalid_length_and_non_http_scope():
    sent = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    async def app(scope, receive, send):
        sent.append({"type": "app.called"})

    middleware = RequestBodyLimitMiddleware(app, max_bytes=8)
    scope = {
        "type": "http", "method": "POST", "path": "/",
        "headers": [(b"content-length", b"not-a-number")],
    }
    asyncio.run(middleware(scope, receive, send))
    assert sent[0]["status"] == 400
    assert not any(item.get("type") == "app.called" for item in sent)

    sent.clear()
    asyncio.run(middleware({"type": "lifespan"}, receive, send))
    assert sent == [{"type": "app.called"}]


def test_request_body_middleware_rejects_ambiguous_framing_headers():
    sent = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    async def app(scope, receive, send):
        sent.append({"type": "app.called"})

    middleware = RequestBodyLimitMiddleware(app, max_bytes=8)
    ambiguous_scopes = [
        {
            "type": "http", "method": "POST", "path": "/",
            "headers": [
                (b"content-length", b"1"),
                (b"content-length", b"8"),
            ],
        },
        {
            "type": "http", "method": "POST", "path": "/",
            "headers": [
                (b"content-length", b"1"),
                (b"transfer-encoding", b"chunked"),
            ],
        },
        {
            "type": "http", "method": "POST", "path": "/",
            "headers": [(b"content-length", b"+1")],
        },
    ]
    for scope in ambiguous_scopes:
        sent.clear()
        asyncio.run(middleware(scope, receive, send))
        assert sent[0]["type"] == "http.response.start"
        assert sent[0]["status"] == 400
        assert not any(item.get("type") == "app.called" for item in sent)
