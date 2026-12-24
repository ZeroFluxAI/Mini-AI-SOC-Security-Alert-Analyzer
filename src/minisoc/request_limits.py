"""ASGI request-body limits for the local SOC API."""
from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Any


DEFAULT_MAX_REQUEST_BODY_BYTES = 8 * 1024 * 1024


ASGIApp = Callable[[dict[str, Any], Callable[..., Awaitable[Any]], Callable[..., Awaitable[Any]]], Awaitable[None]]


class _RequestBodyTooLarge(Exception):
    """Raised when streamed request bytes exceed the configured limit."""


class RequestBodyLimitMiddleware:
    """Reject oversized HTTP request bodies before route parsing or persistence."""

    def __init__(self, app: ASGIApp, max_bytes: int = DEFAULT_MAX_REQUEST_BODY_BYTES) -> None:
        if max_bytes < 1:
            raise ValueError("max_bytes must be positive")
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        header_items = scope.get("headers", [])
        content_lengths = [
            value for name, value in header_items if name.lower() == b"content-length"
        ]
        has_transfer_encoding = any(
            name.lower() == b"transfer-encoding" for name, _ in header_items
        )
        if len(content_lengths) > 1 or (content_lengths and has_transfer_encoding):
            await self._reject(send, 400, "ambiguous request framing headers")
            return

        raw_length = content_lengths[0] if content_lengths else None
        if raw_length is not None:
            if not raw_length or any(byte < 48 or byte > 57 for byte in raw_length):
                await self._reject(send, 400, "invalid Content-Length header")
                return
            content_length = int(raw_length)
            if content_length > self.max_bytes:
                await self._reject(send, 413, "request body exceeds configured limit")
                return

        received = 0
        response_started = False

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    raise _RequestBodyTooLarge
            return message

        async def tracked_send(message):
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracked_send)
        except _RequestBodyTooLarge:
            if not response_started:
                await self._reject(
                    send, 413, "request body exceeds configured limit"
                )

    @staticmethod
    async def _reject(send, status_code: int, detail: str) -> None:
        body = json.dumps({"detail": detail}, separators=(",", ":")).encode("utf-8")
        await send({
            "type": "http.response.start",
            "status": status_code,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        })
        await send({"type": "http.response.body", "body": body})
