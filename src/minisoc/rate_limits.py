"""Bounded in-memory request rate limiting for single-process API deployments."""
from __future__ import annotations

import json
import math
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from time import monotonic
from typing import Any


ASGIApp = Callable[
    [dict[str, Any], Callable[..., Awaitable[Any]], Callable[..., Awaitable[Any]]],
    Awaitable[None],
]


class RequestRateLimitMiddleware:
    """Token-bucket limiter keyed by the ASGI peer address.

    This is an optional single-process guardrail. It deliberately does not trust
    X-Forwarded-For; deployments behind a proxy should enforce client rate limits
    at that proxy and configure trusted-proxy handling there.
    """

    def __init__(
        self,
        app: ASGIApp,
        requests_per_minute: int = 0,
        burst: int = 20,
        max_clients: int = 10_000,
        clock: Callable[[], float] = monotonic,
    ) -> None:
        if requests_per_minute < 0:
            raise ValueError("requests_per_minute must not be negative")
        if burst < 1:
            raise ValueError("burst must be at least 1")
        if max_clients < 1:
            raise ValueError("max_clients must be at least 1")
        self.app = app
        self.requests_per_minute = requests_per_minute
        self.rate_per_second = requests_per_minute / 60.0
        self.capacity = float(burst)
        self.max_clients = max_clients
        self.clock = clock
        self._buckets: OrderedDict[str, tuple[float, float]] = OrderedDict()

    async def __call__(self, scope, receive, send) -> None:
        if scope.get("type") != "http" or self.requests_per_minute == 0:
            await self.app(scope, receive, send)
            return

        client = scope.get("client")
        client_key = str(client[0]) if client and client[0] else "unknown"
        now = self.clock()
        previous = self._buckets.pop(client_key, None)
        if previous is None:
            tokens = self.capacity
        else:
            previous_tokens, previous_time = previous
            elapsed = max(0.0, now - previous_time)
            tokens = min(self.capacity, previous_tokens + elapsed * self.rate_per_second)

        if tokens < 1.0:
            retry_after = max(1, math.ceil((1.0 - tokens) / self.rate_per_second))
            self._buckets[client_key] = (tokens, now)
            self._trim_buckets()
            await self._reject(send, retry_after)
            return

        self._buckets[client_key] = (tokens - 1.0, now)
        self._trim_buckets()
        await self.app(scope, receive, send)

    def _trim_buckets(self) -> None:
        while len(self._buckets) > self.max_clients:
            self._buckets.popitem(last=False)

    @staticmethod
    async def _reject(send, retry_after: int) -> None:
        body = json.dumps(
            {"detail": "request rate limit exceeded"}, separators=(",", ":")
        ).encode("utf-8")
        await send({
            "type": "http.response.start",
            "status": 429,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
                (b"retry-after", str(retry_after).encode("ascii")),
            ],
        })
        await send({"type": "http.response.body", "body": body})
