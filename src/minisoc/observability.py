"""Privacy-preserving request metrics and structured API access logs."""
from __future__ import annotations

import json
import logging
import time
from collections import Counter, defaultdict
from threading import Lock
from typing import Any, Callable
from uuid import uuid4


class RequestMetrics:
    """In-process low-cardinality HTTP counters and duration aggregates."""

    _METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}

    def __init__(self) -> None:
        self._lock = Lock()
        self._requests: Counter[tuple[str, int]] = Counter()
        self._duration_sum: defaultdict[tuple[str, int], float] = defaultdict(float)

    @classmethod
    def normalize_method(cls, method: str) -> str:
        normalized = method.upper()
        return normalized if normalized in cls._METHODS else "OTHER"

    def observe(self, method: str, status: int, duration_seconds: float) -> None:
        key = (self.normalize_method(method), int(status))
        with self._lock:
            self._requests[key] += 1
            self._duration_sum[key] += max(0.0, duration_seconds)

    def prometheus_lines(self) -> list[str]:
        with self._lock:
            requests = dict(self._requests)
            durations = dict(self._duration_sum)
        lines = [
            "# HELP minisoc_http_requests_total HTTP requests handled by this API process.",
            "# TYPE minisoc_http_requests_total counter",
        ]
        for (method, status), count in sorted(requests.items()):
            lines.append(
                f'minisoc_http_requests_total{{method="{method}",status="{status}"}} {count}'
            )
        lines.extend([
            "# HELP minisoc_http_request_duration_seconds_sum Total request duration in seconds.",
            "# TYPE minisoc_http_request_duration_seconds_sum counter",
        ])
        for (method, status), duration in sorted(durations.items()):
            lines.append(
                "minisoc_http_request_duration_seconds_sum"
                f'{{method="{method}",status="{status}"}} {duration:.9f}'
            )
        lines.extend([
            "# HELP minisoc_http_request_duration_seconds_count Number of timed requests.",
            "# TYPE minisoc_http_request_duration_seconds_count counter",
        ])
        for (method, status), count in sorted(requests.items()):
            lines.append(
                "minisoc_http_request_duration_seconds_count"
                f'{{method="{method}",status="{status}"}} {count}'
            )
        return lines


class RequestObservabilityMiddleware:
    """Add request IDs, low-cardinality metrics and structured logs without telemetry."""

    def __init__(
        self,
        app: Callable[..., Any],
        metrics: RequestMetrics,
        logger: logging.Logger | None = None,
    ) -> None:
        self.app = app
        self.metrics = metrics
        self.logger = logger or logging.getLogger("minisoc.api.access")

    async def __call__(self, scope, receive, send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        request_id = uuid4().hex
        state = scope.setdefault("state", {})
        state["request_id"] = request_id
        started = time.monotonic()
        status_code = 500
        method = RequestMetrics.normalize_method(scope.get("method", "OTHER"))

        async def send_with_request_id(message):
            nonlocal status_code
            if message.get("type") == "http.response.start":
                status_code = int(message.get("status", 500))
                headers = list(message.get("headers", []))
                if not any(name.lower() == b"x-request-id" for name, _ in headers):
                    headers.append((b"x-request-id", request_id.encode("ascii")))
                message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, receive, send_with_request_id)
        except Exception:
            status_code = 500
            raise
        finally:
            duration = max(0.0, time.monotonic() - started)
            self.metrics.observe(method, status_code, duration)
            route = scope.get("route")
            route_template = getattr(route, "path", "unmatched")
            record = {
                "event": "http.request",
                "request_id": request_id,
                "method": method,
                "route": route_template,
                "status_code": status_code,
                "duration_ms": round(duration * 1000, 3),
            }
            # Never log request headers, query strings, bodies, peer addresses or
            # exception messages. Those fields can contain credentials and telemetry.
            self.logger.info(json.dumps(record, separators=(",", ":"), sort_keys=True))
