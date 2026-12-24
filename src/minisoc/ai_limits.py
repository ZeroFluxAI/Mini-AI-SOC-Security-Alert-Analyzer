"""Per-principal rate and concurrency limits for expensive advisory generation."""
from __future__ import annotations

from collections import OrderedDict, deque
from math import ceil
from threading import Lock
from time import monotonic
from typing import Callable


class AIRequestLimiter:
    """Bound AI request volume and in-flight work inside one API process."""

    def __init__(
        self,
        requests_per_window: int = 5,
        window_seconds: int = 60,
        max_concurrent: int = 2,
        max_concurrent_per_principal: int = 1,
        max_principals: int = 5000,
        clock: Callable[[], float] = monotonic,
    ) -> None:
        if requests_per_window < 1 or window_seconds < 1:
            raise ValueError("AI rate limits must be positive")
        if max_concurrent < 1 or max_concurrent_per_principal < 1:
            raise ValueError("AI concurrency limits must be positive")
        if max_principals < 1:
            raise ValueError("max_principals must be positive")
        self.requests_per_window = requests_per_window
        self.window_seconds = window_seconds
        self.max_concurrent = max_concurrent
        self.max_concurrent_per_principal = max_concurrent_per_principal
        self.max_principals = max_principals
        self.clock = clock
        self._lock = Lock()
        self._requests: OrderedDict[str, deque[float]] = OrderedDict()
        self._active_by_principal: dict[str, int] = {}
        self._active_total = 0

    def acquire(self, principal: str) -> int | None:
        """Return Retry-After seconds when denied; otherwise reserve one request."""
        if not principal:
            raise ValueError("principal must not be empty")
        now = self.clock()
        with self._lock:
            attempts = self._requests.pop(principal, deque())
            cutoff = now - self.window_seconds
            while attempts and attempts[0] <= cutoff:
                attempts.popleft()

            active_for_principal = self._active_by_principal.get(principal, 0)
            if (
                self._active_total >= self.max_concurrent
                or active_for_principal >= self.max_concurrent_per_principal
            ):
                self._requests[principal] = attempts
                self._trim()
                return 1

            if len(attempts) >= self.requests_per_window:
                retry_after = max(1, ceil(self.window_seconds - (now - attempts[0])))
                self._requests[principal] = attempts
                self._trim()
                return retry_after

            attempts.append(now)
            self._requests[principal] = attempts
            self._active_total += 1
            self._active_by_principal[principal] = active_for_principal + 1
            self._trim()
            return None

    def release(self, principal: str) -> None:
        """Release one in-flight reservation, tolerating defensive double cleanup."""
        with self._lock:
            active = self._active_by_principal.get(principal, 0)
            if active <= 0:
                return
            if active == 1:
                del self._active_by_principal[principal]
            else:
                self._active_by_principal[principal] = active - 1
            self._active_total = max(0, self._active_total - 1)

    def _trim(self) -> None:
        while len(self._requests) > self.max_principals:
            self._requests.popitem(last=False)
