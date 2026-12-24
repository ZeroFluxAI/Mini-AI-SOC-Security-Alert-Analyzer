from minisoc.ai_limits import AIRequestLimiter


def test_ai_limiter_enforces_per_principal_rate_window():
    now = [100.0]
    limiter = AIRequestLimiter(
        requests_per_window=2,
        window_seconds=60,
        max_concurrent=5,
        clock=lambda: now[0],
    )
    assert limiter.acquire("analyst-1") is None
    limiter.release("analyst-1")
    assert limiter.acquire("analyst-1") is None
    limiter.release("analyst-1")
    assert limiter.acquire("analyst-1") == 60

    now[0] = 161.0
    assert limiter.acquire("analyst-1") is None
    limiter.release("analyst-1")


def test_ai_limiter_enforces_per_principal_and_global_concurrency():
    limiter = AIRequestLimiter(
        requests_per_window=10,
        max_concurrent=2,
        max_concurrent_per_principal=1,
    )
    assert limiter.acquire("analyst-1") is None
    assert limiter.acquire("analyst-1") == 1
    assert limiter.acquire("analyst-2") is None
    assert limiter.acquire("analyst-3") == 1
    limiter.release("analyst-1")
    assert limiter.acquire("analyst-3") is None
    limiter.release("analyst-2")
    limiter.release("analyst-3")


def test_ai_limiter_bounds_principal_state():
    limiter = AIRequestLimiter(
        requests_per_window=10,
        max_concurrent=10,
        max_principals=2,
    )
    for principal in ("one", "two", "three"):
        assert limiter.acquire(principal) is None
        limiter.release(principal)
    assert len(limiter._requests) <= 2
