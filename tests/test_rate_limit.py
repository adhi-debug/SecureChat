from src.web.rate_limit import SlidingWindowLimiter


def test_sliding_window_blocks_until_oldest_request_expires():
    now = [100.0]
    limiter = SlidingWindowLimiter(clock=lambda: now[0])

    assert limiter.consume("alice", limit=2, window_seconds=10) == 0
    now[0] += 1
    assert limiter.consume("alice", limit=2, window_seconds=10) == 0
    assert limiter.consume("alice", limit=2, window_seconds=10) == 9

    now[0] = 110.0
    assert limiter.consume("alice", limit=2, window_seconds=10) == 0


def test_cooldown_throttles_bursts_without_affecting_other_keys():
    now = [10.0]
    limiter = SlidingWindowLimiter(clock=lambda: now[0])

    assert limiter.consume("alice", limit=5, window_seconds=60, cooldown_seconds=2) == 0
    assert limiter.consume("alice", limit=5, window_seconds=60, cooldown_seconds=2) == 2
    assert limiter.consume("bob", limit=5, window_seconds=60, cooldown_seconds=2) == 0

    now[0] += 2
    assert limiter.consume("alice", limit=5, window_seconds=60, cooldown_seconds=2) == 0
