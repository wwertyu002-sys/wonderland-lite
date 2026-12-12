import threading

import pytest

from wonderland_ratelimit_lite import RateLimited, RateLimiter


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def test_allows_burst_then_blocks():
    c = Clock()
    rl = RateLimiter(5, per=60, clock=c)
    results = [rl.hit("u").allowed for _ in range(6)]
    assert results == [True] * 5 + [False]


def test_remaining_counts_down():
    c = Clock()
    rl = RateLimiter(3, per=3, clock=c)
    assert [rl.hit("u").remaining for _ in range(3)] == [2, 1, 0]


def test_refills_smoothly():
    c = Clock()
    rl = RateLimiter(5, per=60, clock=c)
    for _ in range(5):
        rl.hit("u")
    d = rl.hit("u")
    assert not d.allowed
    assert d.retry_after == pytest.approx(12.0)
    c.t += 12.0
    assert rl.hit("u").allowed
    assert not rl.hit("u").allowed


def test_keys_are_independent():
    c = Clock()
    rl = RateLimiter(1, per=10, clock=c)
    assert rl.hit("a").allowed
    assert rl.hit("b").allowed
    assert not rl.hit("a").allowed


def test_custom_burst():
    c = Clock()
    rl = RateLimiter(10, per=10, burst=2, clock=c)
    assert [rl.hit("u").allowed for _ in range(3)] == [True, True, False]


def test_check_raises():
    c = Clock()
    rl = RateLimiter(1, per=10, clock=c)
    rl.check("u")
    with pytest.raises(RateLimited) as e:
        rl.check("u")
    assert e.value.decision.retry_after == pytest.approx(10.0)


def test_reset():
    c = Clock()
    rl = RateLimiter(1, per=10, clock=c)
    rl.hit("u")
    rl.reset("u")
    assert rl.hit("u").allowed


def test_cost():
    c = Clock()
    rl = RateLimiter(5, per=5, clock=c)
    assert rl.hit("u", cost=4).remaining == 1
    assert not rl.hit("u", cost=2).allowed
    with pytest.raises(ValueError):
        rl.hit("u", cost=6)


def test_full_reset_after_idle():
    c = Clock()
    rl = RateLimiter(5, per=60, clock=c)
    for _ in range(5):
        rl.hit("u")
    c.t += 60
    assert rl.hit("u").remaining == 4


def test_bad_args():
    with pytest.raises(ValueError):
        RateLimiter(0)
    with pytest.raises(ValueError):
        RateLimiter(1, per=0)


def test_max_keys_bounded():
    c = Clock()
    rl = RateLimiter(1, per=10, clock=c, max_keys=10)
    for i in range(50):
        rl.hit(str(i))
    assert len(rl._tat) <= 10


def test_thread_safety():
    rl = RateLimiter(100, per=3600)
    allowed = []
    lock = threading.Lock()

    def worker():
        for _ in range(50):
            if rl.hit("shared").allowed:
                with lock:
                    allowed.append(1)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(allowed) == 100
