# Wonderland Rate Limit Lite

Tiny, dependency-free, in-memory rate limiter for Python (GCRA token bucket). Free and MIT licensed.

> 🇹🇭 ไลบรารีจำกัดจำนวนครั้ง (rate limit) ฟรี ใช้กันยิงรหัสผ่านหรือสแปม API ในแอป Python ไม่ต้องลงอะไรเพิ่ม

```bash
pip install wonderland-ratelimit-lite
```

## Quickstart

```python
from wonderland_ratelimit_lite import RateLimiter

login_limit = RateLimiter(5, per=60)   # 5 attempts per minute per key

def login(username, password, ip):
    decision = login_limit.hit(f"{ip}:{username}")
    if not decision:
        return f"Too many attempts, retry in {decision.retry_after:.0f}s", 429
    ...  # check the password here
    login_limit.reset(f"{ip}:{username}")  # optional: clear after success
```

## Features

- Smooth GCRA (token bucket) limits with configurable burst
- `hit()` returns allowed / remaining / retry_after / reset_after
- `check()` raises `RateLimited` instead, `reset()` clears a key
- Thread-safe, bounded memory, zero dependencies, Python 3.9+

## Lite vs Wonderland Rate Limit Core

Lite is a complete, free library for the common case. When your app grows,
**Wonderland Rate Limit Core** adds the parts below. It's a paid, one-time purchase that
includes full source code, docs and tests.

| | Lite (free) | Wonderland Rate Limit Core |
|---|---|---|
| Storage | In process memory | Memory **or** SQLite shared across Gunicorn/Uvicorn workers |
| Limits per call | One | Several limits checked atomically (per user **and** per IP) |
| Key privacy | Keys stored as given | Only SHA-256 / HMAC digests of IPs and usernames |
| HTTP headers | - | Ready-made `RateLimit-*` and `Retry-After` |
| Examples | Basic | Login throttling and WSGI middleware |

👉 [Get Wonderland Rate Limit Core](https://1173803826934.gumroad.com/l/timvqs) · [All Wonderland tools](https://1173803826934.gumroad.com/)

## Run the tests

```bash
pip install pytest
pytest
```

## License

MIT. See [LICENSE](LICENSE). Made by Wonderland Developer Tools, Thailand.
Questions: wonderlandai.support@gmail.com
