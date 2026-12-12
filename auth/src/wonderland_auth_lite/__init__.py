"""Wonderland Auth Lite: safe password hashing with only the standard library.

Uses scrypt (memory-hard, from hashlib) with a random salt per password and
constant-time verification. Free and MIT licensed.

Need Argon2id, user accounts, sessions with expiry and revocation, or disabled
accounts stored in SQLite? See Wonderland Auth Core:
https://1173803826934.gumroad.com/
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

__all__ = ["hash_password", "verify_password", "needs_rehash", "new_token", "InvalidHash"]
__version__ = "0.1.0"

_PREFIX = "$wl-scrypt$"
DEFAULT_N = 2**15
DEFAULT_R = 8
DEFAULT_P = 1
_SALT_BYTES = 16
_KEY_BYTES = 32
_MAX_PASSWORD_BYTES = 4096


class InvalidHash(ValueError):
    """The stored hash string is not in a format this library understands."""


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii").rstrip("=")


def _b64d(s: str) -> bytes:
    return base64.b64decode(s + "=" * (-len(s) % 4), validate=True)


def _derive(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    pw = password.encode("utf-8")
    if len(pw) > _MAX_PASSWORD_BYTES:
        raise ValueError("password too long")
    return hashlib.scrypt(pw, salt=salt, n=n, r=r, p=p, maxmem=256 * 1024 * 1024, dklen=_KEY_BYTES)


def hash_password(password: str, *, n: int = DEFAULT_N, r: int = DEFAULT_R, p: int = DEFAULT_P) -> str:
    """Return a self-describing hash string safe to store in your database."""
    if not isinstance(password, str) or not password:
        raise ValueError("password must be a non-empty string")
    if n < 2 or n & (n - 1):
        raise ValueError("n must be a power of two")
    salt = secrets.token_bytes(_SALT_BYTES)
    key = _derive(password, salt, n, r, p)
    return f"{_PREFIX}n={n},r={r},p={p}${_b64e(salt)}${_b64e(key)}"


def _parse(stored: str):
    if not isinstance(stored, str) or not stored.startswith(_PREFIX):
        raise InvalidHash("not a wonderland-auth-lite hash")
    try:
        params, salt_s, key_s = stored[len(_PREFIX):].split("$")
        kv = dict(item.split("=", 1) for item in params.split(","))
        n, r, p = int(kv["n"]), int(kv["r"]), int(kv["p"])
        salt, key = _b64d(salt_s), _b64d(key_s)
    except (ValueError, KeyError) as exc:
        raise InvalidHash("malformed hash") from exc
    if n < 2 or n & (n - 1) or r < 1 or p < 1 or n > 2**20 or not salt or len(key) != _KEY_BYTES:
        raise InvalidHash("bad hash parameters")
    return n, r, p, salt, key


def verify_password(password: str, stored: str) -> bool:
    """Check ``password`` against a hash from :func:`hash_password`."""
    n, r, p, salt, key = _parse(stored)
    if not isinstance(password, str) or not password:
        return False
    try:
        candidate = _derive(password, salt, n, r, p)
    except ValueError:
        return False
    return hmac.compare_digest(candidate, key)


def needs_rehash(stored: str, *, n: int = DEFAULT_N, r: int = DEFAULT_R, p: int = DEFAULT_P) -> bool:
    """True if ``stored`` used weaker settings than the current defaults."""
    sn, sr, sp, _, _ = _parse(stored)
    return (sn, sr, sp) != (n, r, p)


def new_token(nbytes: int = 32) -> str:
    """A random URL-safe token, e.g. for password-reset links."""
    if nbytes < 16:
        raise ValueError("use at least 16 bytes")
    return secrets.token_urlsafe(nbytes)
