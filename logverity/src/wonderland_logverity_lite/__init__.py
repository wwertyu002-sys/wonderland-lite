"""Wonderland LogVerity Lite: a hash-chained, append-only audit log in a file.

Each JSON line stores the SHA-256 of the previous line, so editing, deleting or
reordering any earlier entry breaks the chain and :func:`verify` reports where.
Free and MIT licensed.

Limits of Lite: anyone who can rewrite the whole file can rebuild the chain, and
cutting entries off the end is not detected. For keyed (HMAC) chaining,
external checkpoints, SQLite storage, exports and a CLI, see Wonderland LogVerity:
https://1173803826934.gumroad.com/
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, Optional, Union

__all__ = ["AuditLog", "VerifyResult", "verify", "read"]
__version__ = "0.1.0"

GENESIS = "0" * 64
PathLike = Union[str, "os.PathLike[str]"]


def _canonical(obj: Dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _digest(entry: Dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(_canonical(body)).hexdigest()


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    entries: int
    bad_line: Optional[int] = None  # 1-based line number of the first problem
    reason: str = ""

    def __bool__(self) -> bool:
        return self.ok


class AuditLog:
    """Append entries to a JSON-lines file, each chained to the one before."""

    def __init__(self, path: PathLike) -> None:
        self.path = os.fspath(path)
        self._lock = threading.Lock()
        self._last_hash, self._seq = self._tail()

    def _tail(self):
        last, seq = GENESIS, 0
        if os.path.exists(self.path):
            result = verify(self.path)
            if not result.ok:
                raise ValueError(f"existing log fails verification at line {result.bad_line}: {result.reason}")
            for entry in read(self.path):
                last, seq = entry["hash"], entry["seq"]
        return last, seq

    def append(self, action: str, actor: str, **data: Any) -> Dict[str, Any]:
        if not action or not actor:
            raise ValueError("action and actor are required")
        with self._lock:
            entry = {
                "seq": self._seq + 1,
                "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                "actor": actor,
                "action": action,
                "data": data,
                "prev": self._last_hash,
            }
            entry["hash"] = _digest(entry)
            line = _canonical(entry) + b"\n"
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
            try:
                os.write(fd, line)
                os.fsync(fd)
            finally:
                os.close(fd)
            self._last_hash, self._seq = entry["hash"], entry["seq"]
            return entry


def read(path: PathLike) -> Iterator[Dict[str, Any]]:
    """Yield entries from the log without checking them."""
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                yield json.loads(line)


def verify(path: PathLike) -> VerifyResult:
    """Check every entry's hash and its link to the entry before it."""
    prev, count = GENESIS, 0
    with open(path, "r", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                return VerifyResult(False, count, lineno, "not valid JSON")
            if not isinstance(entry, dict) or "hash" not in entry:
                return VerifyResult(False, count, lineno, "missing hash")
            if entry.get("seq") != count + 1:
                return VerifyResult(False, count, lineno, "sequence gap or reorder")
            if entry.get("prev") != prev:
                return VerifyResult(False, count, lineno, "chain broken (entry removed or reordered)")
            if _digest(entry) != entry["hash"]:
                return VerifyResult(False, count, lineno, "entry was modified")
            prev = entry["hash"]
            count += 1
    return VerifyResult(True, count)
