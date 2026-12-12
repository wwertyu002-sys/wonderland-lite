import json

import pytest

from wonderland_logverity_lite import AuditLog, read, verify


def _write(path, n=3):
    log = AuditLog(path)
    for i in range(n):
        log.append("invoice.update", f"user{i}", invoice=i, note="แก้ไข")
    return log


def _lines(path):
    return path.read_text(encoding="utf-8").splitlines()


def test_append_and_verify(tmp_path):
    p = tmp_path / "audit.jsonl"
    _write(p)
    r = verify(p)
    assert r.ok and r.entries == 3
    assert [e["actor"] for e in read(p)] == ["user0", "user1", "user2"]


def test_reopen_continues_chain(tmp_path):
    p = tmp_path / "audit.jsonl"
    _write(p, 2)
    AuditLog(p).append("login", "alice")
    assert verify(p).entries == 3


def test_detects_edit(tmp_path):
    p = tmp_path / "audit.jsonl"
    _write(p)
    lines = _lines(p)
    e = json.loads(lines[1])
    e["actor"] = "mallory"
    lines[1] = json.dumps(e)
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    r = verify(p)
    assert not r.ok and r.bad_line == 2 and "modified" in r.reason


def test_detects_delete(tmp_path):
    p = tmp_path / "audit.jsonl"
    _write(p)
    lines = _lines(p)
    del lines[0]
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert not verify(p).ok


def test_detects_reorder(tmp_path):
    p = tmp_path / "audit.jsonl"
    _write(p)
    lines = _lines(p)
    lines[0], lines[1] = lines[1], lines[0]
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert verify(p).bad_line == 1


def test_detects_garbage(tmp_path):
    p = tmp_path / "audit.jsonl"
    _write(p)
    with open(p, "a", encoding="utf-8") as fh:
        fh.write("{not json\n")
    assert verify(p).reason == "not valid JSON"


def test_refuses_to_extend_tampered_log(tmp_path):
    p = tmp_path / "audit.jsonl"
    _write(p)
    p.write_text(p.read_text(encoding="utf-8").replace("user1", "userX"), encoding="utf-8")
    with pytest.raises(ValueError):
        AuditLog(p)


def test_requires_action_and_actor(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    with pytest.raises(ValueError):
        log.append("", "a")
