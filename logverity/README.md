# Wonderland LogVerity Lite

Append-only, hash-chained audit log in a JSON-lines file that detects edits, deletions and reordering. Free and MIT licensed.

> 🇹🇭 บันทึกการใช้งาน (audit log) ฟรี ที่ตรวจจับได้ถ้ามีคนแก้ ลบ หรือสลับลำดับบันทึก

```bash
pip install wonderland-logverity-lite
```

## Quickstart

```python
from wonderland_logverity_lite import AuditLog, verify

log = AuditLog("audit.jsonl")
log.append("invoice.update", actor="alice", invoice=42, field="amount")

result = verify("audit.jsonl")
if not result:
    print(f"Tampering at line {result.bad_line}: {result.reason}")
```

## Features

- Each entry stores the SHA-256 of the one before it
- `verify()` finds the first edited, deleted or reordered line
- Refuses to append to a log that already fails verification
- Standard library only, Python 3.9+

## Lite vs Wonderland LogVerity

Lite is a complete, free library for the common case. When your app grows,
**Wonderland LogVerity** adds the parts below. It's a paid, one-time purchase that
includes full source code, docs and tests.

| | Lite (free) | Wonderland LogVerity |
|---|---|---|
| Integrity | Plain SHA-256 chain | HMAC-SHA256 chaining: a rewritten log fails without your secret key |
| Cut-off tail | Not detected | Detectable with external checkpoints (head anchors) |
| Storage | JSON-lines file | Append-only SQLite with querying and metadata redaction |
| Tools | Python API | Read-only CLI, JSONL and CSV export |
| Docs | README | Threat model and security guide |

👉 [Get Wonderland LogVerity](https://1173803826934.gumroad.com/) · [All Wonderland tools](https://1173803826934.gumroad.com/)

## Run the tests

```bash
pip install pytest
pytest
```

## License

MIT. See [LICENSE](LICENSE). Made by Wonderland Developer Tools, Thailand.
Questions: wonderlandai.support@gmail.com
