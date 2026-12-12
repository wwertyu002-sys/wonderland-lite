# Wonderland Auth Lite

Safe password hashing (scrypt) and random tokens using only the Python standard library. Free and MIT licensed.

> 🇹🇭 แฮชรหัสผ่านอย่างปลอดภัยด้วย scrypt ฟรี ใช้แค่ไลบรารีมาตรฐานของ Python

```bash
pip install wonderland-auth-lite
```

## Quickstart

```python
from wonderland_auth_lite import hash_password, verify_password, needs_rehash

stored = hash_password("correct horse battery staple")   # save this string
verify_password("correct horse battery staple", stored)  # True
verify_password("wrong", stored)                         # False

if needs_rehash(stored):            # settings changed since it was stored
    stored = hash_password(password)
```

## Features

- scrypt (memory-hard) with a random 16-byte salt per password
- Self-describing hash string, constant-time verification
- `needs_rehash()` for upgrading old hashes, `new_token()` for reset links
- Standard library only, Python 3.9+

## Lite vs Wonderland Auth Core

Lite is a complete, free library for the common case. When your app grows,
**Wonderland Auth Core** adds the parts below. It's a paid, one-time purchase that
includes full source code, docs and tests.

| | Lite (free) | Wonderland Auth Core |
|---|---|---|
| Password hashing | scrypt | Argon2id (OWASP's first choice) |
| User accounts | - | Create, look up and disable accounts |
| Sessions | - | Create, validate, expire and revoke sessions |
| Token storage | - | Session tokens stored only as digests |
| Storage | - | SQLite, ready to use |

👉 [Get Wonderland Auth Core](https://1173803826934.gumroad.com/l/qniypjs) · [All Wonderland tools](https://1173803826934.gumroad.com/)

## Run the tests

```bash
pip install pytest
pytest
```

## License

MIT. See [LICENSE](LICENSE). Made by Wonderland Developer Tools, Thailand.
Questions: wonderlandai.support@gmail.com
