# Wonderland Permissions Lite

Deny-by-default roles and permissions (RBAC) defined in code, with wildcards and inheritance. Free and MIT licensed.

> 🇹🇭 ระบบบทบาทและสิทธิ์ (RBAC) ฟรี เขียนไว้ในโค้ด รองรับ wildcard และการสืบทอดบทบาท

```bash
pip install wonderland-permissions-lite
```

## Quickstart

```python
from wonderland_permissions_lite import Policy, PermissionDenied

policy = Policy({
    "viewer": {"permissions": ["invoice:read"]},
    "editor": {"permissions": ["invoice:*"], "inherits": ["viewer"]},
    "admin":  {"permissions": ["*"]},
})

policy.can(["editor"], "invoice:delete")   # True
policy.can(["viewer"], "invoice:delete")   # False
policy.require(user.roles, "invoice:read") # raises PermissionDenied if not allowed
```

## Features

- Permissions like `invoice:read`, wildcards `invoice:*` and `*`
- Role inheritance with cycle detection at startup
- Deny by default: unknown roles grant nothing
- Pure Python, zero dependencies, Python 3.9+

## Lite vs Wonderland Permissions Core

Lite is a complete, free library for the common case. When your app grows,
**Wonderland Permissions Core** adds the parts below. It's a paid, one-time purchase that
includes full source code, docs and tests.

| | Lite (free) | Wonderland Permissions Core |
|---|---|---|
| Where roles live | In your code | SQLite, next to your tables, with `sync()` on deploy |
| Assigning roles to users | You store them | Built-in user-role assignment |
| Multi-tenant scopes | - | Admin of `tenant:42` only, or everywhere |
| Expiring access | - | Roles that expire for contractors and trials |
| No-database mode | Yes | Yes (`StaticPolicy`) |

👉 [Get Wonderland Permissions Core](https://1173803826934.gumroad.com/l/aozrmy) · [All Wonderland tools](https://1173803826934.gumroad.com/)

## Run the tests

```bash
pip install pytest
pytest
```

## License

MIT. See [LICENSE](LICENSE). Made by Wonderland Developer Tools, Thailand.
Questions: wonderlandai.support@gmail.com
