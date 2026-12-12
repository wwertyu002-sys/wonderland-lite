"""Wonderland Permissions Lite: roles and permissions defined in code.

Free and MIT licensed. Need roles stored in a database, per-tenant scopes,
expiring roles or roles synced on deploy? See Wonderland Permissions Core:
https://1173803826934.gumroad.com/
"""

from __future__ import annotations

from typing import Dict, FrozenSet, Iterable, Mapping, Set

__all__ = ["Policy", "PermissionDenied", "PolicyError"]
__version__ = "0.1.0"


class PolicyError(ValueError):
    """The role definition is invalid (unknown role, cycle, bad permission)."""


class PermissionDenied(Exception):
    def __init__(self, permission: str) -> None:
        super().__init__(f"permission denied: {permission}")
        self.permission = permission


def _valid(perm: str) -> bool:
    if perm == "*":
        return True
    parts = perm.split(":")
    if any(not p for p in parts):
        return False
    return all(p != "*" for p in parts[:-1])


def _matches(granted: str, wanted: str) -> bool:
    if granted == "*" or granted == wanted:
        return True
    if granted.endswith(":*"):
        return wanted.startswith(granted[:-1])
    return False


class Policy:
    """Deny-by-default role policy.

    >>> policy = Policy({
    ...     "viewer": {"permissions": ["invoice:read"]},
    ...     "editor": {"permissions": ["invoice:*"], "inherits": ["viewer"]},
    ...     "admin": {"permissions": ["*"]},
    ... })
    >>> policy.can(["editor"], "invoice:delete")
    True
    >>> policy.can(["viewer"], "invoice:delete")
    False
    """

    def __init__(self, roles: Mapping[str, Mapping[str, Iterable[str]]]) -> None:
        self._direct: Dict[str, FrozenSet[str]] = {}
        self._parents: Dict[str, tuple] = {}
        for name, spec in roles.items():
            unknown = set(spec) - {"permissions", "inherits"}
            if unknown:
                raise PolicyError(f"role {name!r}: unknown keys {sorted(unknown)}")
            perms = frozenset(spec.get("permissions", ()))
            for p in perms:
                if not _valid(p):
                    raise PolicyError(f"role {name!r}: invalid permission {p!r}")
            self._direct[name] = perms
            self._parents[name] = tuple(spec.get("inherits", ()))
        for name, parents in self._parents.items():
            for parent in parents:
                if parent not in self._direct:
                    raise PolicyError(f"role {name!r} inherits unknown role {parent!r}")
        self._effective: Dict[str, FrozenSet[str]] = {}
        for name in self._direct:
            self._effective[name] = self._resolve(name, ())

    def _resolve(self, name: str, path: tuple) -> FrozenSet[str]:
        if name in path:
            raise PolicyError("role inheritance cycle: " + " -> ".join(path + (name,)))
        if name in self._effective:
            return self._effective[name]
        perms: Set[str] = set(self._direct[name])
        for parent in self._parents[name]:
            perms |= self._resolve(parent, path + (name,))
        return frozenset(perms)

    @property
    def roles(self) -> FrozenSet[str]:
        return frozenset(self._direct)

    def permissions_of(self, roles: Iterable[str]) -> FrozenSet[str]:
        """All permissions granted by ``roles``, including inherited ones.

        Unknown role names grant nothing.
        """
        out: Set[str] = set()
        for r in roles:
            out |= self._effective.get(r, frozenset())
        return frozenset(out)

    def can(self, roles: Iterable[str], permission: str) -> bool:
        if permission == "*" or not _valid(permission) or permission.endswith(":*"):
            raise ValueError(f"check a concrete permission, not {permission!r}")
        return any(_matches(g, permission) for g in self.permissions_of(roles))

    def require(self, roles: Iterable[str], permission: str) -> None:
        """Raise :class:`PermissionDenied` unless ``roles`` grant ``permission``."""
        if not self.can(roles, permission):
            raise PermissionDenied(permission)
