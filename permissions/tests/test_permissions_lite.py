import pytest

from wonderland_permissions_lite import PermissionDenied, Policy, PolicyError

ROLES = {
    "viewer": {"permissions": ["invoice:read", "report:read"]},
    "editor": {"permissions": ["invoice:*"], "inherits": ["viewer"]},
    "admin": {"permissions": ["*"]},
    "nested": {"permissions": ["a:b:*"]},
}


@pytest.fixture
def policy():
    return Policy(ROLES)


def test_direct(policy):
    assert policy.can(["viewer"], "invoice:read")
    assert not policy.can(["viewer"], "invoice:write")


def test_wildcard_and_inherit(policy):
    assert policy.can(["editor"], "invoice:delete")
    assert policy.can(["editor"], "report:read")
    assert not policy.can(["editor"], "report:write")


def test_admin(policy):
    assert policy.can(["admin"], "anything:at:all")


def test_prefix_is_not_a_match(policy):
    assert not policy.can(["editor"], "invoices:read")


def test_nested_wildcard(policy):
    assert policy.can(["nested"], "a:b:c")
    assert not policy.can(["nested"], "a:c")


def test_deny_by_default(policy):
    assert not policy.can([], "invoice:read")
    assert not policy.can(["ghost"], "invoice:read")


def test_multiple_roles(policy):
    assert policy.can(["ghost", "viewer"], "report:read")


def test_require(policy):
    policy.require(["viewer"], "invoice:read")
    with pytest.raises(PermissionDenied):
        policy.require(["viewer"], "invoice:write")


def test_cycle():
    with pytest.raises(PolicyError, match="cycle"):
        Policy({"a": {"inherits": ["b"]}, "b": {"inherits": ["a"]}})


def test_unknown_parent():
    with pytest.raises(PolicyError):
        Policy({"a": {"inherits": ["nope"]}})


@pytest.mark.parametrize("bad", ["", "a:", ":a", "*:read", "a::b"])
def test_invalid_permission(bad):
    with pytest.raises(PolicyError):
        Policy({"a": {"permissions": [bad]}})


def test_check_needs_concrete(policy):
    with pytest.raises(ValueError):
        policy.can(["admin"], "invoice:*")


def test_unknown_key():
    with pytest.raises(PolicyError):
        Policy({"a": {"perms": ["x"]}})


def test_permissions_of(policy):
    assert policy.permissions_of(["editor"]) == {"invoice:*", "invoice:read", "report:read"}
