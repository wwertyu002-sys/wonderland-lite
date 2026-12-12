import pytest

from wonderland_auth_lite import InvalidHash, hash_password, needs_rehash, new_token, verify_password

FAST = dict(n=2**10, r=8, p=1)


def test_roundtrip():
    h = hash_password("correct horse", **FAST)
    assert verify_password("correct horse", h)
    assert not verify_password("wrong", h)


def test_default_params():
    h = hash_password("pw")
    assert h.startswith("$wl-scrypt$n=32768,r=8,p=1$")
    assert verify_password("pw", h)


def test_unique_salt():
    assert hash_password("same", **FAST) != hash_password("same", **FAST)


def test_unicode():
    h = hash_password("รหัสผ่าน🔑", **FAST)
    assert verify_password("รหัสผ่าน🔑", h)


def test_empty_password():
    with pytest.raises(ValueError):
        hash_password("")
    assert not verify_password("", hash_password("x", **FAST))


def test_too_long():
    with pytest.raises(ValueError):
        hash_password("a" * 5000, **FAST)
    assert not verify_password("a" * 5000, hash_password("x", **FAST))


@pytest.mark.parametrize("bad", ["", "plain", "$2b$12$abc", "$wl-scrypt$n=3,r=8,p=1$AAAA$AAAA", "$wl-scrypt$junk"])
def test_invalid_hash(bad):
    with pytest.raises(InvalidHash):
        verify_password("x", bad)


def test_needs_rehash():
    h = hash_password("pw", **FAST)
    assert needs_rehash(h)
    assert not needs_rehash(h, **FAST)


def test_bad_n():
    with pytest.raises(ValueError):
        hash_password("pw", n=1000)


def test_token():
    t = new_token()
    assert len(t) >= 40 and t != new_token()
    with pytest.raises(ValueError):
        new_token(8)
