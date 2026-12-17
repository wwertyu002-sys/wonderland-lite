import struct

import pytest

import wonderland_coldmail_lite as cm
from wonderland_coldmail_lite import (
    SuppressionList,
    Suppressed,
    check_domain,
    compliance_footer,
    normalize_email,
    prepare_message,
    unsubscribe_headers,
)

GOOD = {
    "example.com": ["v=spf1 include:_spf.google.com ~all", "google-site-verification=x"],
    "_dmarc.example.com": ["v=DMARC1; p=quarantine; rua=mailto:d@example.com"],
    "google._domainkey.example.com": ["v=DKIM1; k=rsa; p=MIIBIjAN"],
}


def fake(records):
    return lambda name: records.get(name, [])


def test_good_domain_is_ok():
    r = check_domain("Example.com.", resolver=fake(GOOD))
    assert r.ok, str(r)
    assert r.dkim_selectors == ["google"]
    assert r.dmarc_policy == "quarantine"
    assert not r.warnings


def test_missing_everything():
    r = check_domain("nothing.test", resolver=fake({}))
    assert not r.ok
    assert len(r.errors) == 3
    assert "NOT READY" in str(r)


def test_spf_plus_all_and_duplicates():
    recs = dict(GOOD, **{"example.com": ["v=spf1 +all"]})
    assert any("+all" in e for e in check_domain("example.com", resolver=fake(recs)).errors)
    recs = dict(GOOD, **{"example.com": ["v=spf1 -all", "v=spf1 ~all"]})
    assert any("More than one" in e for e in check_domain("example.com", resolver=fake(recs)).errors)


def test_spf_lookup_limit():
    spf = "v=spf1 " + " ".join(f"include:s{i}.test" for i in range(11)) + " ~all"
    recs = dict(GOOD, **{"example.com": [spf]})
    assert any("limit is 10" in e for e in check_domain("example.com", resolver=fake(recs)).errors)


def test_dmarc_none_warns():
    recs = dict(GOOD, **{"_dmarc.example.com": ["v=DMARC1; p=none"]})
    r = check_domain("example.com", resolver=fake(recs))
    assert r.ok
    assert len(r.warnings) == 2  # p=none and no rua


def test_custom_dkim_selector():
    recs = dict(GOOD)
    recs.pop("google._domainkey.example.com")
    recs["zoho._domainkey.example.com"] = ["v=DKIM1; p=ABC"]
    assert not check_domain("example.com", resolver=fake(recs)).ok
    assert check_domain("example.com", dkim_selectors=["zoho"], resolver=fake(recs)).ok


def test_lookup_txt_parses_response(monkeypatch):
    class FakeSock:
        def __init__(self, *a):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass

        def settimeout(self, t):
            pass

        def sendto(self, q, addr):
            self.q = q

        def recvfrom(self, n):
            qid = struct.unpack(">H", self.q[:2])[0]
            header = struct.pack(">HHHHHH", qid, 0x8180, 1, 1, 0, 0)
            question = self.q[12:-11]  # drop the EDNS0 OPT record
            txt = b"v=spf1 -all"
            rdata = bytes([len(txt)]) + txt
            answer = b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 300, len(rdata)) + rdata
            return header + question + answer, ("1.1.1.1", 53)

    monkeypatch.setattr(cm.socket, "socket", FakeSock)
    assert cm.lookup_txt("example.com") == ["v=spf1 -all"]


def test_lookup_txt_falls_back_to_tcp_when_truncated(monkeypatch):
    full = {}

    class UDP:
        def __init__(self, *a):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass

        def settimeout(self, t):
            pass

        def sendto(self, q, addr):
            full["q"] = q

        def recvfrom(self, n):
            qid = struct.unpack(">H", full["q"][:2])[0]
            return struct.pack(">HHHHHH", qid, 0x8380, 1, 0, 0, 0), None  # TC bit set

    class TCP:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass

        def sendall(self, b):
            q = b[2:]
            qid = struct.unpack(">H", q[:2])[0]
            txt = b"v=spf1 include:big.test ~all"
            rdata = bytes([len(txt)]) + txt
            msg = (struct.pack(">HHHHHH", qid, 0x8180, 1, 1, 0, 0) + q[12:-11]
                   + b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 300, len(rdata)) + rdata)
            self.chunks = [struct.pack(">H", len(msg)) + msg[:5], msg[5:]]

        def recv(self, n):
            return self.chunks.pop(0)

    monkeypatch.setattr(cm.socket, "socket", UDP)
    monkeypatch.setattr(cm.socket, "create_connection", lambda *a, **k: TCP())
    assert cm.lookup_txt("example.com") == ["v=spf1 include:big.test ~all"]


def test_unsubscribe_headers():
    h = unsubscribe_headers("https://x.test/u/abc", mailto="unsub@x.test")
    assert h["List-Unsubscribe"] == "<https://x.test/u/abc>, <mailto:unsub@x.test?subject=unsubscribe>"
    assert h["List-Unsubscribe-Post"] == "List-Unsubscribe=One-Click"
    with pytest.raises(ValueError):
        unsubscribe_headers("http://x.test/u")


def test_footer_requires_address_and_supports_thai():
    with pytest.raises(ValueError):
        compliance_footer("Acme", " ", "https://x.test/u")
    th = compliance_footer("Acme", "Bangkok 10110", "https://x.test/u", source="เว็บไซต์บริษัท", lang="th")
    assert "ไม่ต้องการรับอีเมล" in th and "เว็บไซต์บริษัท" in th


def test_normalize_email():
    assert normalize_email(" Jane <Jane@Example.COM> ") == "jane@example.com"
    with pytest.raises(ValueError):
        normalize_email("nope")


def test_suppression_list(tmp_path):
    path = str(tmp_path / "s.sqlite3")
    with SuppressionList(path) as s:
        s.add("Bob@Example.com", "bounced")
        s.add("@competitor.test", "do not contact")
        assert "bob@example.com" in s
        assert s.reason("anyone@competitor.test") == "do not contact"
        assert s.filter(["a@ok.test", "A@ok.test", "bob@example.com", "x@competitor.test"]) == ["a@ok.test"]
        assert len(s) == 2
    with SuppressionList(path) as s:  # persisted
        assert s.remove("bob@example.com")
        assert "bob@example.com" not in s
        with pytest.raises(ValueError):
            s.add("@nodot")


def test_prepare_message(tmp_path):
    kw = dict(
        sender="me@example.com",
        sender_name="Wonderland",
        subject="Quick question",
        body="Hi Jane,\n\nSaw your Flask app.",
        unsubscribe_url="https://example.com/u/1",
        postal_address="1 Road, Bangkok 10110",
    )
    msg = prepare_message(to="Jane <jane@client.test>", **kw)
    assert msg["List-Unsubscribe-Post"] == "List-Unsubscribe=One-Click"
    assert msg["Message-ID"].endswith("@example.com>")
    text = msg.get_content()
    assert "Saw your Flask app." in text and "1 Road, Bangkok" in text
    with SuppressionList(str(tmp_path / "s.sqlite3")) as s:
        s.add("jane@client.test")
        with pytest.raises(Suppressed):
            prepare_message(to="jane@client.test", suppression=s, **kw)
    with pytest.raises(ValueError):
        prepare_message(to="j@c.test", **dict(kw, subject=" "))


def test_cli(capsys):
    assert cm._main([]) == 2
