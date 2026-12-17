"""Wonderland ColdMail Lite: guardrails that keep cold email legal and out of spam.

Free, MIT licensed and dependency-free (standard library only):

- ``check_domain()`` looks up SPF, DMARC and DKIM records for a sending domain
  and lists what is missing or risky.
- ``unsubscribe_headers()`` builds RFC 8058 one-click ``List-Unsubscribe``
  headers, which Gmail and Yahoo require from bulk senders.
- ``compliance_footer()`` adds the sender identity, postal address and opt-out
  line that CAN-SPAM, UK PECR, GDPR and Thai PDPA expect.
- ``SuppressionList`` is a SQLite list of addresses and domains you must never
  email again, checked before every send.
- ``prepare_message()`` puts it all together into an ``EmailMessage``.

Need throttled sending across many mailboxes, follow-up sequences, reply
detection and AI-written personalised emails? See Wonderland ColdMail Pro:
https://1173803826934.gumroad.com/
"""

from __future__ import annotations

import random
import socket
import sqlite3
import struct
import threading
import time
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.utils import formataddr, make_msgid, parseaddr
from typing import Callable, Iterable, List, Optional, Sequence
from urllib.parse import urlparse

__all__ = [
    "DomainReport",
    "check_domain",
    "lookup_txt",
    "unsubscribe_headers",
    "compliance_footer",
    "normalize_email",
    "SuppressionList",
    "Suppressed",
    "prepare_message",
]
__version__ = "0.1.0"

Resolver = Callable[[str], List[str]]

DEFAULT_DKIM_SELECTORS = ("google", "default", "selector1", "selector2", "k1", "s1", "s2", "mail", "dkim")


# --------------------------------------------------------------------------- DNS


def _encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("idna")
        if not 0 < len(raw) < 64:
            raise ValueError(f"invalid DNS label in {name!r}")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def _skip_name(data: bytes, pos: int) -> int:
    while True:
        length = data[pos]
        if length == 0:
            return pos + 1
        if length & 0xC0 == 0xC0:  # compression pointer
            return pos + 2
        pos += 1 + length


def lookup_txt(name: str, server: str = "1.1.1.1", timeout: float = 3.0) -> List[str]:
    """Return the TXT records for ``name`` using a plain UDP DNS query.

    Returns an empty list when the name has no TXT records (or does not exist).
    Raises ``OSError`` when the DNS server cannot be reached.
    """
    qid = random.randint(0, 0xFFFF)
    # EDNS0 OPT record asks for up to 4096-byte UDP answers; big TXT sets need it.
    edns = b"\x00" + struct.pack(">HHIH", 41, 4096, 0, 0)
    query = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 1) + _encode_name(name) + struct.pack(">HH", 16, 1) + edns
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(query, (server, 53))
        data, _ = sock.recvfrom(65535)
    if len(data) >= 4 and struct.unpack(">H", data[2:4])[0] & 0x0200:  # truncated: retry over TCP
        with socket.create_connection((server, 53), timeout=timeout) as tcp:
            tcp.sendall(struct.pack(">H", len(query)) + query)
            buf = b""
            while len(buf) < 2 or len(buf) < 2 + struct.unpack(">H", buf[:2])[0]:
                chunk = tcp.recv(65535)
                if not chunk:
                    raise OSError("DNS TCP connection closed early")
                buf += chunk
        data = buf[2 : 2 + struct.unpack(">H", buf[:2])[0]]
    rid, flags, qd, an, _, _ = struct.unpack(">HHHHHH", data[:12])
    if rid != qid:
        raise OSError("DNS response id mismatch")
    if flags & 0x000F not in (0, 3):  # NOERROR or NXDOMAIN
        raise OSError(f"DNS error code {flags & 0x000F} for {name}")
    pos = 12
    for _ in range(qd):
        pos = _skip_name(data, pos) + 4
    records: List[str] = []
    for _ in range(an):
        pos = _skip_name(data, pos)
        rtype, _, _, rdlen = struct.unpack(">HHIH", data[pos : pos + 10])
        pos += 10
        if rtype == 16:
            rdata, chunks, i = data[pos : pos + rdlen], [], 0
            while i < len(rdata):
                n = rdata[i]
                chunks.append(rdata[i + 1 : i + 1 + n].decode("utf-8", "replace"))
                i += 1 + n
            records.append("".join(chunks))
        pos += rdlen
    return records


@dataclass
class DomainReport:
    """What ``check_domain()`` found for one sending domain."""

    domain: str
    spf: Optional[str] = None
    dmarc: Optional[str] = None
    dmarc_policy: Optional[str] = None
    dkim_selectors: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)  # will hurt delivery: fix before sending
    warnings: List[str] = field(default_factory=list)  # worth fixing

    @property
    def ok(self) -> bool:
        return not self.errors

    def __str__(self) -> str:
        lines = [f"{self.domain}: {'OK' if self.ok else 'NOT READY'}"]
        lines += [f"  ERROR   {e}" for e in self.errors]
        lines += [f"  WARNING {w}" for w in self.warnings]
        return "\n".join(lines)


def check_domain(
    domain: str,
    dkim_selectors: Sequence[str] = DEFAULT_DKIM_SELECTORS,
    resolver: Optional[Resolver] = None,
) -> DomainReport:
    """Check SPF, DMARC and DKIM for ``domain``.

    DKIM keys live under ``<selector>._domainkey.<domain>`` and selectors can't be
    listed, so pass your provider's selector (Google Workspace uses ``google``,
    Microsoft 365 uses ``selector1``/``selector2``) if it isn't in the defaults.
    """
    resolve = resolver or lookup_txt
    domain = domain.strip().lower().rstrip(".")
    report = DomainReport(domain)

    spf = [r for r in resolve(domain) if r.lower().startswith("v=spf1")]
    if not spf:
        report.errors.append("No SPF record. Add a TXT record starting with v=spf1 that lists your mail provider.")
    elif len(spf) > 1:
        report.spf = spf[0]
        report.errors.append("More than one SPF record. Merge them into one; receivers treat several as an error.")
    else:
        report.spf = spf[0]
        terms = report.spf.lower().split()
        if "+all" in terms or "all" in terms:
            report.errors.append("SPF ends in +all, which lets anyone send as you. Use ~all or -all.")
        elif "?all" in terms:
            report.warnings.append("SPF ends in ?all (neutral). ~all or -all protects your domain better.")
        lookups = sum(t.lstrip("+-~?").split(":")[0].split("=")[0] in ("include", "a", "mx", "ptr", "exists", "redirect") for t in terms)
        if lookups > 10:
            report.errors.append(f"SPF needs {lookups} DNS lookups; the limit is 10, so SPF will fail.")

    dmarc = [r for r in resolve(f"_dmarc.{domain}") if r.lower().startswith("v=dmarc1")]
    if not dmarc:
        report.errors.append("No DMARC record. Add TXT _dmarc." + domain + ' with at least "v=DMARC1; p=none".')
    else:
        report.dmarc = dmarc[0]
        tags = dict(
            (k.strip().lower(), v.strip().lower())
            for k, _, v in (part.partition("=") for part in report.dmarc.split(";"))
            if k.strip()
        )
        report.dmarc_policy = tags.get("p")
        if report.dmarc_policy == "none":
            report.warnings.append("DMARC policy is p=none. Move to quarantine or reject once reports look clean.")
        if "rua" not in tags:
            report.warnings.append("DMARC has no rua= address, so you get no reports about failures.")

    for sel in dkim_selectors:
        try:
            recs = resolve(f"{sel}._domainkey.{domain}")
        except OSError:
            continue
        if any("p=" in r.replace(" ", "") for r in recs):
            report.dkim_selectors.append(sel)
    if not report.dkim_selectors:
        report.errors.append(
            "No DKIM key found for selectors " + ", ".join(dkim_selectors) + ". Turn on DKIM at your mail provider "
            "or pass your selector with dkim_selectors=."
        )
    return report


# ------------------------------------------------------------- headers and footer


def unsubscribe_headers(url: str, mailto: Optional[str] = None) -> dict:
    """Return RFC 8058 one-click unsubscribe headers.

    ``url`` must be HTTPS and must unsubscribe the recipient on a POST with no
    login or confirmation page. ``mailto`` is an optional fallback address.
    """
    if urlparse(url).scheme != "https":
        raise ValueError("one-click unsubscribe URL must use https")
    parts = [f"<{url}>"]
    if mailto:
        parts.append(f"<mailto:{mailto}?subject=unsubscribe>")
    return {"List-Unsubscribe": ", ".join(parts), "List-Unsubscribe-Post": "List-Unsubscribe=One-Click"}


def compliance_footer(
    sender_name: str,
    postal_address: str,
    unsubscribe_url: str,
    source: Optional[str] = None,
    lang: str = "en",
) -> str:
    """Plain-text footer with identity, postal address, opt-out and data source."""
    if not postal_address.strip():
        raise ValueError("a real postal address is required (CAN-SPAM)")
    if lang == "th":
        lines = [f"ส่งโดย {sender_name}, {postal_address}"]
        if source:
            lines.append(f"เราได้อีเมลของคุณจาก {source}")
        lines.append(f"ไม่ต้องการรับอีเมลจากเราอีก: {unsubscribe_url}")
    else:
        lines = [f"Sent by {sender_name}, {postal_address}"]
        if source:
            lines.append(f"We found your address on {source}.")
        lines.append(f"Don't want emails like this? Unsubscribe: {unsubscribe_url}")
    return "\n-- \n" + "\n".join(lines) + "\n"


# --------------------------------------------------------------- suppression list


def normalize_email(address: str) -> str:
    """Lower-case and strip an address; accepts ``"Name <a@b.com>"`` too."""
    addr = parseaddr(address)[1] or address
    addr = addr.strip().lower()
    if addr.count("@") != 1 or not all(addr.split("@")):
        raise ValueError(f"not an email address: {address!r}")
    return addr


class Suppressed(Exception):
    """Raised by ``prepare_message()`` when the recipient is on the suppression list."""

    def __init__(self, address: str, reason: str) -> None:
        super().__init__(f"{address} is suppressed ({reason})")
        self.address = address
        self.reason = reason


class SuppressionList:
    """SQLite-backed list of addresses (``a@b.com``) and domains (``@b.com``) never to email.

    Add every unsubscribe, hard bounce, spam complaint and "please remove me"
    reply. Thread-safe within one process; the file can be shared by scripts.
    """

    def __init__(self, path: str = "suppression.sqlite3") -> None:
        self.path = path
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS suppressed (entry TEXT PRIMARY KEY, reason TEXT NOT NULL, added_at REAL NOT NULL)"
        )
        self._db.commit()

    @staticmethod
    def _entry(value: str) -> str:
        value = value.strip().lower()
        if value.startswith("@"):
            if "." not in value[1:] or "@" in value[1:]:
                raise ValueError(f"not a domain: {value!r}")
            return value
        return normalize_email(value)

    def add(self, address_or_domain: str, reason: str = "unsubscribed") -> None:
        entry = self._entry(address_or_domain)
        with self._lock:
            self._db.execute(
                "INSERT INTO suppressed VALUES (?, ?, ?) ON CONFLICT(entry) DO UPDATE SET reason=excluded.reason",
                (entry, reason, time.time()),
            )
            self._db.commit()

    def remove(self, address_or_domain: str) -> bool:
        with self._lock:
            cur = self._db.execute("DELETE FROM suppressed WHERE entry = ?", (self._entry(address_or_domain),))
            self._db.commit()
            return cur.rowcount > 0

    def reason(self, address: str) -> Optional[str]:
        """Why ``address`` is suppressed, or ``None`` if it may be emailed."""
        addr = normalize_email(address)
        with self._lock:
            row = self._db.execute(
                "SELECT reason FROM suppressed WHERE entry IN (?, ?) ORDER BY entry LIKE '@%' LIMIT 1",
                (addr, "@" + addr.split("@")[1]),
            ).fetchone()
        return row[0] if row else None

    def __contains__(self, address: str) -> bool:
        return self.reason(address) is not None

    def filter(self, addresses: Iterable[str]) -> List[str]:
        """Return the addresses that may be emailed, normalised and de-duplicated, in order."""
        seen, out = set(), []
        for a in addresses:
            addr = normalize_email(a)
            if addr not in seen and addr not in self:
                seen.add(addr)
                out.append(addr)
        return out

    def __len__(self) -> int:
        with self._lock:
            return self._db.execute("SELECT COUNT(*) FROM suppressed").fetchone()[0]

    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> "SuppressionList":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


# ------------------------------------------------------------------------ message


def prepare_message(
    *,
    sender: str,
    sender_name: str,
    to: str,
    subject: str,
    body: str,
    unsubscribe_url: str,
    postal_address: str,
    suppression: Optional[SuppressionList] = None,
    source: Optional[str] = None,
    unsubscribe_mailto: Optional[str] = None,
    lang: str = "en",
) -> EmailMessage:
    """Build a plain-text cold email with every required guardrail.

    Raises ``Suppressed`` if ``to`` is on ``suppression``, and ``ValueError`` for
    an empty subject, a non-HTTPS unsubscribe URL or a missing postal address.
    Send the result with ``smtplib.SMTP.send_message()``.
    """
    rcpt = normalize_email(to)
    if suppression is not None:
        why = suppression.reason(rcpt)
        if why is not None:
            raise Suppressed(rcpt, why)
    if not subject.strip():
        raise ValueError("subject must not be empty")
    msg = EmailMessage()
    msg["From"] = formataddr((sender_name, normalize_email(sender)))
    msg["To"] = to
    msg["Subject"] = subject
    msg["Message-ID"] = make_msgid(domain=normalize_email(sender).split("@")[1])
    for k, v in unsubscribe_headers(unsubscribe_url, unsubscribe_mailto).items():
        msg[k] = v
    msg.set_content(body.rstrip() + "\n" + compliance_footer(sender_name, postal_address, unsubscribe_url, source, lang))
    return msg


def _main(argv: Optional[Sequence[str]] = None) -> int:
    import sys

    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        print("usage: python -m wonderland_coldmail_lite <domain> [dkim-selector ...]")
        return 2
    sels = args[1:] or DEFAULT_DKIM_SELECTORS
    report = check_domain(args[0], dkim_selectors=sels)
    print(report)
    return 0 if report.ok else 1

