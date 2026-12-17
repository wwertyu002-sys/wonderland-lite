# Wonderland ColdMail Lite

Dependency-free guardrails that keep cold email legal and out of the spam folder. Free and MIT licensed.

> 🇹🇭 ไลบรารีฟรีสำหรับคนส่ง cold email ด้วย Python: ตรวจ SPF/DKIM/DMARC ของโดเมน, ใส่ลิงก์เลิกรับแบบคลิกเดียวที่ Gmail/Yahoo บังคับ, ใส่ท้ายอีเมลตามกฎหมาย (CAN-SPAM, GDPR, PDPA) และเก็บรายชื่อห้ามส่ง

```bash
pip install wonderland-coldmail-lite
```

## Check your sending domain

```bash
python -m wonderland_coldmail_lite yourdomain.com google
```

```python
from wonderland_coldmail_lite import check_domain

report = check_domain("yourdomain.com", dkim_selectors=["google"])
print(report)        # lists errors (fix before sending) and warnings
assert report.ok
```

## Build a compliant email

```python
import smtplib
from wonderland_coldmail_lite import SuppressionList, Suppressed, prepare_message

suppressed = SuppressionList("suppression.sqlite3")
suppressed.add("@competitor.com", "do not contact")     # whole domain

for lead in suppressed.filter(["jane@client.com", "Bob <bob@shop.co>"]):
    msg = prepare_message(
        sender="me@yourdomain.com", sender_name="Your Company",
        to=lead, subject="Quick question about your checkout",
        body="Hi,\n\nI noticed ...",
        unsubscribe_url=f"https://yourdomain.com/unsubscribe?e={lead}",  # must accept a one-click POST
        postal_address="123 Sukhumvit Rd, Bangkok 10110",
        source="your company website",
        suppression=suppressed,
    )
    with smtplib.SMTP_SSL("smtp.gmail.com") as smtp:
        smtp.login("me@yourdomain.com", "app-password")
        smtp.send_message(msg)

# when someone unsubscribes, bounces or complains:
suppressed.add("jane@client.com", "unsubscribed")
```

Every message gets `List-Unsubscribe` + `List-Unsubscribe-Post: List-Unsubscribe=One-Click`
(RFC 8058), a footer with your identity, postal address, data source and opt-out link
(English or Thai with `lang="th"`), and is refused with `Suppressed` if the recipient opted out.

## Features

- SPF (missing, duplicate, `+all`, over 10 lookups), DMARC (missing, `p=none`, no `rua`) and DKIM checks
- Built-in DNS client (UDP with EDNS0, TCP fallback) or pass your own `resolver=`
- SQLite suppression list for addresses and whole domains, `filter()` de-duplicates lead lists
- Zero dependencies, Python 3.9+, typed

This library helps you follow the rules; it is not legal advice. You are still responsible
for having a lawful basis to email each person (GDPR, PDPA) and for honouring opt-outs.

## Lite vs Wonderland ColdMail Pro

| | Lite (free) | Wonderland ColdMail Pro |
|---|---|---|
| Domain checks, unsubscribe headers, footer | ✓ | ✓ |
| Suppression list | ✓ | ✓ |
| Throttled sending across many mailboxes | - | Per-mailbox daily caps and random gaps |
| Follow-up sequences | - | Stops automatically on reply |
| Reply and bounce detection | - | IMAP / Gmail API |
| AI-personalised emails | - | Claude, using your own API key |
| Per-country legal modes | - | US, UK, EU, Thailand |

👉 [All Wonderland tools](https://1173803826934.gumroad.com/)

## Run the tests

```bash
pip install pytest
pytest
```

## License

MIT. See [LICENSE](LICENSE). Made by Wonderland Developer Tools, Thailand.
Questions: wonderlandai.support@gmail.com
