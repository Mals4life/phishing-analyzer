# phishing-analyzer

A command-line tool to **triage suspicious emails**. Give it a raw `.eml` file and it tells you, in seconds, whether the email shows the typical signs of phishing and why.

Phishing is still the most common way into an organisation. Analysts in a SOC or a cybercrime unit review reported emails every day, and most of that first review is the same checklist: who really sent it, did it pass authentication, where do the links go, what is attached. This tool automates that checklist.

## What it checks

| Area | Checks |
|------|--------|
| **Sender identity** | From vs. Reply-To vs. Return-Path domains; display name pretending to be another address |
| **Authentication** | SPF, DKIM and DMARC results from `Authentication-Results` |
| **Delivery path** | `Received` hops in chronological order, with the IP of each relay |
| **Links** | Visible text vs. real destination, links to raw IP addresses, URL shorteners |
| **Attachments** | Name, type, size, **SHA256** (ready for VirusTotal), dangerous extensions, double extensions (`invoice.pdf.exe`) |
| **Language** | Urgency and pressure words (`urgent`, `suspended`, `verify`...) |

Each red flag has a severity (high / medium / low). They add up to a **risk score (0-100)** and a verdict:
`LIKELY PHISHING` (≥ 60), `SUSPICIOUS` (≥ 25) or `NO STRONG INDICATORS`.

## Usage

```bash
python3 phishing_analyzer.py samples/suspicious.eml
python3 phishing_analyzer.py samples/suspicious.eml --format json
```

> To get a `.eml` file: in Gmail use *Show original → Download original*; in Outlook, *Save as*; in Thunderbird, *Save as → File*.

### Example

Input: [`samples/suspicious.eml`](samples/suspicious.eml), a fictional bank phishing email.

```
============================================================
 VERDICT: LIKELY PHISHING  (risk score 100/100)
============================================================
Subject:     URGENT: Unusual activity - your account will be suspended
From:        security@northwind-bank.example <alerts@northwlnd-bank.example>
Reply-To:    recovery.team@freemail.example
Return-Path: bounce-7731@bulkmailer.example

Authentication: SPF=fail  DKIM=none  DMARC=fail

Delivery path (oldest first):
  1. from smtp-out.bulkmailer.example [198.51.100.77] -> by mx.victim-company.example
  2. from mx.victim-company.example [192.0.2.10] -> by mail.victim-company.example

Findings (12):
  [HIGH  ] Reply-To domain (freemail.example) differs from From domain (northwlnd-bank.example)
  [HIGH  ] Display name shows a different address (security@northwind-bank.example)
  [HIGH  ] SPF fail
  [HIGH  ] DMARC fail
  [HIGH  ] Link points to a raw IP address: http://198.51.100.77/northwind/login.php
  [HIGH  ] Link text shows www.northwind-bank.example but really goes to 198.51.100.77
  [HIGH  ] Dangerous attachment type: Statement_Dec2026.pdf.exe
  [HIGH  ] Double extension (disguised file): Statement_Dec2026.pdf.exe
  [MEDIUM] Return-Path domain (bulkmailer.example) differs from From domain (northwlnd-bank.example)
  [MEDIUM] Link uses a URL shortener: https://bit.ly/3xAmpLe
  [MEDIUM] Urgency / pressure language: immediately, password, suspended, ...
  [LOW   ] DKIM none
```

Notice the sender domain: **northw*l*nd**-bank, not northw*i*nd-bank. A classic lookalike domain.

`samples/legitimate.eml` is a clean newsletter used to check that the tool does not raise false alarms.

> All sample data is fictional: `.example` domains and IP ranges reserved for documentation. The "attachment" is a harmless text string.

## Running the tests

```bash
python3 -m unittest discover -s tests -v
```

## Limitations

- The score is a **triage aid, not a final verdict**. A real investigation still needs a human looking at the context.
- `base_domain()` is a simple approximation (last two labels). Domains like `example.co.uk` would need the Public Suffix List.
- It analyses the email offline: it never opens links or attachments.

## Roadmap

- [ ] Detect lookalike domains (`northwlnd` vs `northwind`) with string distance
- [ ] Check attachment hashes and URLs against VirusTotal
- [ ] Parse `.msg` files (Outlook)
- [ ] HTML report export

## License

MIT
