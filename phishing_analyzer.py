#!/usr/bin/env python3
"""
phishing-analyzer - Triage suspicious emails (.eml files).

Given a raw email, it reports:
  - Sender identity: From, Reply-To, Return-Path and whether they match
  - Authentication results: SPF, DKIM and DMARC
  - Delivery path: the chain of "Received" hops and the IPs involved
  - Links: real destination vs. visible text, IP-based URLs, URL shorteners
  - Attachments: name, type, size, SHA256 and dangerous extensions
  - A risk score built from all the red flags found

Usage:
    python3 phishing_analyzer.py samples/suspicious.eml
    python3 phishing_analyzer.py email.eml --format json
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlparse

DANGEROUS_EXTENSIONS = {
    "exe", "scr", "com", "bat", "cmd", "pif", "js", "jse", "vbs", "vbe",
    "wsf", "hta", "ps1", "msi", "lnk", "iso", "img", "jar", "docm", "xlsm",
    "pptm", "one", "html", "htm",
}
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at",
}
URGENCY_WORDS = [
    "urgent", "immediately", "suspended", "verify", "password", "expire",
    "locked", "unusual activity", "confirm your", "final notice", "invoice",
]
URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
IP_IN_BRACKETS_RE = re.compile(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]")
IP_IN_PARENS_RE = re.compile(r"\((?:[^()]*?)(\d{1,3}(?:\.\d{1,3}){3})\)")


@dataclass
class Finding:
    severity: str  # "high", "medium" or "low"
    message: str


@dataclass
class Report:
    subject: str = ""
    date: str = ""
    from_addr: str = ""
    from_display: str = ""
    reply_to: str = ""
    return_path: str = ""
    to: list[str] = field(default_factory=list)
    auth: dict[str, str] = field(default_factory=dict)
    received_hops: list[dict[str, str]] = field(default_factory=list)
    links: list[dict[str, str]] = field(default_factory=list)
    attachments: list[dict[str, object]] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    score: int = 0
    verdict: str = ""


SEVERITY_POINTS = {"high": 30, "medium": 15, "low": 5}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def domain_of(address: str) -> str:
    """'Name <user@Mail.Example.com>' -> 'mail.example.com'."""
    _, addr = parseaddr(address)
    return addr.rsplit("@", 1)[-1].lower() if "@" in addr else ""


def base_domain(domain: str) -> str:
    """Rough registrable domain: 'mail.a.example.com' -> 'example.com'."""
    parts = domain.lower().strip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain.lower()


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


class LinkParser(HTMLParser):
    """Collects (href, visible text) pairs from HTML bodies."""

    def __init__(self) -> None:
        super().__init__()
        self.links: list[tuple[str, str]] = []
        self._href: str | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._text).strip()))
            self._href = None


# ---------------------------------------------------------------------------
# Analysis steps
# ---------------------------------------------------------------------------
def parse_auth_results(msg: EmailMessage) -> dict[str, str]:
    """Extract spf/dkim/dmarc verdicts from Authentication-Results headers."""
    results = {"spf": "missing", "dkim": "missing", "dmarc": "missing"}
    for header in msg.get_all("Authentication-Results", []):
        for mech in results:
            match = re.search(rf"\b{mech}=(\w+)", str(header), re.IGNORECASE)
            if match:
                results[mech] = match.group(1).lower()
    if results["spf"] == "missing":
        spf = msg.get("Received-SPF")
        if spf:
            results["spf"] = str(spf).split()[0].lower()
    return results


def parse_received(msg: EmailMessage) -> list[dict[str, str]]:
    """Return the delivery hops, oldest first (headers are stacked newest first)."""
    hops = []
    for header in reversed(msg.get_all("Received", [])):
        text = " ".join(str(header).split())
        from_host = re.search(r"\bfrom\s+(\S+)", text, re.IGNORECASE)
        by_host = re.search(r"\bby\s+(\S+)", text, re.IGNORECASE)
        ip_match = IP_IN_BRACKETS_RE.search(text) or IP_IN_PARENS_RE.search(text)
        hops.append({
            "from": from_host.group(1) if from_host else "",
            "by": by_host.group(1) if by_host else "",
            "ip": ip_match.group(1) if ip_match else "",
        })
    return hops


def collect_links(msg: EmailMessage) -> list[dict[str, str]]:
    links: dict[str, dict[str, str]] = {}
    for part in msg.walk():
        if part.get_content_maintype() != "text" or part.get_filename():
            continue
        try:
            body = part.get_content()
        except (LookupError, UnicodeDecodeError):
            continue
        if part.get_content_subtype() == "html":
            parser = LinkParser()
            parser.feed(body)
            for href, text in parser.links:
                links.setdefault(href, {"url": href, "text": text})
        for url in URL_RE.findall(body):
            url = url.rstrip(".,;)")
            links.setdefault(url, {"url": url, "text": ""})
    return list(links.values())


def collect_attachments(msg: EmailMessage) -> list[dict[str, object]]:
    attachments = []
    for part in msg.iter_attachments():
        payload = part.get_payload(decode=True) or b""
        name = part.get_filename() or "(no name)"
        attachments.append({
            "filename": name,
            "content_type": part.get_content_type(),
            "size": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
        })
    return attachments


def evaluate(report: Report, body_text: str) -> None:
    """Turn the collected data into findings and a score."""
    add = report.findings.append
    from_domain = domain_of(report.from_addr)

    # 1. Identity mismatches
    if report.reply_to and base_domain(domain_of(report.reply_to)) != base_domain(from_domain):
        add(Finding("high", f"Reply-To domain ({domain_of(report.reply_to)}) differs from From domain ({from_domain})"))
    if report.return_path and base_domain(domain_of(report.return_path)) != base_domain(from_domain):
        add(Finding("medium", f"Return-Path domain ({domain_of(report.return_path)}) differs from From domain ({from_domain})"))
    display_addr = re.search(r"[\w.+-]+@[\w.-]+\.\w+", report.from_display)
    if display_addr and display_addr.group(0).lower() != parseaddr(report.from_addr)[1].lower():
        add(Finding("high", f"Display name shows a different address ({display_addr.group(0)})"))

    # 2. Authentication
    for mech, result in report.auth.items():
        if result in ("fail", "softfail", "permerror"):
            add(Finding("high", f"{mech.upper()} {result}"))
        elif result in ("none", "missing", "neutral", "temperror"):
            add(Finding("low", f"{mech.upper()} {result}"))

    # 3. Links
    for link in report.links:
        host = (urlparse(link["url"]).hostname or "").lower()
        if is_ip(host):
            add(Finding("high", f"Link points to a raw IP address: {link['url']}"))
        if host in URL_SHORTENERS:
            add(Finding("medium", f"Link uses a URL shortener: {link['url']}"))
        shown = URL_RE.search(link["text"] or "")
        if shown:
            shown_host = (urlparse(shown.group(0)).hostname or "").lower()
            if shown_host and base_domain(shown_host) != base_domain(host):
                add(Finding("high", f"Link text shows {shown_host} but really goes to {host}"))

    # 4. Attachments
    for att in report.attachments:
        name = str(att["filename"]).lower()
        parts = name.split(".")
        ext = parts[-1] if len(parts) > 1 else ""
        if ext in DANGEROUS_EXTENSIONS:
            add(Finding("high", f"Dangerous attachment type: {att['filename']}"))
        if len(parts) > 2 and parts[-2] in {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"}:
            add(Finding("high", f"Double extension (disguised file): {att['filename']}"))

    # 5. Social engineering language
    text = f"{report.subject} {body_text}".lower()
    hits = sorted({w for w in URGENCY_WORDS if w in text})
    if len(hits) >= 2:
        add(Finding("medium", f"Urgency / pressure language: {', '.join(hits)}"))

    report.score = min(100, sum(SEVERITY_POINTS[f.severity] for f in report.findings))
    report.verdict = (
        "LIKELY PHISHING" if report.score >= 60
        else "SUSPICIOUS" if report.score >= 25
        else "NO STRONG INDICATORS"
    )


def analyze(raw: bytes) -> Report:
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    from_header = str(msg.get("From", ""))
    report = Report(
        subject=str(msg.get("Subject", "")),
        date=str(msg.get("Date", "")),
        from_addr=parseaddr(from_header)[1],
        from_display=parseaddr(from_header)[0],
        reply_to=parseaddr(str(msg.get("Reply-To", "")))[1],
        return_path=parseaddr(str(msg.get("Return-Path", "")))[1],
        to=[addr for _, addr in getaddresses(msg.get_all("To", []))],
    )
    report.auth = parse_auth_results(msg)
    report.received_hops = parse_received(msg)
    report.links = collect_links(msg)
    report.attachments = collect_attachments(msg)

    body = msg.get_body(preferencelist=("plain", "html"))
    body_text = body.get_content() if body else ""
    evaluate(report, body_text)
    return report


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------
def to_text(r: Report) -> str:
    out = [
        "=" * 60,
        f" VERDICT: {r.verdict}  (risk score {r.score}/100)",
        "=" * 60,
        f"Subject:     {r.subject}",
        f"Date:        {r.date}",
        f"From:        {r.from_display} <{r.from_addr}>",
        f"Reply-To:    {r.reply_to or '-'}",
        f"Return-Path: {r.return_path or '-'}",
        f"To:          {', '.join(r.to) or '-'}",
        "",
        "Authentication: " + "  ".join(f"{k.upper()}={v}" for k, v in r.auth.items()),
        "",
        "Delivery path (oldest first):",
    ]
    for i, hop in enumerate(r.received_hops, 1):
        out.append(f"  {i}. from {hop['from'] or '?'} [{hop['ip'] or '?'}] -> by {hop['by'] or '?'}")
    out.append("")
    out.append(f"Links ({len(r.links)}):")
    for link in r.links:
        suffix = f'   (text: "{link["text"]}")' if link["text"] else ""
        out.append(f"  - {link['url']}{suffix}")
    out.append("")
    out.append(f"Attachments ({len(r.attachments)}):")
    for att in r.attachments:
        out.append(f"  - {att['filename']}  {att['content_type']}  {att['size']} bytes")
        out.append(f"    SHA256: {att['sha256']}")
    out.append("")
    out.append(f"Findings ({len(r.findings)}):")
    for f in sorted(r.findings, key=lambda f: list(SEVERITY_POINTS).index(f.severity)):
        out.append(f"  [{f.severity.upper():6}] {f.message}")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Triage a suspicious email (.eml).")
    parser.add_argument("file", type=Path, help="Raw email file (.eml)")
    parser.add_argument("-f", "--format", choices=["text", "json"], default="text")
    args = parser.parse_args(argv)

    try:
        raw = args.file.read_bytes()
    except OSError as error:
        print(f"Error reading {args.file}: {error}", file=sys.stderr)
        return 1

    report = analyze(raw)
    if args.format == "json":
        print(json.dumps(asdict(report), indent=2))
    else:
        print(to_text(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
