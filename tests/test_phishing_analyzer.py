import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from phishing_analyzer import analyze, base_domain, domain_of  # noqa: E402


def messages(report):
    return " | ".join(f.message for f in report.findings)


class TestHelpers(unittest.TestCase):
    def test_domain_of(self):
        self.assertEqual(domain_of("Bob <bob@Mail.Example.com>"), "mail.example.com")

    def test_base_domain(self):
        self.assertEqual(base_domain("a.b.example.com"), "example.com")


class TestSuspicious(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = analyze((ROOT / "samples" / "suspicious.eml").read_bytes())

    def test_verdict(self):
        self.assertEqual(self.report.verdict, "LIKELY PHISHING")

    def test_auth(self):
        self.assertEqual(self.report.auth, {"spf": "fail", "dkim": "none", "dmarc": "fail"})

    def test_received_order_oldest_first(self):
        self.assertEqual(self.report.received_hops[0]["ip"], "198.51.100.77")
        self.assertEqual(len(self.report.received_hops), 2)

    def test_reply_to_mismatch(self):
        self.assertIn("Reply-To domain", messages(self.report))

    def test_display_name_spoof(self):
        self.assertIn("Display name shows a different address", messages(self.report))

    def test_link_checks(self):
        text = messages(self.report)
        self.assertIn("raw IP address", text)
        self.assertIn("URL shortener", text)
        self.assertIn("Link text shows www.northwind-bank.example", text)

    def test_attachment(self):
        att = self.report.attachments[0]
        self.assertEqual(att["filename"], "Statement_Dec2026.pdf.exe")
        self.assertEqual(len(att["sha256"]), 64)
        self.assertIn("Double extension", messages(self.report))


class TestLegitimate(unittest.TestCase):
    def test_clean_email(self):
        report = analyze((ROOT / "samples" / "legitimate.eml").read_bytes())
        self.assertEqual(report.verdict, "NO STRONG INDICATORS")
        self.assertEqual(report.findings, [])


if __name__ == "__main__":
    unittest.main()
