import json
import time
import unittest
from pathlib import Path

from huddlekey.detect import ConfigError, Detector, iban_check_digits, iban_ok, luhn_ok, ssn_ok

CONFIG = json.loads((Path(__file__).resolve().parent.parent / "examples" / "firewall.json").read_text(encoding="utf-8"))


def found(text, config=None):
    return [(m.type, m.raw) for m in Detector(config if config is not None else CONFIG).scan(text)]


class Validators(unittest.TestCase):
    def test_luhn(self):
        for p in ("4111111111111111", "5555555555554444", "378282246310005", "6011111111111117", "4222222222222"):
            self.assertTrue(luhn_ok(p), p)
        self.assertFalse(luhn_ok("4111111111111112"))

    def test_ssn_ranges(self):
        self.assertTrue(ssn_ok("078", "05", "1120"))
        for a, g, s in (("000", "12", "3456"), ("666", "12", "3456"), ("900", "12", "3456"), ("999", "12", "3456"),
                        ("123", "00", "4567"), ("123", "45", "0000")):
            self.assertFalse(ssn_ok(a, g, s), (a, g, s))

    def test_iban(self):
        self.assertTrue(iban_ok("GB82WEST12345698765432"))
        self.assertTrue(iban_ok("DE89370400440532013000"))
        self.assertFalse(iban_ok("GB00WEST12345698765432"))
        self.assertFalse(iban_ok("GB82WEST1234569876543"))   # wrong length for GB
        bban = "TEST12345612345678"
        self.assertTrue(iban_ok("GB" + iban_check_digits("GB", bban) + bban))


class Detection(unittest.TestCase):
    def test_pan_formats_and_rejections(self):
        self.assertEqual(found("Card 4111 1111 1111 1111."), [("PAN", "4111 1111 1111 1111")])
        self.assertEqual(found("Amex 3782-822463-10005 ok"), [("PAN", "3782-822463-10005")])
        self.assertEqual(found("4111111111111111 5555555555554444"),
                         [("PAN", "4111111111111111"), ("PAN", "5555555555554444")])
        self.assertEqual(found("Order 4111111111111112 shipped"), [])      # Luhn fails
        self.assertEqual(found("Invoice 1234567890123 INR"), [])            # no card network prefix
        self.assertEqual(found("card 4111 1111 1111 1111 2026"), [("PAN", "4111 1111 1111 1111")])

    def test_ssn(self):
        self.assertEqual(found("SSN 078-05-1120"), [("SSN", "078-05-1120")])
        self.assertEqual(found("ssn: 219099999"), [("SSN", "219099999")])
        self.assertEqual(found("ref 219099999"), [])                        # bare 9 digits need a keyword
        for bad in ("900-12-3456", "666-12-3456", "000-12-3456", "123-00-4567"):
            self.assertEqual(found(f"id {bad}"), [], bad)

    def test_email_phone_iban(self):
        self.assertEqual(found("mail jdoe@example.com."), [("EMAIL", "jdoe@example.com")])
        self.assertEqual(found("call (212) 555-0142 or +1 415 555 0199 or +44 20 7946 0958"),
                         [("PHONE", "(212) 555-0142"), ("PHONE", "+1 415 555 0199"), ("PHONE", "+44 20 7946 0958")])
        self.assertEqual(found("v 10.4.2 on 2026-12-07 at 192.0.2.44"), [])
        self.assertEqual(found("IBAN GB82 WEST 1234 5698 7654 32 today"), [("IBAN", "GB82 WEST 1234 5698 7654 32")])
        self.assertEqual(found("IBAN GB00WEST12345698765432"), [])

    def test_secrets(self):
        self.assertEqual(found("key AKIAIOSFODNN7EXAMPLE"), [("AWS_KEY", "AKIAIOSFODNN7EXAMPLE")])
        self.assertEqual(found("api_key = Zx81Kq0LmPqR7tYvW2nB5cD9"), [("SECRET", "Zx81Kq0LmPqR7tYvW2nB5cD9")])
        self.assertEqual(found("password: Harbor42!"), [("SECRET", "Harbor42!")])
        self.assertEqual(found("the password is required"), [])
        self.assertEqual(found("token count: 1500"), [])
        self.assertEqual(found("api_key = <your-key-here>"), [])
        self.assertEqual(found("api_key = aaaaaaaaaaaaaaaaaaaaaaaa"), [])  # low entropy
        pem = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIExampleExampleExampleExample\n-----END PRIVATE KEY-----"
        self.assertEqual([t for t, _ in found(pem)], ["SECRET"])

    def test_custom_and_dictionary(self):
        self.assertEqual(found("Patient MRN: 0012345 about Project Nightjar."),
                         [("MRN", "0012345"), ("CODENAME", "Project Nightjar")])
        self.assertEqual(found("about project nightjar"), [("CODENAME", "project nightjar")])
        self.assertEqual(found("Patient MRN: 0012345"), [("MRN", "0012345")])
        self.assertEqual(found("Patient MRN: 0012345", config={}), [])   # not configured, not found

    def test_overlap_goes_to_priority(self):
        # AWS key pattern beats the generic "api_key = value" secret on the same span
        self.assertEqual(found("api_key=AKIAIOSFODNN7EXAMPLE"), [("AWS_KEY", "AKIAIOSFODNN7EXAMPLE")])

    def test_disable_builtin(self):
        self.assertEqual(found("Card 4111111111111111", {"builtins": {"PAN": {"enabled": False}}}), [])


class Config(unittest.TestCase):
    def test_sample_parses(self):
        cfg = Detector.parse_config(json.dumps(CONFIG).encode())
        self.assertIn("MRN", cfg["enabled"])

    def test_rejections(self):
        bad = [{"version": 2}, {"bogus": 1}, {"builtins": {"PANN": {}}}, {"builtins": {"PAN": {"enabeld": False}}},
               {"builtins": {"EMAIL": {"mode": "ff1"}}}, {"builtins": {"EMAIL": {"hint": "last4"}}},
               {"custom": [{"type": "mrn", "class": "mrn", "regex": "x"}]},
               {"custom": [{"type": "MRN", "class": "mrn", "regex": "("}]},
               {"custom": [{"type": "MRN", "class": "mrn", "regex": "x", "group": 2}]},
               {"custom": [{"type": "PAN", "class": "pan", "regex": "x"}]},
               {"dictionaries": [{"type": "CODE", "class": "c", "terms": []}]},
               {"secret_min_entropy": 0}, {"reuse_tokens": "yes"}]
        for c in bad:
            with self.assertRaises(ConfigError, msg=c):
                Detector.parse_config(json.dumps(c).encode())

    def test_long_digit_runs_scan_in_reasonable_time(self):
        """Proves 60 KB of two-digit groups scans in seconds. The card search was quadratic in the number of
        groups and took 39 s, so one signed request could hold the gateway."""
        for unit in (" 12", "\\n12"):
            t0 = time.perf_counter()
            self.assertEqual(found(unit * 20_000), [])
            self.assertLess(time.perf_counter() - t0, 10)

    def test_unusable_config_is_refused(self):
        """Proves deep nesting and a custom or dictionary section that is not a list are config errors, not crashes."""
        for raw in (b"[" * 100_000 + b"]" * 100_000, b'{"custom": 1}', b'{"custom": null}', b'{"dictionaries": {"a": 1}}'):
            with self.subTest(raw[:20]), self.assertRaises(ConfigError):
                Detector.parse_config(raw)


if __name__ == "__main__":
    unittest.main()
