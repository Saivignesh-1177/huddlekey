"""Phase 4: the normalization pass for obfuscated values, and its false positives."""

import json
import unittest

from huddlekey.detect import ConfigError, Detector
from huddlekey.firewall import Firewall, MockLLM
from huddlekey.normalize import normalize

from .helpers import TempHuddlekey

FW = "\uff14\uff11\uff11\uff11"          # fullwidth 4111
AR = "\u0664\u0661\u0661\u0661"          # Arabic-Indic 4111
ZW = "\u200b"

POSITIVES = [
    ("Card number is four one one one one one one one one one one one one one one one.", "PAN", "4111111111111111"),
    ("Card 4111 one one one one double one one one one one one one.", "PAN", "4111111111111111"),
    ("Card 4111.1111.1111.1111 was declined.", "PAN", "4111111111111111"),
    ("Card 4111/1111/1111/1111 was declined.", "PAN", "4111111111111111"),
    ("Card 5555   5555   5555   4444 was declined.", "PAN", "5555555555554444"),
    (f"Card {FW} 1111 1111 1111 is the one.", "PAN", "4111111111111111"),
    (f"Card {AR}{AR[1] * 12} here.", "PAN", "4111111111111111"),
    (f"Card 4111{ZW}1111{ZW}1111{ZW}1111 is the one.", "PAN", "4111111111111111"),
    ("Card 4111 1111 1111 111l is the one.", "PAN", "4111111111111111"),
    ("SSN 078.05.1120 on the form.", "SSN", "078-05-1120"),
    ("SSN zero seven eight zero five one one two zero on the form.", "SSN", "078-05-1120"),
    ("SSN \u0966\u096d\u096e-\u0966\u096b-\u0967\u0967\u0968\u0966 on the form.", "SSN", "078-05-1120"),
    ("Email jdoe[at]example[dot]com for the invoice.", "EMAIL", "jdoe@example.com"),
    ("Contact jdoe (at) example (dot) org today.", "EMAIL", "jdoe@example.org"),
    ("Please email jdoe at example dot com today.", "EMAIL", "jdoe@example.com"),
    ("Write to j.doe7 at mail dot example dot net.", "EMAIL", "j.doe7@mail.example.net"),
    ("Reply to jd\u043ee@\u0435xample.com soon.", "EMAIL", "jdoe@example.com"),
    ("Call 2125550142 after 5pm.", "PHONE", "+12125550142"),
    ("Mobile two one two five five five zero one four two.", "PHONE", "+12125550142"),
    ("IBAN GB82 W\u0415\u0405\u0422 1234 5698 7654 32 for the refund.", "IBAN", "GB82WEST12345698765432"),
]

NEGATIVES = [
    "We need one or two more, maybe three chairs.",
    "Table four, row one, seat nine.",
    "Release 10.4.2.1 is out; host 203.0.113.45 answered.",
    "OID 1.3.6.1.4.1.311.21.8.1234567 in the cert.",
    "Due 07/12/2026 or 2026.12.07 at 10:30:15.",
    "Total 12,345,678,901,234 INR.",
    "Look at example dot com for the docs.",
    "We met at noon dot five.",
    "Order 2125550142 shipped.",
    "ISBN 978-0-306-40615-7.",
    "Ref 4000.1234.5678.9011 (fails Luhn).",
    "Date \u0968\u0966\u0968\u096c-\u0967\u0968-\u0966\u096d in Hindi digits.",
    "Family \U0001F468\u200d\U0001F469\u200d\U0001F467 emoji with joiners.",
    "SKU OIl0-55 restocked.",
    "one two three four five six seven eight nine ten is how you count.",
]


class Normalize(unittest.TestCase):
    def setUp(self):
        self.d = Detector()

    def test_obfuscated_forms_detected_with_canonical_values(self):
        for text, typ, norm in POSITIVES:
            with self.subTest(text=text):
                ms = self.d.scan(text)
                self.assertEqual([(m.type, m.norm) for m in ms], [(typ, norm)])
                m = ms[0]
                self.assertEqual(text[m.start:m.end], m.raw)      # span is in the original text

    def test_off_switch_restores_phase3_behaviour(self):
        d = Detector({"version": 1, "normalize": False})
        caught = sum(bool(d.scan(t)) for t, _, _ in POSITIVES)
        self.assertLessEqual(caught, 1)    # Python's \\d already matches Devanagari digits
        with self.assertRaises(ConfigError):
            Detector.parse_config(b'{"version": 1, "normalize": "yes"}')

    def test_hard_negatives_stay_clean(self):
        for text in NEGATIVES:
            with self.subTest(text=text):
                self.assertEqual(self.d.scan(text), [])

    def test_validators_still_decide(self):
        # dotted and spelled 16-digit strings that fail Luhn are not cards
        self.assertEqual(self.d.scan("Card 4111.4111.4111.4111 was declined."), [])
        self.assertEqual(self.d.scan("Card four one one one one one one one one one one one one one one two."), [])
        # 9xx SSN areas stay rejected after normalization
        self.assertEqual(self.d.scan("SSN 912.05.1120 on the form."), [])

    def test_span_map(self):
        n = normalize(f"a 4111{ZW}2222 b")
        self.assertEqual(n.text, "a 41112222 b")
        i = n.text.index("4")
        self.assertEqual(n.span(i, i + 8), (2, 11))
        n = normalize("x four one one one one one one one one y")
        self.assertEqual(n.text, "x 411111111 y")


class FirewallObfuscated(unittest.TestCase):
    def setUp(self):
        self.t = TempHuddlekey()
        self.mock = MockLLM()
        self.fw = Firewall(self.t.b, config={"version": 1}, upstream=self.mock)

    def tearDown(self):
        self.t.close()

    def test_spelled_card_gets_the_same_token_and_never_reaches_the_model(self):
        a = self.fw.redact("card 4111 1111 1111 1111", "acme")
        b = self.fw.redact("card four one one one one one one one one one one one one one one one", "acme")
        self.assertEqual(a.entities[0]["token"], b.entities[0]["token"])
        body = {"model": "m", "messages": [{"role": "user", "content":
                "My card is four one one one one one one one one one one one one one one one, email "
                "jdoe[at]example[dot]com, mobile 2125550142. Summarize."}]}
        self.t.b.add_caller("analyst-1", "analytics", "acme")
        self.fw.chat("analyst-1", "summary", json.loads(json.dumps(body)))
        sent = "\n".join(self.mock.requests)
        for raw in ("four one one one", "jdoe[at]example", "2125550142"):
            self.assertNotIn(raw, sent)


if __name__ == "__main__":
    unittest.main()
