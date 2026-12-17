"""HUFU custody: quorum unseal, share integrity, break-glass, seal, signed ledger heads."""

import base64
import itertools
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from huddlekey import hufu, shamir
from huddlekey.core import Huddlekey, KeyringRollback
from huddlekey.demo import forge_rehash
from huddlekey.keyring import Keyring, KeyringError, Sealed, public_key_fp
from huddlekey.khipu import HEAD_DOMAIN, Khipu, _canon
from tests.helpers import TempHuddlekey


def _edit_share(src: Path, dst: Path, **changes) -> Path:
    d = json.loads(src.read_text(encoding="utf-8"))
    d.update(changes)
    dst.write_text(json.dumps(d), encoding="utf-8")
    return dst


class _Base(unittest.TestCase):
    def setUp(self):
        self.t = TempHuddlekey()
        self.home = self.t.home
        self.c = self.t.init.custody_shares
        self.r = self.t.init.recovery_shares
        self.kek1 = self.t.b.keyring.kek(1)
        self.t.b.close()

    def tearDown(self):
        self.t._tmp.cleanup()

    def open(self, shares, **kw):
        return Huddlekey.open(self.home, shares, durable=False, **kw)


class Custody(_Base):
    def test_a_deeply_nested_share_is_refused_by_name(self):
        """Proves a share file nested past the limit is named and refused, not a traceback in the middle of an unseal."""
        self.c[0].write_text("[" * 100_000 + "]" * 100_000)
        with self.assertRaisesRegex(hufu.ShareError, "not a readable share file"):
            hufu.load_share(self.c[0])

    def test_no_file_holds_a_key_in_the_clear(self):
        b = self.open(self.c[:3])
        secrets_ = [self.kek1, bytes(b.keyring._commit), bytes(b.keyring._ledger_sk)]
        b.close()
        for p in self.home.rglob("*"):
            if p.is_file():
                data = p.read_bytes()
                for s in secrets_:
                    self.assertNotIn(s, data, p.name)
                    self.assertNotIn(base64.b64encode(s), data, p.name)
                    self.assertNotIn(s.hex().encode(), data, p.name)

    def test_every_3_of_5_subset_unseals_the_same_keyring(self):
        for subset in itertools.combinations(self.c, 3):
            b = self.open(list(subset))
            self.assertEqual(b.keyring.kek(1), self.kek1)
            b.close()

    def test_too_few_shares(self):
        for k in (0, 1, 2):
            with self.assertRaises(hufu.QuorumError):
                self.open(self.c[:k])

    def test_insider_interpolating_two_shares_gets_nothing(self):
        man = hufu.load_manifest(self.home)
        for pair in itertools.combinations(self.c, 2):
            sh = [hufu.load_share(p) for p in pair]
            guess = shamir.combine([(s.x, s.y) for s in sh])
            with self.assertRaises(KeyringError):
                Keyring.open_sealed(self.home / hufu.KEYRING, "custody", man["sets"]["custody"]["set_id"], guess)

    def test_forged_share_is_named(self):
        y = bytearray(hufu.load_share(self.c[1]).y)
        y[0] ^= 1
        bad = _edit_share(self.c[1], self.home / "bad.share", y=base64.b64encode(bytes(y)).decode())
        with self.assertRaises(hufu.ShareError) as cm:
            self.open([self.c[0], bad, self.c[2]])
        self.assertEqual(cm.exception.bad, ["custodian-2"])
        self.assertIn("commitment", str(cm.exception))

    def test_relabelled_share_is_named(self):
        # Custodian 2's y presented as x=4: commitment covers x, so it fails.
        bad = _edit_share(self.c[1], self.home / "bad.share", x=4, custodian="custodian-4")
        with self.assertRaises(hufu.ShareError) as cm:
            self.open([self.c[0], bad, self.c[2]])
        self.assertEqual(cm.exception.bad, ["custodian-4"])

    def test_made_up_share_is_named(self):
        bad = _edit_share(self.c[1], self.home / "bad.share", x=9, custodian="custodian-9",
                          y=base64.b64encode(bytes(32)).decode())
        with self.assertRaises(hufu.ShareError) as cm:
            self.open([self.c[0], bad, self.c[2]])
        self.assertIn("made-up", str(cm.exception))

    def test_duplicate_and_unreadable_shares_are_named(self):
        with self.assertRaises(hufu.ShareError) as cm:
            self.open([self.c[0], self.c[0], self.c[2]])
        self.assertIn("duplicate", str(cm.exception))
        junk = self.home / "junk.share"
        junk.write_text("not json", encoding="utf-8")
        with self.assertRaises(hufu.ShareError) as cm:
            self.open([self.c[0], junk, self.c[2]])
        self.assertEqual(cm.exception.bad, ["junk.share"])

    def test_share_from_another_custody_set_is_named(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as other:
            b2, res2 = Huddlekey.init(Path(other), durable=False)
            b2.close()
            with self.assertRaises(hufu.ShareError) as cm:
                self.open([self.c[0], self.c[1], res2.custody_shares[2]])
            self.assertIn("old or foreign", str(cm.exception))
            self.assertEqual(cm.exception.bad, ["custodian-3"])

    def test_forged_share_with_forged_commitment_still_fails(self):
        """Attacker edits the manifest commitment too: the key check value catches it."""
        y = bytearray(hufu.load_share(self.c[1]).y)
        y[3] ^= 0x80
        bad = _edit_share(self.c[1], self.home / "bad.share", y=base64.b64encode(bytes(y)).decode())
        man = hufu.load_manifest(self.home)
        ms = man["sets"]["custody"]
        ms["commitments"]["2"] = hufu.share_commitment("custody", ms["set_id"], 2, bytes(y))
        (self.home / hufu.MANIFEST).write_text(json.dumps(man), encoding="utf-8")
        with self.assertRaises(hufu.ShareError) as cm:
            self.open([self.c[0], bad, self.c[2]])
        self.assertIn("key check value", str(cm.exception))

    def test_failed_attempts_are_signed_in_at_next_unseal(self):
        for shares in ([self.c[0]], [self.c[0], self.c[1]]):
            with self.assertRaises(hufu.QuorumError):
                self.open(shares)
        b = self.open(self.c[:3])
        failed = [e for e in b.ledger.entries() if e["op"] == "unseal-failed"]
        self.assertEqual([e["attempt"]["presented"] for e in failed], [1, 2])
        self.assertTrue(b.ledger.verify().ok)
        b.close()

    def test_seal_wipes_and_logs(self):
        b = self.open(self.c[:3])
        kr = b.keyring
        b.seal()
        self.assertTrue(kr.sealed)
        self.assertEqual(bytes(kr._commit), bytes(len(kr._commit)))
        self.assertEqual(bytes(kr._ledger_sk), bytes(32))
        for fn in (lambda: kr.kek(1), lambda: kr.commitment("a", "b"), lambda: kr.sign_head(b"x")):
            with self.assertRaises(Sealed):
                fn()
        led = Khipu(self.home / "khipu.jsonl", public_key=bytes.fromhex(hufu.load_manifest(self.home)["ledger_public_key"]))
        self.assertEqual(led.entries()[-1]["op"], "seal")
        self.assertTrue(led.verify().ok)
        with self.assertRaises(Sealed):
            Huddlekey(self.home, keyring=kr)


class BreakGlass(_Base):
    def test_needs_higher_quorum(self):
        with self.assertRaises(hufu.QuorumError):
            self.open(self.r[:3], breakglass=True, reason="test")
        self.assertEqual(hufu.load_manifest(self.home)["sets"]["recovery"]["t"], 4)

    def test_custody_shares_do_not_open_break_glass(self):
        with self.assertRaises(hufu.ShareError) as cm:
            self.open(self.c[:4], breakglass=True, reason="test")
        self.assertIn("custody share", str(cm.exception))

    def test_needs_reason(self):
        with self.assertRaises(ValueError):
            self.open(self.r[:4], breakglass=True, reason="  ")

    def test_logged_and_expires(self):
        now = [1000.0]
        b = self.open(self.r[1:5], breakglass=True, reason="lost shares", ttl=30, clock=lambda: now[0])
        e = b.ledger.entries()[-1]
        self.assertEqual((e["op"], e["reason"], len(e["custodians"])), ("breakglass", "lost shares", 4))
        self.assertEqual(b.keyring.kek(1), self.kek1)
        b.tokenize("4111111111111111", "acme")
        now[0] += 31
        with self.assertRaises(Sealed):
            b.tokenize("4111111111111111", "acme")
        b.close()

    def test_init_rejects_recovery_quorum_not_higher(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            with self.assertRaises(ValueError):
                hufu.init(Path(d), 3, 5, 3, 5)


class SignedLedger(unittest.TestCase):
    def setUp(self):
        self.t = TempHuddlekey()
        b = self.t.b
        for i in range(10):
            tok, _ = b.tokenize(f"4111{i:012d}", "acme")
            b.detokenize(tok, "acme")
        self.pub = b.keyring.ledger_public_key
        self.fp = public_key_fp(self.pub)

    def tearDown(self):
        self.t.close()

    def test_verifier_needs_only_the_public_key(self):
        led = Khipu(self.t.home / "khipu.jsonl", public_key=self.pub)
        self.assertTrue(led.verify(pinned_fp=self.fp).ok)
        size = len(led.entries())
        with self.assertRaises(Sealed):
            led.append("tokenize")  # no keyring, cannot sign
        self.assertEqual(len(led.entries()), size)  # and nothing was written

    def test_head_edit_breaks_signature(self):
        hp = self.t.home / "khipu.jsonl.head.json"
        head = json.loads(hp.read_text())
        head["size"] -= 1
        hp.write_text(json.dumps(head))
        rep = Khipu(self.t.home / "khipu.jsonl", public_key=self.pub).verify()
        self.assertFalse(rep.ok)
        self.assertTrue(any("signature invalid" in p for p in rep.problems))

    def test_rewrite_fails_even_with_keyring_file_and_one_share(self):
        """Insider copy: keyring.sealed, custody.json, one share and the ledger files.
        One share cannot unseal; without the signing key a rehashed edit fails."""
        self.t.b.close()
        with self.assertRaises(hufu.QuorumError):
            Huddlekey.open(self.t.home, self.t.shares[:1], durable=False)
        path = self.t.home / "khipu.jsonl"
        lines = path.read_text(encoding="utf-8").splitlines()
        lines[3] = lines[3].replace('"acme"', '"evil"')
        path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        forge_rehash(path)
        self.assertFalse(Khipu(path, public_key=self.pub).verify().ok)

    def test_key_swap_caught_by_pin_and_genesis(self):
        path = self.t.home / "khipu.jsonl"
        sk = Ed25519PrivateKey.generate()
        fake = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        # Swap key without rewriting genesis: the genesis entry check catches it.
        fk = Khipu(path, public_key=fake)
        head = {"size": fk.frontier.size, "root": fk.frontier.root().hex(), "chain": fk.last_chain,
                "alg": "ed25519", "kid": public_key_fp(fake)}
        head["sig"] = sk.sign(HEAD_DOMAIN + _canon(head)).hex()
        self.t.b.close()
        (self.t.home / "khipu.jsonl.head.json").write_text(json.dumps(head))
        rep = Khipu(path, public_key=fake).verify()
        self.assertTrue(any("genesis" in p for p in rep.problems), rep.problems)
        # Rewrite genesis as well: self-consistent, so only the pin catches it.
        lines = path.read_text(encoding="utf-8").splitlines()
        g = json.loads(lines[0])
        g["ledger_key_fp"] = public_key_fp(fake)
        lines[0] = json.dumps(g, sort_keys=True)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        forge_rehash(path)
        fk = Khipu(path, public_key=fake)
        head = {"size": fk.frontier.size, "root": fk.frontier.root().hex(), "chain": fk.last_chain,
                "alg": "ed25519", "kid": public_key_fp(fake)}
        head["sig"] = sk.sign(HEAD_DOMAIN + _canon(head)).hex()
        (self.t.home / "khipu.jsonl.head.json").write_text(json.dumps(head))
        self.assertTrue(Khipu(path, public_key=fake).verify().ok)
        self.assertFalse(Khipu(path, public_key=fake).verify(pinned_fp=self.fp).ok)

    def test_keyring_rollback_detected(self):
        b = self.t.b
        old = self.t.home / "old.sealed"
        shutil.copy(self.t.home / hufu.KEYRING, old)
        b.add_caller("support-1", "support", "acme")  # keyring generation + 1, logged
        b.close()
        shutil.copy(old, self.t.home / hufu.KEYRING)
        with self.assertRaises(KeyringRollback):
            Huddlekey.open(self.t.home, self.t.shares, durable=False)


if __name__ == "__main__":
    unittest.main()
