"""Round-trip correctness, tenant isolation, AAD binding and key versions."""

import sqlite3
import unittest

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from huddlekey.core import CommitmentMismatch
from huddlekey.keyring import UnknownKeyVersion
from huddlekey.vault import TokenNotFound, VaultIntegrityError, data_aad, wrap_aad
from tests.helpers import TempHuddlekey

VALUES = ["4111111111111111", "5555555555554444", "378282246310005", "test.user@example.com",
          "", "unicode: ñ 漢字", "x" * 4096]


class RoundTrip(unittest.TestCase):
    def setUp(self):
        self.t = TempHuddlekey()
        self.b = self.t.b

    def tearDown(self):
        self.t.close()

    def test_vault_round_trip(self):
        for v in VALUES:
            tok, _ = self.b.tokenize(v, "acme")
            self.assertTrue(tok.startswith("tok_"))
            if v:
                self.assertNotIn(v, tok)
            self.assertEqual(self.b.detokenize(tok, "acme")[0], v)

    def test_vault_tokens_are_random(self):
        a, _ = self.b.tokenize("4111111111111111")
        c, _ = self.b.tokenize("4111111111111111")
        self.assertNotEqual(a, c)

    def test_ff1_round_trip_and_format(self):
        for v in ["4111111111111111", "5555555555554444", "378282246310005", "000000", "9" * 30]:
            tok, _ = self.b.tokenize(v, "acme", mode="ff1")
            self.assertEqual(len(tok), len(v))
            self.assertTrue(tok.isdigit())
            self.assertEqual(self.b.detokenize(tok, "acme")[0], v)

    def test_ff1_tenant_is_the_tweak(self):
        a, _ = self.b.tokenize("4111111111111111", "acme", mode="ff1")
        c, _ = self.b.tokenize("4111111111111111", "globex", mode="ff1")
        self.assertNotEqual(a, c)

    def test_ff1_refuses_tokens_it_never_issued(self):
        with self.assertRaises(TokenNotFound):
            self.b.detokenize("1234567890123456", "acme")

    def test_persistence_across_reopen(self):
        tok, _ = self.b.tokenize("4111111111111111", "acme")
        ftok, _ = self.b.tokenize("4111111111111111", "acme", mode="ff1")
        b2 = self.t.reopen()
        self.assertEqual(b2.detokenize(tok, "acme")[0], "4111111111111111")
        self.assertEqual(b2.detokenize(ftok, "acme")[0], "4111111111111111")
        self.assertTrue(b2.ledger.verify().ok)

    def test_ledger_has_every_event_and_no_plaintext(self):
        tok, _ = self.b.tokenize("4111111111111111", "acme")
        self.b.detokenize(tok, "acme")
        with self.assertRaises(TokenNotFound):
            self.b.detokenize(tok, "globex")
        # Phase 2: the genesis "init" entry (custody record) comes first.
        ops = [(e["op"], e["outcome"]) for e in self.b.ledger.entries() if e["op"] != "init"]
        self.assertEqual(ops, [("tokenize", "ok"), ("detokenize", "ok"), ("detokenize", "TokenNotFound")])
        self.assertNotIn("4111111111111111", (self.t.home / "khipu.jsonl").read_text())

    def test_receipt_checks_out(self):
        _, r = self.b.tokenize("4111111111111111")
        for _ in range(10):
            self.b.tokenize("5555555555554444")
        self.assertTrue(self.b.ledger.check_receipt(r))


class AADBinding(unittest.TestCase):
    def setUp(self):
        self.t = TempHuddlekey()
        self.b = self.t.b
        self.tok1, _ = self.b.tokenize("4111111111111111", "acme")
        self.tok2, _ = self.b.tokenize("5555555555554444", "acme")
        self.db = sqlite3.connect(str(self.t.home / "vault.db"))

    def tearDown(self):
        self.db.close()
        self.t.close()

    def _col(self, tok, col):
        return self.db.execute(f"SELECT {col} FROM records WHERE token=?", (tok,)).fetchone()[0]

    def _set(self, tok, col, val):
        with self.db:
            self.db.execute(f"UPDATE records SET {col}=? WHERE token=?", (val, tok))

    def test_wrong_tenant_is_not_found(self):
        with self.assertRaises(TokenNotFound):
            self.b.detokenize(self.tok1, "globex")

    def test_rehomed_tenant_column_fails_auth(self):
        self._set(self.tok1, "tenant", "globex")
        with self.assertRaises(VaultIntegrityError):
            self.b.detokenize(self.tok1, "globex")

    def test_swapped_ciphertext_fails_auth(self):
        for col in ("ciphertext", "nonce"):
            c1, c2 = self._col(self.tok1, col), self._col(self.tok2, col)
            self._set(self.tok1, col, c2)
            with self.assertRaises(VaultIntegrityError, msg=col):
                self.b.detokenize(self.tok1, "acme")
            self._set(self.tok1, col, c1)

    def test_swapped_wrapped_dek_fails_auth(self):
        w2, n2 = self._col(self.tok2, "wrapped_dek"), self._col(self.tok2, "wrap_nonce")
        self._set(self.tok1, "wrapped_dek", w2)
        self._set(self.tok1, "wrap_nonce", n2)
        with self.assertRaises(VaultIntegrityError):
            self.b.detokenize(self.tok1, "acme")

    def test_token_id_swap_fails_auth(self):
        # Rename row 1 to a new token id: AAD carries the old id, so both tags fail.
        self._set(self.tok1, "token", "tok_renamed")
        with self.assertRaises(VaultIntegrityError):
            self.b.detokenize("tok_renamed", "acme")

    def test_aad_functions_bind_each_field(self):
        dek, nonce = AESGCM.generate_key(bit_length=256), bytes(12)
        ct = AESGCM(dek).encrypt(nonce, b"4111111111111111", data_aad("tok_a", "acme", "alg"))
        for aad in (data_aad("tok_b", "acme", "alg"), data_aad("tok_a", "globex", "alg"),
                    data_aad("tok_a", "acme", "other")):
            with self.assertRaises(InvalidTag):
                AESGCM(dek).decrypt(nonce, ct, aad)
        kek = AESGCM.generate_key(bit_length=256)
        w = AESGCM(kek).encrypt(nonce, dek, wrap_aad("tok_a", "acme", 1))
        for aad in (wrap_aad("tok_a", "acme", 2), wrap_aad("tok_b", "acme", 1), wrap_aad("tok_a", "globex", 1)):
            with self.assertRaises(InvalidTag):
                AESGCM(kek).decrypt(nonce, w, aad)

    def test_length_prefix_prevents_field_shifting(self):
        self.assertNotEqual(data_aad("tok_ab", "c", "x"), data_aad("tok_a", "bc", "x"))


class KeyVersions(unittest.TestCase):
    def setUp(self):
        self.t = TempHuddlekey()
        self.b = self.t.b
        self.toks = [self.b.tokenize(f"4111{i:012d}", "acme")[0] for i in range(25)]
        self.db = sqlite3.connect(str(self.t.home / "vault.db"))

    def tearDown(self):
        self.db.close()
        self.t.close()

    def test_rotation_rewraps_without_touching_ciphertext(self):
        before = dict(self.db.execute("SELECT token, ciphertext FROM records"))
        v, n = self.b.rotate()
        self.assertEqual((v, n), (2, 25))
        self.assertEqual(self.b.vault.count_by_version(), {2: 25})
        self.assertEqual(before, dict(self.db.execute("SELECT token, ciphertext FROM records")))
        for i, tok in enumerate(self.toks):
            self.assertEqual(self.b.detokenize(tok, "acme")[0], f"4111{i:012d}")
        self.assertTrue(self.b.ledger.verify().ok)

    def test_new_records_use_active_version(self):
        self.b.rotate()
        tok, _ = self.b.tokenize("4111111111111111", "acme")
        self.assertEqual(self.b.vault.get(tok, "acme").kek_version, 2)

    def test_edited_version_column_fails_auth(self):
        self.b.rotate()  # records now wrapped under v2, v1 still in keyring
        with self.db:
            self.db.execute("UPDATE records SET kek_version=1 WHERE token=?", (self.toks[0],))
        with self.assertRaises(VaultIntegrityError):
            self.b.detokenize(self.toks[0], "acme")

    def test_retire_blocked_while_in_use_then_allowed(self):
        with self.assertRaises(ValueError):
            self.b.retire(1)  # active
        self.b.rotate()
        self.b.retire(1)
        self.assertEqual(self.b.keyring.versions(), [2])
        with self.db:
            self.db.execute("UPDATE records SET kek_version=1 WHERE token=?", (self.toks[0],))
        with self.assertRaises(UnknownKeyVersion):
            self.b.detokenize(self.toks[0], "acme")

    def test_ff1_token_needs_its_version(self):
        ftok, _ = self.b.tokenize("4111111111111111", "acme", mode="ff1")
        self.b.rotate()
        with self.assertRaises(CommitmentMismatch):
            self.b.detokenize(ftok, "acme")  # defaults to v2, wrong key
        self.assertEqual(self.b.detokenize(ftok, "acme", key_version=1)[0], "4111111111111111")
        with self.assertRaises(UnknownKeyVersion):
            self.b.detokenize(ftok, "acme", key_version=9)


if __name__ == "__main__":
    unittest.main()
