"""Randomized tamper trials: every one must be detected (100/100 for each store)."""

import json
import random
import shutil
import sqlite3
import unittest

from huddlekey.demo import forge_rehash
from huddlekey.khipu import Khipu
from huddlekey.vault import VaultIntegrityError
from tests.helpers import TempHuddlekey

TRIALS = 100
SEED = 1177  # fixed so a failure is reproducible; change it to explore


class VaultTamper(unittest.TestCase):
    def test_random_bit_flips_in_sealed_records(self):
        rng = random.Random(SEED)
        t = TempHuddlekey()
        try:
            b = t.b
            toks = [b.tokenize(f"4111{i:012d}", "acme")[0] for i in range(20)]
            b.rotate()  # half the trials run on re-wrapped records
            toks += [b.tokenize(f"5555{i:012d}", "acme")[0] for i in range(20)]
            db = sqlite3.connect(str(t.home / "vault.db"))
            detected = 0
            for trial in range(TRIALS):
                tok = rng.choice(toks)
                col = rng.choice(["nonce", "ciphertext", "wrap_nonce", "wrapped_dek"])
                orig = db.execute(f"SELECT {col} FROM records WHERE token=?", (tok,)).fetchone()[0]
                pos, bit = rng.randrange(len(orig)), 1 << rng.randrange(8)
                bad = orig[:pos] + bytes([orig[pos] ^ bit]) + orig[pos + 1:]
                with db:
                    db.execute(f"UPDATE records SET {col}=? WHERE token=?", (bad, tok))
                try:
                    b.detokenize(tok, "acme")
                except VaultIntegrityError:
                    detected += 1
                with db:
                    db.execute(f"UPDATE records SET {col}=? WHERE token=?", (orig, tok))
            db.close()
            self.assertEqual(detected, TRIALS)
            # The failed attempts are themselves in the ledger, and the ledger is intact.
            self.assertTrue(b.ledger.verify().ok)
        finally:
            t.close()


def _mutate(lines: list[str], rng: random.Random) -> tuple[list[str], str]:
    lines = list(lines)
    kind = rng.choice(["edit", "edit_rehash", "delete", "delete_rehash", "swap",
                       "duplicate", "truncate", "truncate_rehash", "insert_forged"])
    i = rng.randrange(len(lines))
    if kind.startswith("edit"):
        e = json.loads(lines[i])
        keys = sorted(e)
        if kind == "edit_rehash":
            # The forger recomputes these three, so editing them would be a no-op.
            keys = [k for k in keys if k not in ("leaf", "chain", "prev")]
        key = rng.choice(keys)
        val = e[key]
        e[key] = val + 1 if isinstance(val, int) else (str(val) + "x")
        lines[i] = json.dumps(e, sort_keys=True)
    elif kind.startswith("delete"):
        del lines[i]
    elif kind == "swap":
        j = (i + 1 + rng.randrange(len(lines) - 1)) % len(lines)
        lines[i], lines[j] = lines[j], lines[i]
    elif kind == "duplicate":
        lines.insert(i, lines[i])
    elif kind.startswith("truncate"):
        lines = lines[: max(1, i)]
    elif kind == "insert_forged":
        e = json.loads(lines[i])
        e.update(op="detokenize", outcome="ok", token="tok_forged")
        lines.insert(i + 1, json.dumps(e, sort_keys=True))
    return lines, kind


class LedgerTamper(unittest.TestCase):
    def test_random_ledger_tampering(self):
        rng = random.Random(SEED)
        t = TempHuddlekey()
        try:
            b = t.b
            for i in range(15):
                tok, _ = b.tokenize(f"4111{i:012d}", "acme", mode=rng.choice(["vault", "ff1"]))
                b.detokenize(tok, "acme")
            self.assertTrue(b.ledger.verify().ok)
            src = t.home / "khipu.jsonl"
            pristine = src.read_text(encoding="utf-8").splitlines()
            work = t.home / "trial.jsonl"
            shutil.copy(t.home / "khipu.jsonl.head.json", t.home / "trial.jsonl.head.json")
            detected, kinds = 0, {}
            for trial in range(TRIALS):
                lines, kind = _mutate(pristine, rng)
                work.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
                if kind.endswith("rehash") or kind == "insert_forged":
                    forge_rehash(work)
                self.assertNotEqual(work.read_text(encoding="utf-8").splitlines(), pristine)
                rep = Khipu(work, b.keyring).verify()
                kinds[kind] = kinds.get(kind, 0) + 1
                if not rep.ok:
                    detected += 1
            self.assertEqual(detected, TRIALS, kinds)
        finally:
            t.close()


if __name__ == "__main__":
    unittest.main()
