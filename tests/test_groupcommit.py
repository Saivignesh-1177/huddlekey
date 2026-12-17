"""Phase 4: KHIPU group commit and batched vault inserts. The property that
matters: nothing is acknowledged before the batch holding it is on disk."""

import json
import threading
import time
import unittest
from unittest import mock

from huddlekey import khipu
from huddlekey.kautilya import Gate, make_request
from huddlekey.khipu import LedgerWriteError

from .helpers import TempHuddlekey

POLICY = {"version": 1, "default": "deny", "rules": [
    {"id": "R1", "effect": "allow", "roles": ["svc"], "tenants": ["acme"], "classes": ["pan"],
     "purposes": ["p"], "max_records": 20,
     "rate": {"window_s": 3600, "max_requests": 1000, "max_records": 10}}]}


class GroupCommit(unittest.TestCase):
    def setUp(self):
        self.t = TempHuddlekey()
        self.b = self.t.b
        self.b.ledger.durable = True            # these tests are about fsync

    def tearDown(self):
        self.t.close()

    def test_ack_only_after_fsync(self):
        """Record what was staged at each fsync; every acknowledged seq must be
        covered by an fsync that started after it was staged."""
        synced: list[int] = []
        real = khipu.os.fsync

        def spy(fd):
            upto = self.b.ledger._written
            real(fd)
            synced.append(upto)

        with mock.patch.object(khipu.os, "fsync", spy):
            acks: list[int] = []
            lock = threading.Lock()

            def work(k):
                for i in range(25):
                    _, r = self.b.tokenize(f"4111{k:02d}{i:010d}", "acme", cls="pan")
                    with lock:
                        # at the moment of the ack, some completed fsync covers it
                        self.assertTrue(synced and max(synced) >= r["seq"])
                        acks.append(r["seq"])

            ts = [threading.Thread(target=work, args=(k,)) for k in range(8)]
            for t in ts:
                t.start()
            for t in ts:
                t.join()
        self.assertEqual(len(acks), 200)
        st = self.b.ledger.stats
        self.assertLess(st["batches"], st["entries"] + 1)
        self.assertTrue(self.b.ledger.verify().ok)

    def test_concurrent_tokens_all_round_trip_and_survive_reopen(self):
        out: dict[str, str] = {}
        lock = threading.Lock()

        def work(k):
            for i in range(30):
                v = f"5555{k:02d}{i:010d}"
                tok, _ = self.b.tokenize(v, "acme", cls="pan")
                with lock:
                    out[tok] = v

        ts = [threading.Thread(target=work, args=(k,)) for k in range(6)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        b = self.t.reopen()
        self.assertTrue(b.ledger.verify().ok)
        for tok, v in out.items():
            self.assertEqual(b.detokenize(tok, "acme")[0], v)

    def test_failed_fsync_fails_the_batch_and_closes_the_ledger(self):
        with mock.patch.object(khipu.os, "fsync", side_effect=OSError("disk gone")):
            with self.assertRaises(OSError):
                self.b.tokenize("4111111111111111", "acme")
        with self.assertRaises(LedgerWriteError):
            self.b.tokenize("4111111111111111", "acme")

    def test_failed_vault_commit_fails_the_batch(self):
        def boom():
            raise RuntimeError("vault commit failed")

        self.b.ledger.hooks = [boom]
        with self.assertRaisesRegex(RuntimeError, "vault commit"):
            self.b.tokenize("4111111111111111", "acme")
        with self.assertRaises(LedgerWriteError):
            self.b.ledger.sync()

    def test_deferred_tokens_are_not_on_disk_until_commit(self):
        path = self.b.ledger.path
        before = path.read_bytes().count(b"\n")
        b_before = self.b.ledger.stats["batches"]
        toks = [self.b.tokenize(f"4111{i:012d}", "acme", defer=True)[0] for i in range(10)]
        # Nothing is fsync'd or acknowledged yet. Python's write buffer can spill
        # bytes to the OS early (4 KiB on Linux, 8 KiB on Windows); those bytes are
        # not durable and not acknowledged, so the check is on fsyncs, not file size.
        self.assertEqual(self.b.ledger.stats["batches"], b_before)
        self.assertEqual(self.b.ledger.pending, 10)
        self.assertEqual(self.b.vault.staged, 10)
        # staged records are readable in process (the caller has not acknowledged them yet)
        self.assertEqual(self.b.vault.get(toks[0], "acme").token, toks[0])
        b0 = self.b.ledger.stats["batches"]
        self.b.commit()
        self.assertEqual(self.b.ledger.stats["batches"], b0 + 1)      # one fsync for ten tokens
        self.assertEqual(path.read_bytes().count(b"\n"), before + 10)
        self.assertEqual(self.b.vault.staged, 0)
        n = self.b.vault._reader().execute("SELECT COUNT(*) FROM records").fetchone()[0]
        self.assertEqual(n, 10)

    def test_close_commits_staged_work(self):
        tok, _ = self.b.tokenize("4111111111111111", "acme", defer=True)
        b = self.t.reopen()
        self.assertEqual(b.detokenize(tok, "acme")[0], "4111111111111111")
        self.assertTrue(b.ledger.verify().ok)

    def test_lone_writer_does_not_wait(self):
        self.b.ledger.max_wait = 1.0
        t0 = time.perf_counter()
        for i in range(5):
            self.b.tokenize(f"4111{i:012d}", "acme")
        self.assertLess(time.perf_counter() - t0, 0.9)

    def test_gate_request_is_one_commit_and_ordered(self):
        p = self.t.home / "p.json"
        p.write_text(json.dumps(POLICY), encoding="utf-8")
        self.b.load_policy(p)
        key = self.b.add_caller("svc-1", "svc", "acme")
        toks = [self.b.tokenize(f"4111{i:012d}", "acme", cls="pan")[0] for i in range(10)]
        gate = Gate(self.b)
        b0 = self.b.ledger.stats["batches"]
        d = gate.detokenize(make_request("svc-1", key, "acme", "p", toks))
        self.assertTrue(d.allow, d.reason)
        self.assertEqual(self.b.ledger.stats["batches"], b0 + 1)
        ents = self.b.ledger.entries()
        dets = [e for e in ents if e["op"] == "detokenize"]
        self.assertEqual(len(dets), 10)
        self.assertTrue(all(e["decision"] == d.seq and e["seq"] > d.seq for e in dets))

    def test_concurrent_gate_cannot_overspend_a_budget(self):
        p = self.t.home / "p.json"
        p.write_text(json.dumps(POLICY), encoding="utf-8")
        self.b.load_policy(p)
        key = self.b.add_caller("svc-1", "svc", "acme")
        toks = [self.b.tokenize(f"4111{i:012d}", "acme", cls="pan")[0] for i in range(40)]
        gate = Gate(self.b)
        allowed = []
        lock = threading.Lock()

        def ask(i):
            d = gate.detokenize(make_request("svc-1", key, "acme", "p", [toks[i]]))
            with lock:
                allowed.append(d.allow)

        ts = [threading.Thread(target=ask, args=(i,)) for i in range(40)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(sum(allowed), 10)          # budget is 10 records per hour
        self.assertTrue(self.b.ledger.verify().ok)


if __name__ == "__main__":
    unittest.main()
