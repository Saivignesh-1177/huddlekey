"""KHIPU: tamper-evident ledger of every tokenize / detokenize event.

Two structures over the same entries, the way khipu cords carried both the
individual counts and the summed totals that a supervisor could re-add:

  * a hash chain:  chain[i] = SHA-256(chain[i-1] || leaf[i])
  * an RFC 6962 Merkle tree over the leaves, for O(log n) inclusion and
    consistency proofs (receipts)

The latest tree head (size, Merkle root, chain head) is signed with Ed25519 and
stored next to the log. The signing key lives only in the sealed keyring, which
takes a custodian quorum to open (hufu.py). Verifying needs only the public key,
so an auditor can check the log without being able to write a head. Phase 1
used an HMAC here, which meant anyone able to verify could also forge. Phase 6
adds independent witnesses that co-sign heads.

Phase 4 adds group commit. `stage` writes an entry into the log buffer and
returns its receipt; `sync(seq)` returns only once that entry is on disk.
Concurrent writers share one fsync: the first waiter becomes the leader,
optionally waits up to `max_wait` for writers that are mid-append, flushes the
buffer, fsyncs once, signs one tree head for the whole batch and wakes the
rest. `append` is `stage` plus `sync`, so every acknowledged entry is durable,
exactly as before; what changed is how many entries share an fsync. Commit
hooks (the vault's batched inserts) run in parallel with the fsync and the
batch is acknowledged only after both finish.

Entries never contain plaintext values. They carry a keyed commitment (HMAC)
to the value so an auditor holding the commitment key can check that a
detokenize returned the same value that was tokenized.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from . import merkle
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .keyring import Keyring, Sealed, public_key_fp

GENESIS = "0" * 64
HEAD_DOMAIN = b"bulla/khipu/head/v2\n"


class LedgerWriteError(RuntimeError):
    """A batch could not be made durable. The ledger refuses further writes:
    what reached the disk is unknown until a quorum restarts and verifies it."""


class ReceiptError(ValueError):
    """Not a receipt at all, as opposed to a receipt that does not check out."""


def _canon(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def _chain(prev_hex: str, leaf: bytes) -> str:
    return hashlib.sha256(bytes.fromhex(prev_hex) + leaf).hexdigest()


@dataclass
class VerifyReport:
    ok: bool
    size: int
    root: str
    problems: list[str] = field(default_factory=list)
    first_bad_seq: int | None = None
    seconds: float = 0.0


class Khipu:
    def __init__(self, path: Path | str, keyring: Keyring | None = None, durable: bool = True,
                 public_key: bytes | None = None, max_wait: float = 0.002, max_batch: int = 512):
        """`keyring` is needed to append (it signs heads). Verifying needs only
        `public_key`, which defaults to the keyring's."""
        self.path = Path(path)
        self.head_path = self.path.with_name(self.path.name + ".head.json")
        self.keyring = keyring
        self.public_key = public_key if public_key is not None else (
            keyring.ledger_public_key if keyring is not None else None)
        self.durable = durable
        self.leaves: list[bytes] = []
        self.frontier = merkle.Frontier()
        self.last_chain = GENESIS
        self.commits: dict[tuple[str, str], str] = {}  # (tenant, token) -> tokenize commitment
        self.classes: dict[tuple[str, str], str] = {}  # (tenant, token) -> token class
        # (tenant, class, alg, commitment) -> first token issued. Lets the AI firewall
        # give one value the same token across prompts without a plaintext index.
        self.by_commit: dict[tuple[str, str, str, str], str] = {}
        self.kr_gen = 0  # highest keyring generation the ledger has seen
        self._log = None  # append handle, opened on first write
        self._head = None
        # Group commit state. _lock orders entries and guards the write buffer;
        # _cv guards durability bookkeeping and wakes waiters.
        self.max_wait = max_wait
        self.max_batch = max_batch
        self._lock = threading.RLock()
        self._cv = threading.Condition(threading.Lock())
        self._flushing = False
        self._entering = 0          # writers inside append that have not staged yet
        self._broken: BaseException | None = None
        self.hooks: list = []       # called with no args in parallel with each fsync
        self._pool: ThreadPoolExecutor | None = None
        self.stats = {"batches": 0, "entries": 0, "max_batch": 0, "fsync_seconds": 0.0}
        self.on_batch = None        # optional callback(n_entries, seconds) for metrics
        if self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    e = json.loads(line)
                    # Recompute rather than trust the stored "leaf" field.
                    body = {k: v for k, v in e.items() if k not in ("leaf", "chain")}
                    lh = merkle.leaf_hash(_canon(body))
                    self.leaves.append(lh)
                    self.frontier.append(lh)
                    self.last_chain = e["chain"]
                    self._index(e)
        self._written = len(self.leaves) - 1   # last seq in the write buffer
        self._durable = len(self.leaves) - 1   # last seq known to be on disk

    # --- append -----------------------------------------------------------
    def append(self, op: str, **fields) -> dict:
        """Write one entry and return its receipt once it is durable."""
        with self._cv:
            self._entering += 1
        try:
            r = self.stage(op, **fields)
        finally:
            with self._cv:
                self._entering -= 1
                self._cv.notify_all()
        self.sync(r["seq"])
        return r

    def stage(self, op: str, **fields) -> dict:
        """Write one entry into the log buffer and return its receipt. Not durable
        until `sync` covers its seq; callers must not acknowledge anything before."""
        if self.keyring is None or self.keyring.sealed:
            # Check before writing: a line without a signed head would look like tampering.
            raise Sealed("KHIPU is read-only here: appending needs the unsealed keyring")
        if self._broken is not None:
            raise LedgerWriteError(f"ledger refused writes after a failed commit: {self._broken!r}")
        with self._lock:
            body = {"seq": len(self.leaves), "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "op": op, "prev": self.last_chain, **fields}
            lh = merkle.leaf_hash(_canon(body))
            entry = {**body, "leaf": lh.hex(), "chain": _chain(self.last_chain, lh)}
            if self._log is None:
                # Handles stay open: on Windows, open/close per event costs more than the crypto.
                self._log = open(self.path, "ab")
                self._head = open(self.head_path, "r+b" if self.head_path.exists() else "w+b")
            self._log.write((json.dumps(entry, sort_keys=True) + "\n").encode())
            self.leaves.append(lh)
            self.frontier.append(lh)
            self.last_chain = entry["chain"]
            self._index(entry)
            self._written = body["seq"]
            return {"seq": body["seq"], "leaf": lh.hex(), "size": self.frontier.size,
                    "root": self.frontier.root().hex()}

    @property
    def broken(self) -> BaseException | None:
        """The error that stopped the ledger, if a commit failed."""
        return self._broken

    @property
    def pending(self) -> int:
        """Entries written to the buffer but not yet durable."""
        return self._written - self._durable

    def sync(self, seq: int | None = None) -> None:
        """Return once every entry up to `seq` (default: everything staged so far)
        is on disk. One caller at a time leads a batch; the others wait for it."""
        if seq is None:
            seq = self._written
        while True:
            with self._cv:
                if self._durable >= seq:
                    return
                if self._broken is not None:
                    raise LedgerWriteError(f"ledger commit failed: {self._broken!r}")
                if self._flushing:
                    self._cv.wait()
                    continue
                self._flushing = True
                # Bounded wait: if other writers are mid-append, give them up to
                # max_wait to stage so they share this fsync. A lone writer never waits.
                if self.max_wait > 0 and self._entering > 0:
                    deadline = time.perf_counter() + self.max_wait
                    while (self._entering > 0 and self._written - self._durable < self.max_batch):
                        left = deadline - time.perf_counter()
                        if left <= 0:
                            break
                        self._cv.wait(left)
            try:
                self._commit_batch()
            except BaseException as exc:
                with self._cv:
                    self._broken = exc
                raise
            finally:
                with self._cv:
                    self._flushing = False
                    self._cv.notify_all()

    def _commit_batch(self) -> None:
        t0 = time.perf_counter()
        with self._lock:
            target = self._written
            first = self._durable + 1
            if target < first:
                return
            self._log.flush()   # Python buffer -> OS, in seq order
            head = self._head_body()
        futs = []
        if self.hooks:
            if self._pool is None:
                self._pool = ThreadPoolExecutor(max_workers=max(1, len(self.hooks)),
                                                thread_name_prefix="khipu-hook")
            futs = [self._pool.submit(h) for h in self.hooks]
        try:
            if self.durable:
                os.fsync(self._log.fileno())
        finally:
            for f in futs:
                f.result()      # a failed vault commit fails the whole batch
        self._write_head(head)
        n = target - first + 1
        dt = time.perf_counter() - t0
        with self._cv:
            self._durable = target
            st = self.stats
            st["batches"] += 1
            st["entries"] += n
            st["max_batch"] = max(st["max_batch"], n)
            st["fsync_seconds"] += dt
        if self.on_batch is not None:
            self.on_batch(n, dt)

    def _index(self, e: dict) -> None:
        if e.get("op") == "tokenize" and e.get("commit"):
            self.commits[(e.get("tenant"), e.get("token"))] = e["commit"]
            self.classes[(e.get("tenant"), e.get("token"))] = e.get("cls", "generic")
            self.by_commit.setdefault((e.get("tenant"), e.get("cls", "generic"), e.get("alg"), e["commit"]),
                                      e.get("token"))
        if isinstance(e.get("kr_gen"), int):
            self.kr_gen = max(self.kr_gen, e["kr_gen"])

    def _head_body(self) -> dict:
        return {"size": self.frontier.size, "root": self.frontier.root().hex(), "chain": self.last_chain}

    def _write_head(self, head: dict | None = None) -> None:
        """Sign and write a head. Group commit signs one head per batch, for the
        state at the end of the batch."""
        head = dict(head) if head is not None else self._head_body()
        head["alg"] = "ed25519"
        head["kid"] = public_key_fp(self.public_key)
        head["sig"] = self.keyring.sign_head(HEAD_DOMAIN + _canon(head))
        # Rewritten in place. A torn or stale head shows up in verify and can be
        # rebuilt from the log by a custodian quorum (the signing key is sealed).
        self._head.seek(0)
        self._head.write(json.dumps(head).encode())
        self._head.truncate()
        self._head.flush()
        # Only the log is fsync'd. The head is derived data: after a crash it can be
        # stale (verify flags it) and is rebuilt from the durable log.

    def close(self) -> None:
        if self._log is not None and self.pending > 0 and self._broken is None \
                and self.keyring is not None and not self.keyring.sealed:
            self.sync()
        for f in (self._log, self._head):
            if f is not None:
                f.close()
        self._log = self._head = None
        if self._pool is not None:
            self._pool.shutdown(wait=True)
            self._pool = None

    def _drain(self) -> None:
        """Make staged entries visible to readers of the file (verify, entries)."""
        if self._log is not None and self.pending > 0:
            self.sync()

    def entries(self) -> list[dict]:
        self._drain()
        if not self.path.exists():
            return []
        return [json.loads(l) for l in self.path.read_text(encoding="utf-8").splitlines() if l.strip()]

    # --- verification -----------------------------------------------------
    def verify(self, pinned_fp: str | None = None) -> VerifyReport:
        """Recheck everything. `pinned_fp` is the ledger key fingerprint an auditor
        recorded out of band; without it the key comes from the local manifest,
        which a host-level attacker could swap."""
        self._drain()
        t0 = time.perf_counter()
        problems: list[str] = []
        first_bad: int | None = None

        def bad(seq, msg):
            nonlocal first_bad
            problems.append(msg)
            if first_bad is None and seq is not None:
                first_bad = seq

        leaves: list[bytes] = []
        prev = GENESIS
        commits: dict[tuple[str, str], str] = {}
        lines = self.path.read_text(encoding="utf-8").splitlines() if self.path.exists() else []
        for i, line in enumerate(lines):
            try:
                e = json.loads(line)
                body = {k: v for k, v in e.items() if k not in ("leaf", "chain")}
                lh = merkle.leaf_hash(_canon(body))
            except (ValueError, TypeError, AttributeError) as exc:
                bad(i, f"line {i}: unparseable ({exc.__class__.__name__})")
                leaves.append(b"\x00" * 32)
                continue
            if e.get("seq") != i:
                bad(i, f"line {i}: seq is {e.get('seq')!r}, expected {i}")
            if lh.hex() != e.get("leaf"):
                bad(i, f"seq {i}: entry body does not match its leaf hash")
            if e.get("prev") != prev:
                bad(i, f"seq {i}: prev link broken")
            if _chain(prev, lh) != e.get("chain"):
                bad(i, f"seq {i}: chain hash mismatch")
            prev = _chain(prev, lh)
            leaves.append(lh)
            # Huddlekey rule: what comes out must match the commitment made on the way in.
            key = (e.get("tenant"), e.get("token"))
            if e.get("op") == "tokenize" and e.get("commit"):
                commits[key] = e["commit"]
            elif e.get("op") == "detokenize" and e.get("outcome") == "ok":
                if key in commits and commits[key] != e.get("commit"):
                    bad(i, f"seq {i}: detokenize marked ok but its commitment is missing or differs from the tokenize commitment")

            if i == 0 and e.get("op") == "init" and self.public_key is not None                     and e.get("ledger_key_fp") != public_key_fp(self.public_key):
                bad(0, "genesis entry names a different ledger key than the one verifying")

        root = merkle.root(leaves)
        if self.public_key is None:
            bad(None, "no ledger public key to check the tree head against")
        elif pinned_fp is not None and public_key_fp(self.public_key) != pinned_fp:
            bad(None, f"ledger key {public_key_fp(self.public_key)} is not the pinned key {pinned_fp}")
        try:
            head = json.loads(self.head_path.read_text(encoding="utf-8"))
            sig = bytes.fromhex(head.pop("sig"))
            if self.public_key is not None:
                try:
                    Ed25519PublicKey.from_public_bytes(self.public_key).verify(sig, HEAD_DOMAIN + _canon(head))
                except InvalidSignature:
                    bad(None, "tree head signature invalid (head forged or signed by another key)")
            if head.get("size") != len(leaves):
                bad(min(head.get("size", 0), len(leaves)),
                    f"tree head size {head.get('size')} != ledger size {len(leaves)} (truncation or append)")
            if head.get("root") != root.hex():
                bad(None, "Merkle root does not match the signed tree head")
            if head.get("chain") != prev:
                bad(None, "chain head does not match the signed tree head")
        except FileNotFoundError:
            if leaves:
                bad(None, "tree head missing")
        except (ValueError, KeyError) as exc:
            bad(None, f"tree head unreadable ({exc.__class__.__name__})")

        return VerifyReport(not problems, len(leaves), root.hex(), problems, first_bad,
                            time.perf_counter() - t0)

    # --- receipts ---------------------------------------------------------
    def inclusion(self, seq: int, size: int | None = None) -> list[str]:
        n = len(self.leaves) if size is None else size
        return [h.hex() for h in merkle.inclusion_proof(seq, self.leaves[:n])]

    def check_receipt(self, receipt: dict) -> bool:
        """A receipt is the client's half of the tally: (seq, leaf, size, root).
        Valid if the leaf is in the tree it names and today's tree extends that
        tree without rewriting it."""
        try:
            seq, size = receipt["seq"], receipt["size"]
            leaf, old_root = bytes.fromhex(receipt["leaf"]), bytes.fromhex(receipt["root"])
            if type(seq) is not int or type(size) is not int or not 0 <= seq < size:
                raise ValueError
        except (KeyError, TypeError, ValueError):
            raise ReceiptError("a receipt is an object with whole numbers seq < size, and leaf and root in hex") from None
        if size > len(self.leaves):
            return False
        incl = [bytes.fromhex(h) for h in self.inclusion(seq, size)]
        if not merkle.verify_inclusion(seq, size, leaf, incl, old_root):
            return False
        cons = merkle.consistency_proof(size, self.leaves)
        return merkle.verify_consistency(size, len(self.leaves), old_root, self.frontier.root(), cons)
