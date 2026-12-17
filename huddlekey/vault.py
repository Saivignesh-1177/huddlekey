"""Sealed vault: each value is an AES-256-GCM envelope (the huddlekey).

Per record:
  DEK        = 32 random bytes, used once for this record
  ciphertext = AES-256-GCM(DEK, nonce, value,  AAD = data_aad(token, tenant, alg))
  wrapped    = AES-256-GCM(KEK[v], wnonce, DEK, AAD = wrap_aad(token, tenant, v))

The GCM tag is the unbroken clay. Moving a ciphertext or wrapped DEK to another
row, changing the tenant column, or editing the key-version column all break a
tag, because those fields are inside the AAD.

The key version sits in the wrap AAD and not the data AAD on purpose: rotating
the KEK then re-wraps 32-byte DEKs and never decrypts or re-encrypts a stored
value.

Phase 4: inserts are staged and committed in batches. `stage` keeps the
record in memory (reads see it at once); `flush` writes every staged record in
one SQLite transaction. The ledger runs `flush` as a commit hook alongside its
fsync, so a token is acknowledged only after both its record and its ledger
entry are on disk. Reads use one cached connection per thread, so concurrent
detokenize calls do not queue behind each other or behind a write.
"""

from __future__ import annotations

import secrets
import sqlite3
import threading
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .keyring import Keyring

SCHEMA = """
CREATE TABLE IF NOT EXISTS records (
    token        TEXT PRIMARY KEY,
    tenant       TEXT NOT NULL,
    alg          TEXT NOT NULL,
    kek_version  INTEGER NOT NULL,
    wrap_nonce   BLOB NOT NULL,
    wrapped_dek  BLOB NOT NULL,
    nonce        BLOB NOT NULL,
    ciphertext   BLOB NOT NULL
);
"""


class VaultIntegrityError(Exception):
    """A record failed authentication: tampered, moved, or wrong key/tenant."""


class TokenNotFound(LookupError):
    pass


def _enc(*fields) -> bytes:
    out = bytearray()
    for f in fields:
        b = str(f).encode()
        out += len(b).to_bytes(4, "big") + b
    return bytes(out)


def data_aad(token: str, tenant: str, alg: str) -> bytes:
    return _enc("bulla/data/v1", token, tenant, alg)


def wrap_aad(token: str, tenant: str, kek_version: int) -> bytes:
    return _enc("bulla/wrap/v1", token, tenant, kek_version)


@dataclass
class Record:
    token: str
    tenant: str
    alg: str
    kek_version: int
    wrap_nonce: bytes
    wrapped_dek: bytes
    nonce: bytes
    ciphertext: bytes


class Vault:
    def __init__(self, path: Path | str, keyring: Keyring):
        self.keyring = keyring
        self.path = str(path)
        # One writer connection, used only under _wlock. check_same_thread is off
        # because the group-commit leader may be any thread.
        self.db = sqlite3.connect(self.path, check_same_thread=False, cached_statements=256)
        self.db.execute("PRAGMA journal_mode=WAL")
        # WAL + FULL: every commit is fsync'd before it returns. Batching is what
        # makes that affordable, not a weaker setting.
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript(SCHEMA)
        self._wlock = threading.Lock()
        self._staged: dict[str, Record] = {}
        self._local = threading.local()
        self._readers: list[sqlite3.Connection] = []
        self._rlock = threading.Lock()
        self.flushes = 0

    def _reader(self) -> sqlite3.Connection:
        """Per-thread read connection with its own statement cache."""
        c = getattr(self._local, "conn", None)
        if c is None:
            c = sqlite3.connect(self.path, check_same_thread=False, cached_statements=256)
            self._local.conn = c
            with self._rlock:
                self._readers.append(c)
        return c

    def close(self, flush: bool = True) -> None:
        if self._staged and flush:
            self.flush()
        self._staged.clear()
        with self._rlock:
            for c in self._readers:
                c.close()
            self._readers.clear()
        self._local = threading.local()
        self.db.close()

    # --- seal / open ------------------------------------------------------
    def seal_record(self, token: str, tenant: str, alg: str, value: str) -> Record:
        """Build the envelope. Pure crypto; nothing is written."""
        v = self.keyring.active_version
        dek = AESGCM.generate_key(bit_length=256)
        nonce, wnonce = secrets.token_bytes(12), secrets.token_bytes(12)
        ct = AESGCM(dek).encrypt(nonce, value.encode(), data_aad(token, tenant, alg))
        wrapped = AESGCM(self.keyring.kek(v)).encrypt(wnonce, dek, wrap_aad(token, tenant, v))
        return Record(token, tenant, alg, v, wnonce, wrapped, nonce, ct)

    def stage(self, rec: Record) -> None:
        """Queue a record for the next batch commit. Reads see it immediately."""
        with self._wlock:
            if rec.token in self._staged:
                raise sqlite3.IntegrityError(f"token {rec.token} already staged")
            self._staged[rec.token] = rec

    @property
    def staged(self) -> int:
        return len(self._staged)

    def flush(self) -> int:
        """Commit every staged record in one transaction (one WAL fsync)."""
        with self._wlock:
            if not self._staged:
                return 0
            recs = list(self._staged.values())
            with self.db:
                self.db.executemany(
                    "INSERT INTO records VALUES (?,?,?,?,?,?,?,?)",
                    [(r.token, r.tenant, r.alg, r.kek_version, r.wrap_nonce, r.wrapped_dek, r.nonce,
                      r.ciphertext) for r in recs])
            self._staged.clear()
            self.flushes += 1
            return len(recs)

    def seal(self, token: str, tenant: str, alg: str, value: str) -> Record:
        """Build, stage and commit one record (the Phase 1 path, kept for callers
        that want a single durable insert)."""
        rec = self.seal_record(token, tenant, alg, value)
        self.stage(rec)
        self.flush()
        return rec

    def get(self, token: str, tenant: str) -> Record:
        rec = self._staged.get(token)
        if rec is not None and rec.tenant == tenant:
            return rec
        row = self._reader().execute(
            "SELECT * FROM records WHERE token=? AND tenant=?", (token, tenant)
        ).fetchone()
        if row is None:
            raise TokenNotFound(token)
        return Record(*row)

    def _unwrap(self, rec: Record, tenant: str) -> bytes:
        kek = self.keyring.kek(rec.kek_version)
        try:
            return AESGCM(kek).decrypt(rec.wrap_nonce, rec.wrapped_dek,
                                       wrap_aad(rec.token, tenant, rec.kek_version))
        except InvalidTag:
            raise VaultIntegrityError(f"wrapped DEK failed authentication for {rec.token}") from None

    def open_record(self, rec: Record, tenant: str) -> str:
        """Unseal a record. `tenant` is the caller's tenant, not the stored column."""
        dek = self._unwrap(rec, tenant)
        try:
            pt = AESGCM(dek).decrypt(rec.nonce, rec.ciphertext, data_aad(rec.token, tenant, rec.alg))
        except InvalidTag:
            raise VaultIntegrityError(f"ciphertext failed authentication for {rec.token}") from None
        return pt.decode()

    def open(self, token: str, tenant: str) -> tuple[str, Record]:
        rec = self.get(token, tenant)
        return self.open_record(rec, tenant), rec

    # --- key version handling ---------------------------------------------
    def rewrap(self, to_version: int | None = None) -> int:
        """Re-wrap every DEK not already under `to_version` (default: active).
        Values are never decrypted. Returns the number of records re-wrapped."""
        to_v = self.keyring.active_version if to_version is None else to_version
        self.flush()
        new_kek = AESGCM(self.keyring.kek(to_v))
        rows = self._reader().execute("SELECT * FROM records WHERE kek_version != ?", (to_v,)).fetchall()
        updates = []
        for row in rows:
            rec = Record(*row)
            dek = self._unwrap(rec, rec.tenant)
            wn = secrets.token_bytes(12)
            updates.append((to_v, wn, new_kek.encrypt(wn, dek, wrap_aad(rec.token, rec.tenant, to_v)), rec.token))
        with self._wlock, self.db:
            self.db.executemany(
                "UPDATE records SET kek_version=?, wrap_nonce=?, wrapped_dek=? WHERE token=?", updates
            )
        return len(updates)

    def count_by_version(self) -> dict[int, int]:
        self.flush()
        return dict(self._reader().execute("SELECT kek_version, COUNT(*) FROM records GROUP BY kek_version"))

    def tokens(self) -> list[str]:
        self.flush()
        return [r[0] for r in self._reader().execute("SELECT token FROM records ORDER BY rowid")]
