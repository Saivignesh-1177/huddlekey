"""Token core: ties the unsealed keyring, the sealed vault and the KHIPU ledger together.

A Huddlekey object only exists unsealed. Get one from `Huddlekey.init` (first run) or
`Huddlekey.open` (custodian quorum, or break-glass with the recovery quorum).
`seal()` logs the event and wipes the keyring.

Phase 4: tokenize and detokenize stage their vault record and ledger entry and
return only after the group commit that covers them (khipu.py). With
`defer=True` the caller batches several operations and calls `commit()` once
before acknowledging any of them; the firewall does this per prompt.

`detokenize` here is the in-process primitive. The authorization boundary is
KAUTILYA (kautilya.Gate); the CLI only reaches detokenize through the gate.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import time
from pathlib import Path

from . import hufu, strictjson
from .ff1 import FF1, FF1Error
from .keyring import Keyring, KeyringError, Sealed, UnknownKeyVersion
from .khipu import Khipu
from .metrics import Metrics
from .vault import TokenNotFound, Vault, VaultIntegrityError

ALG_VAULT = "vault/aes-256-gcm"
ALG_FF1 = "ff1/aes-256"
TOKEN_PREFIX = "tok_"


ATTEMPTS = "custody-attempts.jsonl"
UNREADABLE = "custody-attempts.unreadable"


class CommitmentMismatch(Exception):
    """The value that came out does not match the commitment logged when it went in."""


class KeyringRollback(Exception):
    """keyring.sealed is older than a generation the ledger has already recorded."""


def new_vault_token() -> str:
    """160 random bits. No mathematical link to the value."""
    return TOKEN_PREFIX + base64.b32encode(secrets.token_bytes(20)).decode().lower()


class Huddlekey:
    def __init__(self, home: Path | str, durable: bool = True, keyring: Keyring | None = None):
        if keyring is None or keyring.sealed:
            raise Sealed("Huddlekey is sealed: unseal with a custodian quorum (Huddlekey.open)")
        self.home = Path(home)
        self.home.mkdir(parents=True, exist_ok=True)
        self.keyring = keyring
        self.metrics = Metrics()
        self.vault = Vault(self.home / "vault.db", self.keyring)
        self.ledger = Khipu(self.home / "khipu.jsonl", self.keyring, durable=durable)
        # Batched vault inserts commit in parallel with the ledger fsync.
        self.ledger.hooks.append(self.vault.flush)
        self.ledger.on_batch = self._on_batch
        self.metrics.gauge("huddlekey_sealed", "1 if the keyring is sealed (break-glass expiry included).",
                           lambda: 1 if self.keyring.sealed else 0)
        self.metrics.gauge("huddlekey_ledger_entries", "Entries in the KHIPU ledger.", lambda: len(self.ledger.leaves))
        if keyring.generation < self.ledger.kr_gen:
            self.close()
            raise KeyringRollback(f"keyring.sealed is generation {keyring.generation}, the ledger has "
                                  f"seen generation {self.ledger.kr_gen}: an older keyring was restored")

    # --- custody lifecycle --------------------------------------------------
    def _on_batch(self, n: int, seconds: float) -> None:
        self.metrics.observe("huddlekey_ledger_batch_entries", n)
        self.metrics.observe("huddlekey_ledger_commit_seconds", seconds)

    @classmethod
    def init(cls, home: Path | str, t: int = 3, n: int = 5, rt: int = 4, rn: int = 5,
             durable: bool = True, provider=None, provider_mode: str | None = None
             ) -> tuple["Huddlekey", hufu.InitResult]:
        """Create custody (shares, sealed keyring) and write the ledger's genesis entry.
        Phase 4: optionally enroll a key provider (auto or dual, see hufu.init)."""
        res = hufu.init(Path(home), t, n, rt, rn, provider=provider, provider_mode=provider_mode)
        b = cls(home, durable, res.keyring)
        sets = res.manifest["sets"]
        extra = {"key_provider": {"mode": provider_mode, **provider.ref()}} if provider is not None else {}
        b.ledger.append("init", custody={k: sets["custody"][k] for k in ("set_id", "t", "n")},
                        recovery={k: sets["recovery"][k] for k in ("set_id", "t", "n")},
                        ledger_key_fp=res.ledger_key_fp, manifest=res.manifest_sha256,
                        kr_gen=res.keyring.generation, outcome="ok", **extra)
        return b, res

    @classmethod
    def open(cls, home: Path | str, shares: list, durable: bool = True, *, breakglass: bool = False,
             reason: str | None = None, ttl: float | None = None, clock=time.time,
             provider=None) -> "Huddlekey":
        """Unseal with t custodian shares, or break-glass with the recovery quorum.
        Break-glass is written to KHIPU before this returns; if that write fails,
        the keyring is wiped and nothing is handed out.
        Phase 4: with a key provider and no shares, auto-unseal through the kms
        wrap; with shares and a provider, open a custody wrap enrolled in dual mode."""
        home = Path(home)
        if breakglass and not (reason and reason.strip()):
            raise ValueError("break-glass needs a reason; it is written to the ledger")
        auto = provider is not None and not shares and not breakglass
        dual = False
        if provider is not None and not auto and not breakglass:
            try:
                wraps = json.loads((home / hufu.KEYRING).read_text(encoding="utf-8"))["wraps"]
                dual = "outer" in wraps.get("custody", {})
            except (OSError, ValueError, KeyError):
                dual = False
        try:
            if auto:
                kr, used = hufu.unseal_auto(home, provider, clock=clock)
            else:
                kr, used = hufu.unseal(home, [Path(p) for p in shares], breakglass=breakglass,
                                       ttl=ttl, clock=clock, provider=None if breakglass else provider)
        except (hufu.ShareError, KeyringError) as exc:
            if isinstance(exc, KeyringError) and not auto:
                raise
            # No signing key yet, so the failure is queued and signed into KHIPU by
            # the next successful unseal. An auto-unseal failure is queued the same way.
            with open(home / ATTEMPTS, "a", encoding="utf-8") as f:
                f.write(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                    "path": "kms" if auto else "breakglass" if breakglass else "custody",
                                    "error": type(exc).__name__, "bad": getattr(exc, "bad", []),
                                    "presented": len(shares),
                                    **({"provider": f"{provider.name}:{provider.key}"} if auto else {})}) + "\n")
            if auto:
                raise hufu.ShareError(f"auto-unseal failed: {exc}", []) from None
            raise
        try:
            b = cls(home, durable, kr)
            pending = home / ATTEMPTS
            if pending.exists():
                bad = []
                for line in pending.read_bytes().splitlines():
                    if not line.strip():
                        continue
                    try:
                        attempt = strictjson.loads(line)
                    except ValueError:
                        attempt = None
                    if isinstance(attempt, dict):
                        b.ledger.append("unseal-failed", attempt=attempt, outcome="logged")
                    else:
                        bad.append(line + b"\n")
                if bad:
                    # Evidence, not a reason to stay sealed: kept as it was, with its hash on record.
                    kept = b"".join(bad)
                    with open(home / UNREADABLE, "ab") as f:
                        f.write(kept)
                        f.flush()
                        os.fsync(f.fileno())
                    b.ledger.append("unseal-failed", unreadable=UNREADABLE, lines=len(bad),
                                    sha256=hashlib.sha256(kept).hexdigest(), outcome="logged")
                pending.unlink()
            if breakglass:
                b.ledger.append("breakglass", custodians=used, reason=reason.strip(),
                                expires=round(kr.expires_at - clock(), 3), outcome="ok")
            elif auto:
                b.ledger.append("unseal", custodians=[], provider=used[0], via="kms-auto", outcome="ok")
            elif dual:
                b.ledger.append("unseal", custodians=used, provider=f"{provider.name}:{provider.key}",
                                via="kms-dual", outcome="ok")
            else:
                b.ledger.append("unseal", custodians=used, outcome="ok")
        except BaseException:
            kr.wipe()
            raise
        return b

    def seal(self) -> None:
        """Log the seal, wipe every key from memory, close the stores."""
        if not self.keyring.sealed:
            self.ledger.append("seal", mode=self.keyring.mode, outcome="ok")
        self.close()

    def close(self) -> None:
        healthy = self.ledger.broken is None
        try:
            if healthy and not self.keyring.sealed:
                self.commit()   # nothing staged is left behind unsigned
        finally:
            self.keyring.wipe()
            # After a failed commit, staged rows were never acknowledged: drop them.
            self.vault.close(flush=healthy)
            self.ledger.close()

    def commit(self) -> None:
        """Make everything staged so far durable (vault rows and ledger entries).
        Acknowledge deferred operations only after this returns."""
        self.ledger.sync()
        self.vault.flush()

    def enroll_provider(self, provider) -> dict:
        """Phase 4: add an auto-unseal wrap for a key provider and log it."""
        info = self.keyring.enroll_provider(provider)
        self.ledger.append("key-provider", **info, kr_gen=self.keyring.generation, outcome="ok")
        return info

    # --- tokenize ---------------------------------------------------------
    def tokenize(self, value: str, tenant: str = "demo", mode: str = "vault",
                 cls: str = "generic", defer: bool = False, **ctx) -> tuple[str, dict]:
        """`cls` is the token class (pan, email, ...) KAUTILYA policies match on.
        `ctx` (for example via=firewall) goes into the ledger entry. With `defer`
        the token is not durable until `commit()`; do not hand it out before."""
        t0 = time.perf_counter()
        kv = self.keyring.active_version
        commit = self.keyring.commitment(tenant, value)
        if mode == "vault":
            token = new_vault_token()
            self.vault.stage(self.vault.seal_record(token, tenant, ALG_VAULT, value))
            alg = ALG_VAULT
        elif mode == "ff1":
            if not value.isdigit():
                raise FF1Error("ff1 mode takes digits only (radix 10)")
            token = FF1(self.keyring.ff1_key(tenant, kv), 10).encrypt(value, tenant.encode())
            alg = ALG_FF1
        else:
            raise ValueError(f"unknown mode {mode!r}")
        receipt = self.ledger.stage("tokenize", tenant=tenant, token=token, alg=alg, kv=kv,
                                    cls=cls, commit=commit, outcome="ok", **ctx)
        if not defer:
            self.ledger.sync(receipt["seq"])
            self.metrics.observe("huddlekey_op_seconds", time.perf_counter() - t0, "tokenize")
        self.metrics.inc("huddlekey_tokenize_total", mode, "ok")
        return token, receipt

    # --- detokenize -------------------------------------------------------
    def detokenize(self, token: str, tenant: str = "demo", key_version: int | None = None,
                   defer: bool = False, **ctx) -> tuple[str, dict]:
        """Vault tokens carry their key version in the record. FF1 tokens cannot
        carry metadata without breaking the format, so the caller supplies the
        version (default: active). `ctx` (caller, decision seq) goes into the ledger."""
        t0 = time.perf_counter()
        try:
            if token.startswith(TOKEN_PREFIX):
                value, rec = self.vault.open(token, tenant)
                alg, kv = rec.alg, rec.kek_version
            else:
                if (tenant, token) not in self.ledger.commits:
                    # Refuse to act as a free FF1 decryption oracle for strings we never issued.
                    raise TokenNotFound(token)
                kv = self.keyring.active_version if key_version is None else key_version
                alg = ALG_FF1
                value = FF1(self.keyring.ff1_key(tenant, kv), 10).decrypt(token, tenant.encode())
            commit = self.keyring.commitment(tenant, value)
            expected = self.ledger.commits.get((tenant, token))
            if expected is not None and expected != commit:
                raise CommitmentMismatch(f"{token}: output does not match the tokenize commitment "
                                         f"(wrong key version for an FF1 token?)")
        except (VaultIntegrityError, TokenNotFound, UnknownKeyVersion, FF1Error, CommitmentMismatch) as exc:
            # Failures are evidence too: they go in the ledger before the error surfaces.
            self.ledger.append("detokenize", tenant=tenant, token=token, outcome=type(exc).__name__, **ctx)
            self.metrics.inc("huddlekey_detokenize_total", type(exc).__name__)
            raise
        receipt = self.ledger.stage("detokenize", tenant=tenant, token=token, alg=alg, kv=kv,
                                    commit=commit, outcome="ok", **ctx)
        if not defer:
            self.ledger.sync(receipt["seq"])
            self.metrics.observe("huddlekey_op_seconds", time.perf_counter() - t0, "detokenize")
        self.metrics.inc("huddlekey_detokenize_total", "ok")
        return value, receipt

    # --- key versions -----------------------------------------------------
    def rotate(self) -> tuple[int, int]:
        """New KEK version, then re-wrap every DEK under it. Values are untouched."""
        new = self.keyring.rotate()
        n = self.vault.rewrap(new)
        self.ledger.append("rotate", kv=new, rewrapped=n, kr_gen=self.keyring.generation, outcome="ok")
        return new, n

    def retire(self, version: int) -> None:
        in_use = self.vault.count_by_version().get(version, 0)
        if in_use:
            raise ValueError(f"KEK v{version} still wraps {in_use} records; rotate first")
        self.keyring.retire(version)
        self.ledger.append("retire", kv=version, kr_gen=self.keyring.generation, outcome="ok")

    # --- KAUTILYA administration ---------------------------------------------
    def add_caller(self, caller_id: str, role: str, tenant: str) -> bytes:
        """Register an API caller. The HMAC key is stored only inside the sealed
        keyring; the returned copy is the caller's."""
        key = self.keyring.add_caller(caller_id, role, tenant)
        self.ledger.append("caller-add", caller=caller_id, role=role, tenant=tenant,
                           kr_gen=self.keyring.generation, outcome="ok")
        return key

    def load_policy(self, src: Path | str) -> str:
        """Validate a policy file, copy it into home, pin its SHA-256 in the sealed
        keyring and log it. Returns the hash."""
        import hashlib
        from .kautilya import POLICY_FILE, parse_policy
        raw = Path(src).read_bytes()
        pol = parse_policy(raw)
        digest = hashlib.sha256(raw).hexdigest()
        (self.home / POLICY_FILE).write_bytes(raw)
        self.keyring.pin_policy(digest)
        self.ledger.append("policy", sha256=digest, rules=[r["id"] for r in pol["rules"]],
                           kr_gen=self.keyring.generation, outcome="ok")
        return digest

    def load_firewall_config(self, src: Path | str) -> str:
        """Phase 3: validate an AI firewall config, copy it into home, pin its
        SHA-256 in the sealed keyring and log it. Turning a detector off is then
        a quorum operation that leaves a ledger entry."""
        import hashlib
        from .detect import CONFIG_FILE, Detector
        raw = Path(src).read_bytes()
        cfg = Detector.parse_config(raw)
        digest = hashlib.sha256(raw).hexdigest()
        (self.home / CONFIG_FILE).write_bytes(raw)
        self.keyring.pin_firewall(digest)
        self.ledger.append("firewall-config", sha256=digest, enabled=sorted(cfg["enabled"]),
                           kr_gen=self.keyring.generation, outcome="ok")
        return digest


Bulla = Huddlekey   # deprecated name from before the rename, removed in the next release
