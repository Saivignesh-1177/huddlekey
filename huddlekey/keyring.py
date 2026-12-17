"""Unsealed keyring: the keys Huddlekey needs while it is running, held in memory only.

Phase 1 kept these in a plain JSON file. Phase 2 keeps them in `keyring.sealed`:

  keyring.sealed = {
    wraps: { custody:  AES-256-GCM(RK,  KDK, AAD = "bulla/kdk/v1" | "custody"  | set_id),
             recovery: AES-256-GCM(RRK, KDK, AAD = "bulla/kdk/v1" | "recovery" | set_id) },
    body:  AES-256-GCM(KDK, keyring JSON, AAD = "bulla/keyring/v2" | generation)
  }

RK and RRK exist only as Shamir shares (see hufu.py). KDK is a random keyring
data key; it lets either unseal path open and re-save the same keyring without
the other root key. The body holds the versioned KEKs, the commitment key, the
Ed25519 ledger signing key, caller API keys and the pinned policy hash.

Phase 4 adds key providers (kms.py). A provider can hold a third wrap of the
KDK (`wraps.kms`, "auto" mode: the provider alone unseals, as with Vault or
OpenBao auto-unseal), or wrap the custody wrap itself ("dual" mode: the
custody path needs the share quorum and the provider). The recovery wrap is
never put behind a provider, so losing the cloud account or the HSM does not
lose the data: break-glass still works with four recovery shares.

Secrets are decoded into bytearrays so `wipe()` can zero them. That is best
effort: `cryptography` and the interpreter make their own copies, and Python
gives no way to scrub those.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

FORMAT = "bulla-keyring/2"


class UnknownKeyVersion(LookupError):
    """Requested key version is unknown or retired."""


class Sealed(RuntimeError):
    """The keyring is sealed (never unsealed, wiped, or its break-glass window expired)."""


class KeyringError(Exception):
    """The sealed keyring could not be opened with the reconstructed key."""


def enc(*fields) -> bytes:
    """Length-prefixed concatenation, so field boundaries cannot shift."""
    out = bytearray()
    for f in fields:
        b = f if isinstance(f, (bytes, bytearray)) else str(f).encode()
        out += len(b).to_bytes(4, "big") + b
    return bytes(out)


def b64(b: bytes) -> str:
    return base64.b64encode(bytes(b)).decode()


def unb64(s: str) -> bytearray:
    return bytearray(base64.b64decode(s))


def kdk_aad(set_name: str, set_id: str) -> bytes:
    return enc("bulla/kdk/v1", set_name, set_id)


def public_key_fp(pub: bytes) -> str:
    """Short fingerprint an auditor can pin: first 16 bytes of SHA-256, hex."""
    return hashlib.sha256(b"bulla/ledger-key/v1" + pub).hexdigest()[:32]


def _zero(b: bytearray | None) -> None:
    if b is not None:
        for i in range(len(b)):
            b[i] = 0


class Keyring:
    def __init__(self, path: Path, body: dict, kdk: bytearray, generation: int, *,
                 mode: str = "custody", expires_at: float | None = None, clock=time.time):
        self.path = Path(path)
        self.generation = generation
        self.mode = mode
        self.expires_at = expires_at
        self._clock = clock
        self._kdk = kdk
        self._active = int(body["active"])
        self._keks = {int(v): unb64(k) for v, k in body["keks"].items()}
        self._commit = unb64(body["commit_key"])
        self._ledger_sk = unb64(body["ledger_sk"])
        self._callers = {cid: {"role": c["role"], "tenant": c["tenant"], "key": unb64(c["key"])}
                         for cid, c in body.get("callers", {}).items()}
        self.policy_sha256: str | None = body.get("policy_sha256")
        self.firewall_sha256: str | None = body.get("firewall_sha256")
        self._signer = Ed25519PrivateKey.from_private_bytes(bytes(self._ledger_sk))
        self._wiped = False

    # --- lifecycle --------------------------------------------------------
    @classmethod
    def new(cls, path: Path) -> "Keyring":
        sk = Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
        body = {"active": 1, "keks": {"1": b64(secrets.token_bytes(32))},
                "commit_key": b64(secrets.token_bytes(32)), "ledger_sk": b64(sk), "callers": {}}
        return cls(path, body, bytearray(secrets.token_bytes(32)), 0)

    @classmethod
    def open_sealed(cls, path: Path, set_name: str, set_id: str | None, root_key: bytes | None = None, *,
                    provider=None, **kw) -> "Keyring":
        """Open with a root key rebuilt from shares (custody or recovery), or with a
        key provider alone (set "kms"). A custody wrap enrolled in dual mode needs both."""
        from .kms import KeyProviderError, LocalProvider
        f = json.loads(Path(path).read_text(encoding="utf-8"))
        if f.get("format") != FORMAT:
            raise KeyringError(f"unexpected keyring format {f.get('format')!r}")
        w = f["wraps"].get(set_name)
        if w is None:
            raise KeyringError(f"keyring has no {set_name} wrap (no key provider enrolled?)")
        if set_id is None:
            set_id = w["set_id"]
        if w["set_id"] != set_id:
            raise KeyringError(f"{set_name} shares belong to set {set_id}, keyring expects {w['set_id']}")
        try:
            if set_name == "kms":
                if provider is None:
                    raise KeyringError("the kms wrap needs a key provider")
                kdk = provider.unwrap(w["blob"], kdk_aad("kms", set_id))
            else:
                if "outer" in w:
                    # dual control: the custody wrap is itself wrapped by the provider
                    if provider is None:
                        raise KeyringError(f"the {set_name} wrap is enrolled in dual mode with "
                                           f"{w['outer'].get('provider')}; unseal needs that key provider too")
                    w = json.loads(bytes(provider.unwrap(w["outer"], kdk_aad(set_name + "/outer", set_id))))
                kdk = LocalProvider(root_key).unwrap(w, kdk_aad(set_name, set_id))
        except InvalidTag:
            raise KeyringError("reconstructed root key does not open the sealed keyring") from None
        except KeyProviderError as exc:
            raise KeyringError(f"key provider could not open the keyring: {exc}") from None
        gen = int(f["generation"])
        try:
            pt = AESGCM(bytes(kdk)).decrypt(unb64(f["nonce"]), bytes(unb64(f["ct"])),
                                            enc("bulla/keyring/v2", gen))
        except InvalidTag:
            _zero(kdk)
            raise KeyringError("sealed keyring body failed authentication") from None
        body = json.loads(pt)
        return cls(path, body, kdk, gen, **kw)

    def wrap_kdk(self, set_name: str, set_id: str, root_key: bytes) -> dict:
        from .kms import LocalProvider
        self._live()
        return {"set_id": set_id, **LocalProvider(root_key).wrap(self._kdk, kdk_aad(set_name, set_id))}

    def providers(self) -> dict:
        """Which key providers the sealed file has enrolled (non-secret refs)."""
        wraps = json.loads(self.path.read_text(encoding="utf-8"))["wraps"]
        out = {}
        if "kms" in wraps:
            out["auto"] = {k: v for k, v in wraps["kms"]["blob"].items() if k in ("provider", "key", "mount", "token")}
        if "outer" in wraps.get("custody", {}):
            out["dual"] = {k: v for k, v in wraps["custody"]["outer"].items()
                           if k in ("provider", "key", "mount", "token")}
        return out

    def kms_wrap(self, provider) -> dict:
        """auto mode: a wrap of the KDK that the provider alone can open. It is
        unwrapped once before it is returned, so a provider that can encrypt but
        not decrypt (a key policy mistake) is caught before anything is saved."""
        self._live()
        set_id = secrets.token_hex(8)
        aad = kdk_aad("kms", set_id)
        blob = provider.wrap(self._kdk, aad)
        check = provider.unwrap(blob, aad)
        ok = hmac.compare_digest(bytes(check), bytes(self._kdk))
        _zero(check)
        if not ok:
            raise ValueError("key provider round trip failed; nothing was saved")
        return {"set_id": set_id, "blob": blob}

    @staticmethod
    def dual_wrap(provider, custody_wrap: dict) -> dict:
        """dual mode: wrap the custody wrap itself, so the custody path needs the
        share quorum and the provider. Only at init: if a plain custody wrap had
        ever been written, a saved copy of it would open the same KDK and bypass
        the provider."""
        inner = json.dumps({"nonce": custody_wrap["nonce"], "ct": custody_wrap["ct"]}).encode()
        aad = kdk_aad("custody/outer", custody_wrap["set_id"])
        outer = provider.wrap(inner, aad)
        if bytes(provider.unwrap(outer, aad)) != inner:
            raise ValueError("key provider round trip failed; nothing was saved")
        return {"set_id": custody_wrap["set_id"], "outer": outer}

    def enroll_provider(self, provider) -> dict:
        """Add an auto-unseal wrap to an existing keyring. Dual mode cannot be added
        later (see dual_wrap); it is an init option."""
        self._live()
        wraps = json.loads(self.path.read_text(encoding="utf-8"))["wraps"]
        if "kms" in wraps or "outer" in wraps["custody"]:
            raise ValueError(f"a key provider is already enrolled ({self.providers()}); one at a time")
        wraps["kms"] = self.kms_wrap(provider)
        self.save(wraps)
        return {"mode": "auto", **provider.ref()}

    def _body(self) -> dict:
        return {"active": self._active,
                "keks": {str(v): b64(k) for v, k in self._keks.items()},
                "commit_key": b64(self._commit), "ledger_sk": b64(self._ledger_sk),
                "callers": {cid: {"role": c["role"], "tenant": c["tenant"], "key": b64(c["key"])}
                            for cid, c in self._callers.items()},
                "policy_sha256": self.policy_sha256, "firewall_sha256": self.firewall_sha256}

    def save(self, wraps: dict | None = None) -> None:
        """Re-encrypt the body under the KDK with generation + 1. Wraps are kept."""
        self._live()
        if wraps is None:
            wraps = json.loads(self.path.read_text(encoding="utf-8"))["wraps"]
        self.generation += 1
        nonce = secrets.token_bytes(12)
        ct = AESGCM(bytes(self._kdk)).encrypt(nonce, json.dumps(self._body()).encode(),
                                              enc("bulla/keyring/v2", self.generation))
        out = {"format": FORMAT, "generation": self.generation, "wraps": wraps,
               "nonce": b64(nonce), "ct": b64(ct)}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(out, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)

    def wipe(self) -> None:
        """Seal: zero every secret this object holds and refuse further use."""
        for k in self._keks.values():
            _zero(k)
        for c in self._callers.values():
            _zero(c["key"])
        _zero(self._commit)
        _zero(self._ledger_sk)
        _zero(self._kdk)
        self._keks.clear()
        self._callers.clear()
        self._signer = None
        self._wiped = True

    @property
    def sealed(self) -> bool:
        if not self._wiped and self.expires_at is not None and self._clock() >= self.expires_at:
            self.wipe()
        return self._wiped

    def _live(self) -> None:
        if self.sealed:
            why = "the session window expired" if self.expires_at is not None else "the keyring is sealed"
            raise Sealed(f"{why}; unseal again with a quorum of shares")

    # --- KEK versions -----------------------------------------------------
    @property
    def active_version(self) -> int:
        self._live()
        return self._active

    def versions(self) -> list[int]:
        self._live()
        return sorted(self._keks)

    def kek(self, version: int) -> bytes:
        self._live()
        try:
            return bytes(self._keks[int(version)])
        except KeyError:
            raise UnknownKeyVersion(f"KEK version {version} is unknown or retired") from None

    def rotate(self) -> int:
        self._live()
        new = max(self._keks) + 1
        self._keks[new] = bytearray(secrets.token_bytes(32))
        self._active = new
        self.save()
        return new

    def retire(self, version: int) -> None:
        self._live()
        if version == self._active:
            raise ValueError("cannot retire the active KEK version")
        _zero(self._keks.pop(int(version), None))
        self.save()

    # --- derived keys -----------------------------------------------------
    def ff1_key(self, tenant: str, version: int) -> bytes:
        """Per-tenant FF1 key derived from a KEK version with HKDF-SHA256."""
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                    info=b"bulla/ff1/v1/" + tenant.encode()).derive(self.kek(version))

    def commitment(self, tenant: str, value: str) -> str:
        """Keyed commitment to a value. Keyed because a plain hash of a PAN can be
        brute-forced from the small PAN space."""
        self._live()
        msg = len(tenant).to_bytes(2, "big") + tenant.encode() + value.encode()
        return hmac.new(bytes(self._commit), msg, hashlib.sha256).hexdigest()

    # --- ledger signing ---------------------------------------------------
    def sign_head(self, msg: bytes) -> str:
        self._live()
        return self._signer.sign(msg).hex()

    @property
    def ledger_public_key(self) -> bytes:
        self._live()
        return self._signer.public_key().public_bytes(serialization.Encoding.Raw,
                                                      serialization.PublicFormat.Raw)

    # --- callers and policy (KAUTILYA) ------------------------------------
    def add_caller(self, caller_id: str, role: str, tenant: str) -> bytes:
        self._live()
        key = secrets.token_bytes(32)
        self._callers[caller_id] = {"role": role, "tenant": tenant, "key": bytearray(key)}
        self.save()
        return key

    def caller(self, caller_id: str) -> dict | None:
        self._live()
        return self._callers.get(caller_id)

    def callers(self) -> dict[str, tuple[str, str]]:
        self._live()
        return {cid: (c["role"], c["tenant"]) for cid, c in self._callers.items()}

    def pin_policy(self, sha256_hex: str) -> None:
        self._live()
        self.policy_sha256 = sha256_hex
        self.save()

    def pin_firewall(self, sha256_hex: str) -> None:
        """Phase 3: the AI firewall's detection config is pinned like the policy."""
        self._live()
        self.firewall_sha256 = sha256_hex
        self.save()
