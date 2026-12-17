"""HUFU: threshold custody for the keyring root keys.

A hufu was a bronze tally split in two. An order to move troops was valid only
when the court's half matched the commander's half, and the Du tally set a
threshold (more than 50 soldiers) above which the halves had to meet. Here the
halves become Shamir shares and the threshold becomes t-of-n.

Two independent share sets protect the same keyring data key (see keyring.py):

  custody   RK,  default 3-of-5 custodians   normal unseal
  recovery  RRK, default 4-of-5, and always  break-glass: logged to KHIPU before
            a higher quorum than custody     the keyring is handed out, and the
                                             session expires on its own

Neither root key is ever written to disk whole. Each share file holds one
custodian's (x, y). The public manifest `custody.json` records, per share, a
SHA-256 commitment over (set name, set id, x, y), plus a key check value for
the reconstructed root. A flipped bit, a share from an old set, a share from
the other set or a made-up share is caught and named before interpolation.
If someone edits the manifest as well, the key check value or the keyring's
AES-GCM tag still fails, just without naming the share.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import shamir, strictjson
from .keyring import Keyring, b64, enc, public_key_fp, unb64

SHARE_FORMAT = "bulla-share/1"
MANIFEST_FORMAT = "bulla-custody/1"
MANIFEST = "custody.json"
KEYRING = "keyring.sealed"
BREAKGLASS_TTL = 900.0  # seconds

SETS = {"custody": ("custodian", "custodians"), "recovery": ("recovery", "recovery")}


class ShareError(Exception):
    """One or more shares are invalid. `bad` names them."""

    def __init__(self, msg: str, bad: list[str] | None = None):
        super().__init__(msg)
        self.bad = bad or []


class QuorumError(ShareError):
    """Fewer valid shares than the threshold."""


@dataclass
class Share:
    path: Path
    set_name: str
    set_id: str
    custodian: str
    x: int
    t: int
    n: int
    y: bytes


@dataclass
class InitResult:
    keyring: Keyring
    custody_shares: list[Path]
    recovery_shares: list[Path]
    ledger_key_fp: str
    manifest_sha256: str
    manifest: dict = field(default_factory=dict)


def share_commitment(set_name: str, set_id: str, x: int, y: bytes) -> str:
    return hashlib.sha256(enc("bulla/share/v1", set_name, set_id, x, y)).hexdigest()


def key_check_value(root: bytes, set_name: str, set_id: str) -> str:
    return hmac.new(bytes(root), enc("bulla/kcv/v1", set_name, set_id), hashlib.sha256).hexdigest()


def load_manifest(home: Path) -> dict:
    return json.loads((Path(home) / MANIFEST).read_text(encoding="utf-8"))


def manifest_sha256(home: Path) -> str:
    return hashlib.sha256((Path(home) / MANIFEST).read_bytes()).hexdigest()


# --- init ----------------------------------------------------------------
def init(home: Path, t: int = 3, n: int = 5, rt: int = 4, rn: int = 5, provider=None,
         provider_mode: str | None = None) -> InitResult:
    """`provider` (Phase 4): with provider_mode "auto" the provider also gets a
    wrap of the KDK and can unseal alone; with "dual" the custody wrap is put
    behind the provider, so a custody unseal needs the shares and the provider.
    The recovery set never depends on the provider."""
    if (provider is None) != (provider_mode is None) or provider_mode not in (None, "auto", "dual"):
        raise ValueError("provider and provider_mode (auto or dual) go together")
    home = Path(home)
    if (home / KEYRING).exists():
        raise FileExistsError(f"{home / KEYRING} already exists; refusing to overwrite custody")
    if not 2 <= t <= n:
        raise ValueError("custody needs 2 <= t <= n")
    if not t < rt <= rn:
        raise ValueError("recovery quorum must be higher than the custody quorum (t < rt <= rn)")
    home.mkdir(parents=True, exist_ok=True)
    kr = Keyring.new(home / KEYRING)
    pub = kr.ledger_public_key
    manifest = {"format": MANIFEST_FORMAT, "ledger_public_key": pub.hex(),
                "ledger_key_fp": public_key_fp(pub), "sets": {}}
    wraps, paths = {}, {}
    for set_name, tt, nn in (("custody", t, n), ("recovery", rt, rn)):
        prefix, folder = SETS[set_name]
        root = bytearray(secrets.token_bytes(32))
        set_id = secrets.token_hex(8)
        (home / folder).mkdir(exist_ok=True)
        commitments, out = {}, []
        for x, y in shamir.split(bytes(root), tt, nn):
            name = f"{prefix}-{x}"
            p = home / folder / f"{name}.share"
            p.write_text(json.dumps({"format": SHARE_FORMAT, "set": set_name, "set_id": set_id,
                                     "custodian": name, "x": x, "t": tt, "n": nn, "y": b64(y)},
                                    indent=2), encoding="utf-8")
            commitments[str(x)] = share_commitment(set_name, set_id, x, y)
            out.append(p)
        manifest["sets"][set_name] = {"set_id": set_id, "t": tt, "n": nn, "commitments": commitments,
                                      "kcv": key_check_value(root, set_name, set_id)}
        wraps[set_name] = kr.wrap_kdk(set_name, set_id, root)
        for i in range(len(root)):
            root[i] = 0
        paths[set_name] = out
    if provider_mode == "dual":
        wraps["custody"] = Keyring.dual_wrap(provider, wraps["custody"])
    elif provider_mode == "auto":
        wraps["kms"] = kr.kms_wrap(provider)
    kr.save(wraps)
    (home / MANIFEST).write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return InitResult(kr, paths["custody"], paths["recovery"], manifest["ledger_key_fp"],
                      manifest_sha256(home), manifest)


# --- shares --------------------------------------------------------------
def load_share(path: Path) -> Share:
    path = Path(path)
    try:
        d = strictjson.loads(path.read_text(encoding="utf-8"))
        if not isinstance(d, dict) or d.get("format") != SHARE_FORMAT:
            raise ValueError("format")
        names, nums = [d[k] for k in ("set", "set_id", "custodian")], [d[k] for k in ("x", "t", "n")]
        if not all(isinstance(v, str) for v in names) or not all(type(v) is int for v in nums):
            raise TypeError("field type")
        return Share(path, *names, *nums, bytes(unb64(d["y"])))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise ShareError(f"{path.name}: not a readable share file ({exc.__class__.__name__})",
                         [path.name]) from None


def check_shares(manifest: dict, set_name: str, share_paths: list[Path]) -> list[Share]:
    """Validate every presented share against the manifest. Raise ShareError naming
    every bad share, or QuorumError if the valid ones are fewer than t."""
    ms = manifest["sets"][set_name]
    good: list[Share] = []
    bad: list[str] = []
    problems: list[str] = []
    seen: set[int] = set()
    for p in share_paths:
        try:
            s = load_share(p)
        except ShareError as exc:
            bad += exc.bad
            problems.append(str(exc))
            continue
        who = f"{s.custodian} (x={s.x})"
        if s.set_name != set_name:
            msg = f"{who}: is a {s.set_name} share; this unseal needs {set_name} shares"
        elif s.set_id != ms["set_id"]:
            msg = f"{who}: belongs to share set {s.set_id}, current set is {ms['set_id']} (old or foreign share)"
        elif str(s.x) not in ms["commitments"]:
            msg = f"{who}: no commitment for this x in the manifest (made-up share)"
        elif not hmac.compare_digest(share_commitment(set_name, s.set_id, s.x, s.y),
                                     ms["commitments"][str(s.x)]):
            msg = f"{who}: does not match its commitment (corrupted or forged)"
        elif s.x in seen:
            msg = f"{who}: duplicate share, the same custodian counted twice"
        else:
            seen.add(s.x)
            good.append(s)
            continue
        bad.append(s.custodian)
        problems.append(msg)
    if problems:
        raise ShareError("; ".join(problems), bad)
    if len(good) < ms["t"]:
        raise QuorumError(f"{len(good)} of {ms['t']} {set_name} shares presented; quorum not met")
    return good


def unseal(home: Path, share_paths: list[Path], *, breakglass: bool = False,
           ttl: float | None = None, clock=time.time, provider=None) -> tuple[Keyring, list[str]]:
    """Reconstruct the root key in memory, open the sealed keyring, zero the root.
    Returns the unsealed keyring and the custodian names that took part."""
    home = Path(home)
    manifest = load_manifest(home)
    set_name = "recovery" if breakglass else "custody"
    ms = manifest["sets"][set_name]
    good = check_shares(manifest, set_name, share_paths)
    root = bytearray(shamir.combine([(s.x, s.y) for s in good[: ms["t"]]]))
    try:
        if not hmac.compare_digest(key_check_value(root, set_name, ms["set_id"]), ms["kcv"]):
            raise ShareError("reconstructed root key fails the key check value "
                             "(manifest or shares altered together)")
        if breakglass and ttl is None:
            ttl = BREAKGLASS_TTL
        expires = clock() + ttl if ttl is not None else None
        kr = Keyring.open_sealed(home / KEYRING, set_name, ms["set_id"], bytes(root),
                                 mode="breakglass" if breakglass else "custody",
                                 expires_at=expires, clock=clock, provider=provider)
    finally:
        for i in range(len(root)):
            root[i] = 0
    if kr.ledger_public_key.hex() != manifest["ledger_public_key"]:
        kr.wipe()
        raise ShareError("keyring ledger key does not match the custody manifest")
    return kr, [s.custodian for s in good[: ms["t"]]]


def unseal_auto(home: Path, provider, clock=time.time) -> tuple[Keyring, list[str]]:
    """Phase 4 auto-unseal: the key provider alone opens the keyring through the
    kms wrap. No shares; the ledger entry names the provider and key instead."""
    home = Path(home)
    manifest = load_manifest(home)
    kr = Keyring.open_sealed(home / KEYRING, "kms", None, provider=provider, mode="kms", clock=clock)
    if kr.ledger_public_key.hex() != manifest["ledger_public_key"]:
        kr.wipe()
        raise ShareError("keyring ledger key does not match the custody manifest")
    return kr, [f"{provider.name}:{provider.key}"]
