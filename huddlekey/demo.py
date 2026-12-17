"""End-to-end demo.

Part A (Phase 1): seal sample data, then tamper with the vault and the ledger.
Part B (Phase 2): attack HUFU custody and the KAUTILYA policy gate, and try to
rewrite the ledger while holding the sealed keyring file and one custodian share.
Part C (Phase 3): the AI data firewall, RAG, the tool guard and injection attacks.
Part D (Phase 4): bring your own KMS, group commit, obfuscated values, service endpoints.
"""

from __future__ import annotations

import json
import sqlite3
import tempfile
import time
from pathlib import Path

from . import merkle
from .core import Huddlekey
from .khipu import Khipu, _canon, _chain, GENESIS
from .vault import VaultIntegrityError
from . import demo_phase2

# Public test values only: card-network test PANs and a reserved example.com address.
SAMPLES = [
    ("4111111111111111", "vault"),
    ("5555555555554444", "vault"),
    ("378282246310005", "vault"),
    ("test.user@example.com", "vault"),
    ("4111111111111111", "ff1"),
]


def _say(msg: str = "") -> None:
    print(msg, flush=True)


def _ms(t0: float) -> str:
    return f"{(time.perf_counter() - t0) * 1000:.2f} ms"


def _report(rep) -> None:
    status = "OK" if rep.ok else "FAIL"
    _say(f"  verify: {status}  entries={rep.size}  root={rep.root[:16]}...  ({rep.seconds * 1000:.2f} ms)")
    for p in rep.problems[:4]:
        _say(f"    - {p}")


def forge_rehash(path: Path) -> None:
    """What an attacker without the keyring can do: edit, then recompute every
    leaf and chain hash so the file is internally consistent again."""
    prev = GENESIS
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        e = json.loads(line)
        body = {k: v for k, v in e.items() if k not in ("leaf", "chain")}
        body["prev"] = prev
        lh = merkle.leaf_hash(_canon(body))
        prev = _chain(prev, lh)
        out.append(json.dumps({**body, "leaf": lh.hex(), "chain": prev}, sort_keys=True))
    path.write_text("\n".join(out) + "\n", encoding="utf-8", newline="\n")


def run(home: Path | None = None) -> int:
    tmp = None
    if home is None:
        tmp = tempfile.TemporaryDirectory(prefix="huddlekey-demo-")
        home = Path(tmp.name)
    label = "a temporary directory" if tmp else str(home)
    try:
        b, _ = Huddlekey.init(home / "phase1")
        try:
            rc_a = _run(b, home / "phase1", label)
        finally:
            b.close()
        rc_b = demo_phase2.run(home / "phase2")
        from . import demo_phase3
        rc_c = demo_phase3.run(home / "phase3")
        from . import demo_phase4
        rc_d = demo_phase4.run(home / "phase4")
        ok = rc_a == rc_b == rc_c == rc_d == 0
        _say(f"\nOverall: {'every attack in parts A, B, C and D was stopped or detected' if ok else 'SOMETHING WAS MISSED'}")
        return 0 if ok else 1
    finally:
        if tmp is not None:
            try:
                tmp.cleanup()
            except OSError:
                pass  # Windows can hold the SQLite WAL briefly; temp dir is harmless


def _run(b: Huddlekey, home: Path, label: str) -> int:
    _say(f"Huddlekey demo  (home: {label})")
    _say("\nPart A: Phase 1 tamper demo (custody 3-of-5 initialized and unsealed first)")
    _say("\n[1] Seal: tokenize sample data (public test PANs, example.com address)")
    issued = []
    for value, mode in SAMPLES:
        t0 = time.perf_counter()
        token, receipt = b.tokenize(value, tenant="acme", mode=mode)
        issued.append((value, token, receipt))
        _say(f"  {mode:5}  {value:<22} -> {token}   seq={receipt['seq']}  ({_ms(t0)})")

    _say("\n[2] Open: detokenize every token and compare")
    for value, token, _ in issued:
        t0 = time.perf_counter()
        out, _ = b.detokenize(token, tenant="acme")
        _say(f"  {token[:24]:<24} -> {out:<22} match={out == value}  ({_ms(t0)})")
    _report(b.ledger.verify())

    _say("\n[3] Key versions: rotate the KEK (re-wrap DEKs only)")
    t0 = time.perf_counter()
    new_v, n = b.rotate()
    _say(f"  active KEK is now v{new_v}; re-wrapped {n} records ({_ms(t0)})")
    out, _ = b.detokenize(issued[0][1], tenant="acme")
    _say(f"  detokenize after rotation: {out} match={out == issued[0][0]}")
    _say(f"  records by KEK version: {b.vault.count_by_version()}")

    _say("\n[4] Tamper with the vault: flip one bit in a sealed ciphertext")
    victim = issued[1][1]
    db = sqlite3.connect(str(home / "vault.db"))
    (ct,) = db.execute("SELECT ciphertext FROM records WHERE token=?", (victim,)).fetchone()
    flipped = bytes([ct[0] ^ 0x01]) + ct[1:]
    with db:
        db.execute("UPDATE records SET ciphertext=? WHERE token=?", (flipped, victim))
    try:
        b.detokenize(victim, tenant="acme")
        _say("  NOT DETECTED")
        vault_ok = False
    except VaultIntegrityError as exc:
        _say(f"  detected: VaultIntegrityError: {exc}")
        vault_ok = True

    _say("  and re-home a record to another tenant by editing the tenant column")
    other = issued[2][1]
    with db:
        db.execute("UPDATE records SET tenant='evil-corp' WHERE token=?", (other,))
    db.close()
    try:
        b.detokenize(other, tenant="evil-corp")
        _say("  NOT DETECTED")
        vault_ok = False
    except VaultIntegrityError as exc:
        _say(f"  detected: VaultIntegrityError: {exc}")
    _say("  both failed attempts were written to the ledger:")
    for e in b.ledger.entries()[-2:]:
        _say(f"    seq={e['seq']} op={e['op']} outcome={e['outcome']}")
    _report(b.ledger.verify())
    led = b.ledger
    checkpoint = {"seq": led.frontier.size - 1, "leaf": led.leaves[-1].hex(),
                  "size": led.frontier.size, "root": led.frontier.root().hex()}
    _say(f"  an auditor copies the tree head: size={checkpoint['size']} root={checkpoint['root'][:16]}...")

    _say("\n[5] Tamper with the ledger: rewrite a failure as a success")
    path = home / "khipu.jsonl"
    lines = path.read_text(encoding="utf-8").splitlines()
    idx = next(i for i, l in enumerate(lines) if '"outcome": "VaultIntegrityError"' in l)
    lines[idx] = lines[idx].replace('"outcome": "VaultIntegrityError"', '"outcome": "ok"')
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    rep1 = Khipu(path, public_key=b.keyring.ledger_public_key).verify()
    _report(rep1)

    _say("\n[6] Same edit, and the attacker recomputes every leaf and chain hash")
    forge_rehash(path)
    forged = Khipu(path, public_key=b.keyring.ledger_public_key)
    rep2 = forged.verify()
    _report(rep2)
    receipt_ok = forged.check_receipt(checkpoint)
    _say(f"  auditor's copied tree head (size={checkpoint['size']}) consistent with the forged log: {receipt_ok}")

    ok = vault_ok and not rep1.ok and not rep2.ok and not receipt_ok
    _say(f"\nPart A result: {'all tampering detected' if ok else 'SOMETHING WAS MISSED'}")
    return 0 if ok else 1
