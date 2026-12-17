"""Demo part B: attack HUFU custody and the KAUTILYA gate, then try to rewrite the
ledger while holding the sealed keyring file and one custodian share.

Every check prints PASS (the attack was stopped or detected) or FAIL.
"""

from __future__ import annotations

import base64
import calendar
import json
import shutil
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import hufu, merkle, shamir
from .core import Huddlekey
from .kautilya import Gate, approve, make_request
from .keyring import Keyring, KeyringError, Sealed, public_key_fp
from .khipu import HEAD_DOMAIN, Khipu, _canon

POLICY = Path(__file__).resolve().parent.parent / "examples" / "policy.json"
CALLERS = [("support-1", "support", "acme"), ("settle-1", "settlement", "acme"),
           ("risk-1", "risk", "acme"), ("fraud-1", "fraud", "acme"), ("globex-1", "support", "globex")]


def _say(msg: str = "") -> None:
    print(msg, flush=True)


class Score:
    def __init__(self):
        self.results: list[bool] = []

    def check(self, passed: bool, what: str, detail: str = "") -> None:
        self.results.append(bool(passed))
        _say(f"  {'PASS' if passed else 'FAIL'}  {what}" + (f"  [{detail}]" if detail else ""))


def _expect_raise(fn, exc_type):
    try:
        fn()
    except exc_type as exc:
        return exc
    except Exception as exc:  # noqa: BLE001
        return exc if isinstance(exc, exc_type) else None
    return None


def run(home: Path) -> int:
    from .demo import forge_rehash
    home.mkdir(parents=True, exist_ok=True)
    sc = Score()
    _say("\n" + "=" * 72)
    _say("Part B: Phase 2, split key custody (HUFU) and the policy gate (KAUTILYA)")

    _say("\n[7] Init custody: root keys split, nothing whole on disk")
    t0 = time.perf_counter()
    b, res = Huddlekey.init(home)
    _say(f"  custody 3-of-5: {', '.join(p.stem for p in res.custody_shares)}")
    _say(f"  recovery 4-of-5 (break-glass): {', '.join(p.stem for p in res.recovery_shares)}")
    _say(f"  ledger signing key: Ed25519, fingerprint {res.ledger_key_fp} (the auditor pins this)")
    pinned = res.ledger_key_fp
    kek_b = b.keyring.kek(1)
    b.seal()
    _say(f"  init + seal took {(time.perf_counter() - t0) * 1000:.1f} ms")
    leaked = [p.name for p in home.rglob("*") if p.is_file() and kek_b in p.read_bytes()]
    sc.check(not leaked, "no file in the state directory contains the KEK bytes", f"{len(leaked)} files")

    c = res.custody_shares
    r = res.recovery_shares

    _say("\n[8] Unseal with custodians 1, 3 and 5")
    t0 = time.perf_counter()
    b = Huddlekey.open(home, [c[0], c[2], c[4]])
    _say(f"  unsealed in {(time.perf_counter() - t0) * 1000:.2f} ms (check shares, interpolate, open keyring, log)")
    b.load_policy(POLICY)
    keys = {cid: b.add_caller(cid, role, ten) for cid, role, ten in CALLERS}
    _say(f"  policy pinned: examples/policy.json; callers registered: {', '.join(keys)}")
    one, _ = b.tokenize("4111111111111111", "acme", cls="pan")
    batch = [b.tokenize(f"4111{i:012d}", "acme", cls="pan")[0] for i in range(150)]
    _say(f"  tokenized 1 + {len(batch)} test PANs as class 'pan' for tenant acme")

    now = [float(int(time.time()))]
    gate = Gate(b, clock=lambda: now[0])
    asked = 0

    def ask(caller, tokens, purpose, tenant="acme", ts=None, key=None, approver=None):
        nonlocal asked
        asked += 1
        req = make_request(caller, key or keys[caller], tenant, purpose, tokens, ts=now[0] if ts is None else ts)
        if approver:
            req = approve(req, approver, keys[approver])
        return req

    _say("\n[9] KAUTILYA: a normal request, then replay, expiry and forgery")
    req = ask("support-1", [one], "refund")
    d = gate.detokenize(req)
    _say(f"  support-1 refund 1 PAN     -> {d.line()}")
    sc.check(d.allow and d.values.get(one) == "4111111111111111", "legitimate single-record refund is allowed")
    asked += 1
    d = gate.detokenize(req)
    _say(f"  same request replayed      -> {d.line()}")
    sc.check(not d.allow and d.rule == "SYS-replay", "replayed request blocked")
    d = gate.detokenize(ask("support-1", [one], "refund", ts=now[0] - 600))
    _say(f"  signed 10 minutes ago      -> {d.line()}")
    sc.check(not d.allow and d.rule == "SYS-stale", "expired request blocked")
    d = gate.detokenize(ask("support-1", [one], "refund", key=keys["globex-1"]))
    _say(f"  signed with someone's key  -> {d.line()}")
    sc.check(not d.allow and d.rule == "SYS-auth", "forged signature blocked")

    _say("\n[10] Wrong tenant, wrong purpose")
    d = gate.detokenize(ask("globex-1", [one], "refund"))
    _say(f"  globex caller, acme token  -> {d.line()}")
    sc.check(not d.allow and d.rule == "SYS-tenant", "caller from another tenant blocked")
    d = gate.detokenize(ask("support-1", [one], "marketing"))
    _say(f"  support-1 for marketing    -> {d.line()}")
    sc.check(not d.allow and d.rule == "D1-no-marketing", "explicit deny rule wins")
    d = gate.detokenize(ask("support-1", [one], "analytics"))
    _say(f"  support-1 for analytics    -> {d.line()}")
    sc.check(not d.allow and d.rule == "DEFAULT-deny", "no matching rule means deny")

    _say("\n[11] Bulk exfiltration by a settlement insider")
    d = gate.detokenize(ask("settle-1", batch, "settlement"))
    _say(f"  150 records, no approver   -> {d.line()}")
    sc.check(not d.allow and d.rule == "R2-settlement-batch:two-person", "bulk pull without a second person blocked")
    d = gate.detokenize(ask("settle-1", batch, "settlement", approver="settle-1"))
    _say(f"  150 records, self-approved -> {d.line()}")
    sc.check(not d.allow and d.rule.endswith(":two-person"), "self-approval rejected")
    d = gate.detokenize(ask("settle-1", batch, "settlement", approver="risk-1"))
    _say(f"  150 records + risk-1 signs -> {d.line()}")
    sc.check(d.allow and len(d.values) == 150, "approved batch released (two-person rule satisfied)")
    _say("  now the insider splits the pull into 50-record requests (under the two-person threshold):")
    allowed, last = 0, None
    for i in range(6):
        d = gate.detokenize(ask("settle-1", batch[i * 25: i * 25 + 50], "settlement"))
        last = d
        if not d.allow:
            break
        allowed += 1
    _say(f"    {allowed} chunks allowed, then -> {last.line()}")
    sc.check(not last.allow and last.rule == "R2-settlement-batch:rate",
             "split exfiltration stopped by the per-caller record budget", f"{150 + 50 * allowed} of 300 per hour used")

    _say("\n[12] Time window: fraud analyst on a Sunday at 03:00 UTC")
    saved = now[0]
    now[0] = float(calendar.timegm((2026, 12, 6, 3, 0, 0)))  # a Sunday
    d = gate.detokenize(ask("fraud-1", [one], "investigation"))
    _say(f"  fraud-1 investigation      -> {d.line()}")
    sc.check(not d.allow and d.rule == "R3-fraud-weekday:time-window", "off-hours request blocked")
    now[0] = saved

    _say("\n[13] Someone edits policy.json on disk to raise a limit")
    pol = home / "policy.json"
    original = pol.read_bytes()
    pol.write_bytes(original.replace(b'"max_records": 1,', b'"max_records": 100000,'))
    g2 = Gate(b, clock=lambda: now[0])
    d = g2.detokenize(ask("support-1", [one], "refund"))
    _say(f"  any request                -> {d.line()}")
    sc.check(not d.allow and d.rule == "SYS-policy-integrity", "edited policy fails closed")
    pol.write_bytes(original)

    decisions = [e for e in b.ledger.entries() if e["op"] == "decision"]
    by_rule: dict[str, int] = {}
    for e in decisions:
        by_rule[e["rule"]] = by_rule.get(e["rule"], 0) + 1
    _say(f"  decisions in KHIPU: {len(decisions)} for {asked} requests sent")
    sc.check(len(decisions) == asked, "every decision, allow or deny, is in the ledger")

    _say("\n[14] Seal: keys wiped from memory")
    kr = b.keyring
    b.seal()
    exc = _expect_raise(lambda: kr.kek(1), Sealed)
    sc.check(exc is not None, "keyring refuses use after seal", type(exc).__name__ if exc else "")

    _say("\n[15] Insider with one custodian share (plus the sealed keyring file)")
    exc = _expect_raise(lambda: Huddlekey.open(home, [c[1]]), hufu.QuorumError)
    _say(f"  1 share  -> {type(exc).__name__}: {exc}")
    sc.check(isinstance(exc, hufu.QuorumError), "one share cannot unseal")
    exc = _expect_raise(lambda: Huddlekey.open(home, [c[1], c[3]]), hufu.QuorumError)
    _say(f"  2 shares -> {type(exc).__name__}: {exc}")
    sc.check(isinstance(exc, hufu.QuorumError), "two shares cannot unseal")
    man = hufu.load_manifest(home)
    guess = shamir.combine([(hufu.load_share(p).x, hufu.load_share(p).y) for p in (c[1], c[3])])
    exc = _expect_raise(lambda: Keyring.open_sealed(home / hufu.KEYRING, "custody",
                                                    man["sets"]["custody"]["set_id"], guess), KeyringError)
    _say(f"  2 shares, interpolated by hand, bypassing the quorum check -> {type(exc).__name__}: {exc}")
    sc.check(isinstance(exc, KeyringError), "interpolating below threshold gives a useless key")

    _say("\n[16] Forged and misplaced shares are caught and named")
    forged = home / "forged-custodian-4.share"
    d4 = json.loads(c[3].read_text(encoding="utf-8"))
    y = bytearray(hufu.load_share(c[3]).y)
    y[7] ^= 0x40
    d4["y"] = base64.b64encode(bytes(y)).decode()
    forged.write_text(json.dumps(d4), encoding="utf-8")
    exc = _expect_raise(lambda: Huddlekey.open(home, [c[0], c[2], forged]), hufu.ShareError)
    _say(f"  one bit flipped in custodian-4's share -> {exc}")
    sc.check(isinstance(exc, hufu.ShareError) and exc.bad == ["custodian-4"], "forged share detected and named")
    forged.unlink()
    exc = _expect_raise(lambda: Huddlekey.open(home, [c[0], c[2], r[0]]), hufu.ShareError)
    _say(f"  recovery share offered for a normal unseal -> {exc}")
    sc.check(isinstance(exc, hufu.ShareError) and exc.bad == ["recovery-1"], "wrong-set share named")

    _say("\n[17] Break-glass: recovery quorum is higher and always logged")
    exc = _expect_raise(lambda: Huddlekey.open(home, r[:3], breakglass=True, reason="custodians unreachable"),
                        hufu.QuorumError)
    _say(f"  3 recovery shares -> {type(exc).__name__}: {exc}")
    sc.check(isinstance(exc, hufu.QuorumError), "break-glass needs 4, not 3")
    clock = [time.time()]
    t0 = time.perf_counter()
    bg = Huddlekey.open(home, r[:4], breakglass=True, reason="custodians unreachable (demo)", ttl=60,
                    clock=lambda: clock[0])
    _say(f"  4 recovery shares + reason -> unsealed in {(time.perf_counter() - t0) * 1000:.2f} ms, mode={bg.keyring.mode}")
    tail = bg.ledger.entries()
    bge = tail[-1]
    _say(f"  ledger seq={bge['seq']} op={bge['op']} custodians={bge['custodians']} reason={bge['reason']!r}")
    sc.check(bge["op"] == "breakglass", "break-glass written to KHIPU before the keys are handed out")
    failed = [e for e in tail if e["op"] == "unseal-failed"]
    _say(f"  the insider's {len(failed)} failed unseal attempts were signed into KHIPU by this unseal")
    sc.check(len(failed) == 5, "failed unseal attempts are logged at the next successful unseal", f"{len(failed)}")
    clock[0] += 61
    exc = _expect_raise(lambda: bg.tokenize("4111111111111111", "acme"), Sealed)
    _say(f"  61 s later -> {type(exc).__name__}: {exc}")
    sc.check(isinstance(exc, Sealed), "break-glass session expires on its own")
    bg.close()

    _say("\n[18] Ledger rewrite by the insider: has keyring.sealed, custody.json, one share, write access")
    auditor_head = None
    pub = bytes.fromhex(man["ledger_public_key"])
    real = Khipu(home / "khipu.jsonl", public_key=pub)
    auditor_head = {"seq": real.frontier.size - 1, "leaf": real.leaves[-1].hex(),
                    "size": real.frontier.size, "root": real.frontier.root().hex()}
    work = home / "attacker"
    work.mkdir(exist_ok=True)
    for name in ("khipu.jsonl", "khipu.jsonl.head.json", "custody.json"):
        shutil.copy(home / name, work / name)
    path = work / "khipu.jsonl"
    lines = path.read_text(encoding="utf-8").splitlines()
    idx = next(i for i, l in enumerate(lines) if '"rule": "R2-settlement-batch:rate"' in l)
    lines[idx] = (lines[idx].replace('"effect": "deny"', '"effect": "allow"')
                  .replace('"outcome": "deny"', '"outcome": "allow"'))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    forge_rehash(path)
    rep = Khipu(path, public_key=pub).verify()
    _say(f"  (a) flip the rate-limit deny to allow, recompute every hash: verify ok={rep.ok}")
    for p in rep.problems[:2]:
        _say(f"      - {p}")
    sc.check(not rep.ok, "rehashed ledger fails: no quorum, no signing key")

    sk = Ed25519PrivateKey.generate()
    fake_pub = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    m2 = json.loads((work / "custody.json").read_text(encoding="utf-8"))
    m2["ledger_public_key"], m2["ledger_key_fp"] = fake_pub.hex(), public_key_fp(fake_pub)
    (work / "custody.json").write_text(json.dumps(m2), encoding="utf-8")
    lines = path.read_text(encoding="utf-8").splitlines()
    g = json.loads(lines[0])
    g["ledger_key_fp"] = public_key_fp(fake_pub)
    lines[0] = json.dumps(g, sort_keys=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    forge_rehash(path)
    fk = Khipu(path, public_key=fake_pub)
    head = {"size": fk.frontier.size, "root": fk.frontier.root().hex(), "chain": fk.last_chain,
            "alg": "ed25519", "kid": public_key_fp(fake_pub)}
    head["sig"] = sk.sign(HEAD_DOMAIN + _canon(head)).hex()
    (work / "khipu.jsonl.head.json").write_text(json.dumps(head), encoding="utf-8")
    self_check = Khipu(path, public_key=fake_pub).verify()
    _say(f"  (b) mint a new signing key, swap it into custody.json and the genesis entry, re-sign:")
    _say(f"      verify against the swapped local manifest: ok={self_check.ok} (the file agrees with itself)")
    pinned_rep = Khipu(path, public_key=fake_pub).verify(pinned_fp=pinned)
    _say(f"      verify against the auditor's pinned fingerprint: ok={pinned_rep.ok}")
    _say(f"      - {pinned_rep.problems[0]}" if pinned_rep.problems else "")
    sc.check(not pinned_rep.ok, "key swap caught by the pinned fingerprint")
    cons = fk.check_receipt(auditor_head)
    _say(f"      auditor's earlier tree head (size={auditor_head['size']}) consistent with forged log: {cons}")
    sc.check(not cons, "key swap caught by the auditor's earlier tree head")

    _say("\n[19] The real ledger, checked by an auditor with only the public key and the pinned fingerprint")
    rep = Khipu(home / "khipu.jsonl", public_key=pub).verify(pinned_fp=pinned)
    _say(f"  verify: {'OK' if rep.ok else 'FAIL'}  entries={rep.size}  root={rep.root[:16]}...  ({rep.seconds * 1000:.2f} ms)")
    sc.check(rep.ok, "real ledger verifies with the public key alone")
    rules = ", ".join(f"{k}={v}" for k, v in sorted(by_rule.items()))
    _say(f"  decisions by rule: {rules}")

    passed = sum(sc.results)
    _say(f"\nPart B result: {passed}/{len(sc.results)} checks passed")
    return 0 if passed == len(sc.results) else 1
