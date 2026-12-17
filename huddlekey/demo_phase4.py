"""Demo part D: Phase 4. Bring your own KMS, group commit, obfuscated values,
and the service endpoints. Offline: the key service is a loopback stand-in for
OpenBao Transit (devtransit.py), so this shows the wiring and the failure modes,
not a real KMS."""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from . import khipu
from .core import Huddlekey
from .demo_phase2 import Score, _say
from .devtransit import TransitServer
from .firewall import Firewall, MockLLM
from .gateway import Gateway, make_server, sign_http
from .hufu import ShareError
from .kautilya import Gate, make_request
from .keyring import KeyringError
from .kms import VaultTransitProvider

ROOT = Path(__file__).resolve().parent.parent
POLICY = {"version": 1, "default": "deny", "rules": [
    {"id": "S1-settlement", "effect": "allow", "roles": ["settlement"], "tenants": ["acme"], "classes": ["pan"],
     "purposes": ["settlement"], "max_records": 200,
     "rate": {"window_s": 3600, "max_requests": 100, "max_records": 1000}}]}
OBFUSCATED = ("Card four one one one one one one one one one one one one one one one, backup card "
              "5555.5555.5555.4444, SSN 078.05.1120, write to jdoe [at] example [dot] com, call 2125550142, "
              "card \uff14\uff11\uff11\uff11 1111 1111 1111 and 4111\u200b1111\u200b1111\u200b1111.")
RAW_OBF = ["four one one one", "5555.5555.5555.4444", "078.05.1120", "jdoe [at] example", "2125550142",
           "\uff14\uff11\uff11\uff11", "4111\u200b1111"]
NEGATIVES = ("Release 10.4.2.1 went to 203.0.113.45 on 2026.12.07 at 10:30:15; we need one or two more "
             "chairs; look at example dot com for the docs; order 2125550199 shipped; total 12,345,678,901,234.")


def _get(url: str) -> tuple[int, str]:
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def run(home: Path) -> int:
    home.mkdir(parents=True, exist_ok=True)
    sc = Score()
    _say("\n" + "=" * 72)
    _say("Part D: Phase 4, bring your own KMS, group commit, obfuscated values, service endpoints")

    bao = TransitServer(token="s.demo-token")
    try:
        prov = VaultTransitProvider(bao.addr, "huddlekey-kdk", token=bao.token)

        _say("\n[29] Auto-unseal through OpenBao Transit (local stand-in on loopback)")
        b, res = Huddlekey.init(home / "auto", durable=True, provider=prov, provider_mode="auto")
        tok, _ = b.tokenize("4111111111111111", "acme", cls="pan")
        b.seal()
        t0 = time.perf_counter()
        b = Huddlekey.open(home / "auto", [], provider=prov)
        _say(f"  unsealed with no shares in {(time.perf_counter() - t0) * 1000:.1f} ms, mode={b.keyring.mode}")
        sc.check(b.detokenize(tok, "acme")[0] == "4111111111111111", "provider alone unseals (auto mode)")
        last = [e for e in b.ledger.entries() if e["op"] == "unseal"][-1]
        sc.check(last.get("via") == "kms-auto", "the unseal names the provider in KHIPU", last.get("provider"))
        b.seal()

        _say("\n[30] The KMS revokes Huddlekey's access (token rotated)")
        bao.token = "s.rotated"
        err = None
        try:
            Huddlekey.open(home / "auto", [], provider=prov)
        except ShareError as exc:
            err = str(exc)
        sc.check(err is not None, "revoked KMS access stops the unseal", (err or "")[:70])
        b = Huddlekey.open(home / "auto", res.custody_shares[:3])
        failed = [e for e in b.ledger.entries() if e["op"] == "unseal-failed"]
        sc.check(len(failed) == 1 and "provider" in failed[0]["attempt"],
                 "the failed auto-unseal is signed into KHIPU at the next unseal (3 custodian shares)")
        b.seal()
        bao.token = "s.demo-token"

        _say("\n[31] Dual control: custody shares AND the KMS")
        b, res = Huddlekey.init(home / "dual", durable=True, provider=prov, provider_mode="dual")
        b.seal()
        shares = res.custody_shares[:3]
        try:
            Huddlekey.open(home / "dual", shares)
            got = "opened"
        except KeyringError as exc:
            got = str(exc)
        sc.check(got != "opened", "3 custodian shares without the KMS are refused", got[:60])
        try:
            Huddlekey.open(home / "dual", [], provider=prov)
            got = "opened"
        except ShareError as exc:
            got = str(exc)
        sc.check(got != "opened", "the KMS without shares is refused (no auto wrap)", got[:60])
        b = Huddlekey.open(home / "dual", shares, provider=prov)
        sc.check(b.keyring.mode == "custody", "shares plus the KMS open the keyring")
        b.seal()
        b = Huddlekey.open(home / "dual", res.recovery_shares[:4], breakglass=True, reason="KMS region outage (demo)")
        sc.check(b.keyring.mode == "breakglass", "losing the KMS does not lose the data: 4 recovery shares open it")
        b.close()
    finally:
        bao.close()

    _say("\n[32] Group commit: 8 threads tokenizing with fsync on")
    b, res = Huddlekey.init(home / "gc", durable=True)
    synced: list[int] = []
    real_fsync = khipu.os.fsync

    def spy(fd):
        upto = b.ledger._written
        real_fsync(fd)
        synced.append(upto)

    late = []
    lock = threading.Lock()

    def work(k):
        for i in range(50):
            _, r = b.tokenize(f"4{k:03d}{i:012d}", "acme", cls="pan")
            with lock:
                if not synced or max(synced) < r["seq"]:
                    late.append(r["seq"])

    khipu.os.fsync = spy
    try:
        t0 = time.perf_counter()
        ts = [threading.Thread(target=work, args=(k,)) for k in range(8)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        wall = time.perf_counter() - t0
    finally:
        khipu.os.fsync = real_fsync
    st = b.ledger.stats
    _say(f"  400 tokens in {wall * 1000:.0f} ms ({400 / wall:,.0f}/s); {st['entries']} entries in "
         f"{st['batches']} fsync batches, largest {st['max_batch']}")
    sc.check(not late, "no tokenize returned before an fsync covered its ledger entry", f"{len(synced)} fsyncs")
    sc.check(st["batches"] < st["entries"], "concurrent requests shared fsyncs")

    _say("\n[33] A 150-record settlement request: one commit, decision first")
    pol = home / "gc" / "p.json"
    pol.write_text(json.dumps(POLICY), encoding="utf-8")
    b.load_policy(pol)
    key = b.add_caller("settle-1", "settlement", "acme")
    toks = [b.tokenize(f"5{i:015d}", "acme", cls="pan", defer=True)[0] for i in range(150)]
    b.commit()
    b0 = b.ledger.stats["batches"]
    t0 = time.perf_counter()
    d = Gate(b).detokenize(make_request("settle-1", key, "acme", "settlement", toks))
    ms = (time.perf_counter() - t0) * 1000
    ents = b.ledger.entries()
    dets = [e for e in ents if e["op"] == "detokenize" and e.get("decision") == d.seq]
    sc.check(d.allow and len(d.values) == 150 and b.ledger.stats["batches"] == b0 + 1,
             "150 records released after exactly one group commit", f"{ms:.1f} ms")
    sc.check(len(dets) == 150 and all(e["seq"] > d.seq for e in dets),
             "the decision precedes every detokenize entry it authorizes")
    sc.check(b.ledger.verify().ok, "ledger verifies")

    _say("\n[34] Obfuscated values in a prompt")
    b.add_caller("analyst-1", "analytics", "acme")
    mock = MockLLM()
    fw = Firewall(b, upstream=mock)
    r = fw.redact(OBFUSCATED, "acme")
    _say(f"  in : {OBFUSCATED}".encode("ascii", "backslashreplace").decode())
    _say(f"  out: {r.text}")
    sc.check(not any(x in r.text for x in RAW_OBF), "spelled, dotted, bracketed, fullwidth and zero-width forms "
                                                    "are tokenized", ", ".join(sorted({e['type'] for e in r.entities})))
    plain = fw.redact("Card 4111 1111 1111 1111.", "acme").entities[0]["token"]
    sc.check(r.entities[0]["token"] == plain, "the spelled-out card gets the same token as 4111 1111 1111 1111")
    fw.chat("analyst-1", "summary", {"messages": [{"role": "user", "content": OBFUSCATED + " Summarize."}]})
    sent = "\n".join(mock.requests)
    sc.check(not any(x in sent for x in RAW_OBF), "the upstream model saw none of them")
    n = fw.redact(NEGATIVES, "acme")
    sc.check(not n.entities, "versions, IPs, dates, counts in prose and 'look at example dot com' are left alone",
             f"{len(n.entities)} flagged")

    _say("\n[35] Service endpoints: health, readiness, metrics")
    srv = make_server(Gateway(fw), "127.0.0.1", 0)
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        ok_ready = _get(url + "/readyz")[0] == 200
        data = json.dumps({"text": "card 4111 1111 1111 1111"}).encode()
        h = sign_http("analyst-1", bytes(b.keyring.caller("analyst-1")["key"]), "POST", "/v1/redact", data, "summary")
        urllib.request.urlopen(urllib.request.Request(url + "/v1/redact", data=data, headers=h, method="POST"),
                               timeout=10).read()
        code, metrics = _get(url + "/metrics")
        lines = [ln for ln in metrics.splitlines() if ln.startswith(("huddlekey_policy_decisions_total",
                                                                     "huddlekey_http_requests_total"))]
        for ln in lines[:4]:
            _say(f"  {ln}")
        sc.check(ok_ready and code == 200 and lines and "4111" not in metrics,
                 "ready while unsealed; metrics carry counts, never values")
        b.keyring.wipe()
        sc.check(_get(url + "/readyz")[0] == 503 and _get(url + "/healthz")[0] == 200,
                 "sealed: not ready (no traffic), still alive")
    finally:
        srv.shutdown()
        srv.server_close()
        b.close()

    passed = sum(sc.results)
    _say(f"\nPart D result: {passed}/{len(sc.results)} checks passed")
    return 0 if passed == len(sc.results) else 1
