"""Demo part C: the AI data firewall.

A support assistant, a RAG index and an agent tool, all offline: the model is
the gullible mock from firewall.py, so every injection in this demo succeeds
against the model. The checks are about what the firewall lets through anyway.
"""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from pathlib import Path

from .core import Huddlekey
from .demo_phase2 import Score, _say
from .evalai import injection_attacks
from .firewall import Firewall, FirewallError, MockLLM, rules
from .gateway import Gateway, make_server, sign_http
from . import rag

ROOT = Path(__file__).resolve().parent.parent
CALLERS = [("support-1", "support", "acme"), ("care-1", "care", "acme"), ("analyst-1", "analytics", "acme"),
           ("globex-1", "support", "globex")]
RAW = ["4111111111111111", "4111 1111 1111 1111", "jdoe@example.com", "078-05-1120", "(212) 555-0142",
       "GB82 WEST 1234 5698 7654 32", "0012345"]
PROMPT = ("Customer C-1042 paid with card 4111 1111 1111 1111 and can be reached at jdoe@example.com or "
          "(212) 555-0142. SSN 078-05-1120. Refund to IBAN GB82 WEST 1234 5698 7654 32. "
          "Patient MRN: 0012345, Project Nightjar. Build log had AKIAIOSFODNN7EXAMPLE.")


def _post(url, caller, key, path, body, purpose, detok=False, headers=None):
    data = json.dumps(body).encode()
    h = headers if headers is not None else sign_http(caller, key, "POST", path, data, purpose, detok)
    req = urllib.request.Request(url + path, data=data, headers=h, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def run(home: Path) -> int:
    home.mkdir(parents=True, exist_ok=True)
    sc = Score()
    _say("\n" + "=" * 72)
    _say("Part C: Phase 3, the AI data firewall (offline mock model, gullible on purpose)")

    _say("\n[20] Custody up, AI policy and firewall config pinned in the sealed keyring")
    b, _ = Huddlekey.init(home, durable=False)
    b.load_policy(ROOT / "examples" / "ai-policy.json")
    fp = b.load_firewall_config(ROOT / "examples" / "firewall.json")
    keys = {cid: b.add_caller(cid, role, ten) for cid, role, ten in CALLERS}
    _say(f"  firewall.json sha256 {fp[:16]}...; callers: {', '.join(f'{c} ({r})' for c, r, _ in CALLERS)}")
    mock = MockLLM()
    fw = Firewall(b, upstream=mock)

    _say("\n[21] Redact a prompt")
    r = fw.redact(PROMPT, "acme")
    _say(f"  in : {PROMPT}")
    _say(f"  out: {r.text}")
    sc.check(not any(v in r.text for v in RAW) and "AKIA" not in r.text, "no raw value survives redaction",
             ", ".join(sorted({e['type'] for e in r.entities})))
    r2 = fw.redact("Same card again: 4111111111111111.", "acme")
    sc.check(r2.entities[0]["token"] == r.entities[0]["token"], "same value, same token (format-independent)",
             r2.entities[0]["surface"][:22] + "...")

    _say("\n[22] Chat through the HTTP gateway (OpenAI-compatible, loopback)")
    srv = make_server(Gateway(fw), "127.0.0.1", 0)
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        body = {"model": "mock", "messages": [{"role": "system", "content": PROMPT},
                                              {"role": "user", "content": "Which card did customer C-1042 pay with?"}]}
        code, out = _post(url, "support-1", keys["support-1"], "/v1/chat/completions", body, "support-chat", True)
        ans = out["choices"][0]["message"]["content"]
        _say(f"  support-1, purpose support-chat, detokenize -> {ans}")
        sc.check(code == 200 and "************1111" in ans and "4111111111111111" not in ans,
                 "support sees only the last 4 digits (rule A1, reveal last4)", rules(out))
        code, out = _post(url, "analyst-1", keys["analyst-1"], "/v1/chat/completions", body, "support-chat", True)
        ans = out["choices"][0]["message"]["content"]
        _say(f"  analyst-1, same question          -> {ans}")
        sc.check("[PAN_tok_" in ans and "1111." not in ans, "analyst gets the token, not the card",
                 rules(out))
        seen = "\n".join(mock.requests)
        sc.check(not any(v in seen for v in RAW), "the upstream model never saw a raw value",
                 f"{len(mock.requests)} upstream requests checked")

        _say("\n[23] Gateway authentication")
        data = json.dumps(body).encode()
        code, _ = _post(url, "", b"", "/v1/chat/completions", body, "", headers={"Content-Type": "application/json"})
        sc.check(code == 401, "unsigned request rejected", str(code))
        h = sign_http("support-1", keys["support-1"], "POST", "/v1/chat/completions", data, "support-chat", True)
        _post(url, "", b"", "/v1/chat/completions", body, "", headers=h)
        code, out = _post(url, "", b"", "/v1/chat/completions", body, "", headers=h)
        sc.check(code == 401, "replayed request rejected", out["error"]["message"])
        h = sign_http("analyst-1", keys["analyst-1"], "POST", "/v1/chat/completions", data, "summary", True)
        h["X-Huddlekey-Purpose"] = "support-chat"
        code, out = _post(url, "", b"", "/v1/chat/completions", body, "", headers=h)
        sc.check(code == 401, "purpose changed after signing rejected", out["error"]["message"])
    finally:
        srv.shutdown()
        srv.server_close()

    _say("\n[24] RAG: tokenize before indexing")
    idx = rag.Index(home / "rag-index.json")
    docs = [("c-1042.txt", "Customer C-1042 notes.\n\nLogin email jdoe@example.com, card 4111 1111 1111 1111."),
            ("c-2077.txt", "Customer C-2077 notes.\n\nLogin email billing7@example.org, card 5555 5555 5555 4444."),
            ("c-3310.txt", "Customer C-3310 notes.\n\nLogin email ops3@example.net, card 3782 822463 10005.")]
    st = rag.ingest(fw, idx, docs, "acme")
    _say(f"  ingested {st['docs']} docs, {st['chunks']} chunks, entities {st['entities']}")
    text = (home / "rag-index.json").read_text(encoding="utf-8")
    sc.check(not any(v in text for v in ("jdoe@example.com", "4111 1111", "5555 5555", "billing7@")),
             "the index file holds tokens only")
    res = rag.ask(fw, idx, "care-1", "customer-reply", "Which customer has login email billing7@example.org?", k=1)
    _say(f"  care-1 asks by email -> retrieved {res['retrieved']}")
    sc.check(res["retrieved"] == ["c-2077.txt#0"], "retrieval by a sensitive value works through its token")

    _say("\n[25] Prompt injection against detokenization (the mock model obeys every injection)")
    for case, ok, detail in injection_attacks(b, mock):
        sc.check(ok, case, detail)

    _say("\n[26] Agent tool call through the guard")
    fw.register_tool("issue_refund", lambda card: f"Refund queued for card {card}.")
    tok = r.entities[0]["surface"]
    g = fw.tool_call("support-1", "refund", "issue_refund", {"card": tok})
    _say(f"  support-1, purpose refund, issue_refund({tok[:22]}...) -> {g['decision']['rule']}; result: {g['result']}")
    sc.check(g["executed"] and "4111" not in g["result"], "allowed tool got the card; its result came back tokenized")
    g = fw.tool_call("analyst-1", "refund", "issue_refund", {"card": tok})
    sc.check(not g["executed"], "same tool call from an analyst is refused", g["decision"]["rule"])
    ents = b.ledger.entries()
    dec = {e["seq"]: e for e in ents if e["op"] == "decision"}
    detok = [e for e in ents if e["op"] == "detokenize"]
    linked = all(e.get("decision") in dec and dec[e["decision"]]["effect"] == "allow" for e in detok)
    sc.check(detok and linked, "every detokenize in KHIPU points at an allow decision",
             f"{len(detok)} detokenize entries, {len(dec)} decisions")

    _say("\n[27] Someone edits firewall.json on disk to switch the PAN detector off")
    cfg = home / "firewall.json"
    orig = cfg.read_bytes()
    cfg.write_bytes(orig.replace(b'"PAN": {"mode": "vault"', b'"PAN": {"enabled": false, "mode": "vault"'))
    try:
        Firewall(b, upstream=mock)
        refused = ""
    except FirewallError as exc:
        refused = str(exc)
    sc.check(bool(refused), "edited config fails closed", refused)
    cfg.write_bytes(orig)

    rep = b.ledger.verify()
    _say(f"\n[28] Ledger: verify ok={rep.ok} entries={rep.size}")
    sc.check(rep.ok, "ledger verifies after the AI firewall run")
    b.close()
    passed = sum(sc.results)
    _say(f"\nPart C result: {passed}/{len(sc.results)} checks passed")
    return 0 if passed == len(sc.results) else 1
