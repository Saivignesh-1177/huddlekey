"""KAUTILYA: default deny, authentication, replay, tenant binding, two-person rule,
rate limits, time windows, policy integrity, decision logging, and a fuzz run."""

import calendar
import json
import random
import unittest
from pathlib import Path

from huddlekey import strictjson
from huddlekey.kautilya import Gate, PolicyError, approve, make_request, parse_policy
from tests.helpers import TempHuddlekey

POLICY = Path(__file__).resolve().parent.parent / "examples" / "policy.json"
WED_NOON = float(calendar.timegm((2026, 12, 9, 12, 0, 0)))
CALLERS = [("support-1", "support", "acme"), ("settle-1", "settlement", "acme"),
           ("risk-1", "risk", "acme"), ("fraud-1", "fraud", "acme"),
           ("globex-1", "support", "globex"), ("risk-g", "risk", "globex"),
           ("support-2", "support", "acme")]


class GateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.t = TempHuddlekey()
        b = cls.t.b
        b.load_policy(POLICY)
        cls.keys = {cid: b.add_caller(cid, role, ten) for cid, role, ten in CALLERS}
        cls.pan = b.tokenize("4111111111111111", "acme", cls="pan")[0]
        cls.email = b.tokenize("test.user@example.com", "acme", cls="email")[0]
        cls.batch = [b.tokenize(f"4111{i:012d}", "acme", cls="pan")[0] for i in range(150)]

    @classmethod
    def tearDownClass(cls):
        cls.t.close()

    weeks = 0

    def setUp(self):
        # Each test runs a week later than the last (still a Wednesday noon), so rate
        # budgets that the gate rebuilds from the shared ledger start empty.
        GateTests.weeks += 1
        self.base = WED_NOON + 7 * 86400 * GateTests.weeks
        self.now = [self.base]
        self.gate = Gate(self.t.b, clock=lambda: self.now[0])

    def req(self, caller, tokens, purpose, tenant="acme", ts=None, key=None, approver=None):
        r = make_request(caller, key or self.keys[caller], tenant, purpose, tokens,
                         ts=self.now[0] if ts is None else ts)
        return approve(r, approver, self.keys[approver]) if approver else r

    def decide(self, *a, **kw):
        return self.gate.detokenize(self.req(*a, **kw))

    # --- the happy path ---------------------------------------------------
    def test_allowed_request_returns_value_and_links_decision(self):
        d = self.decide("support-1", [self.pan], "refund")
        self.assertTrue(d.allow, d.reason)
        self.assertEqual(d.rule, "R1-support-refund")
        self.assertEqual(d.values[self.pan], "4111111111111111")
        detok = self.t.b.ledger.entries()[-1]
        self.assertEqual((detok["op"], detok["decision"], detok["caller"]), ("detokenize", d.seq, "support-1"))

    # --- authentication and freshness -------------------------------------
    def test_unknown_caller_and_bad_signatures(self):
        self.assertEqual(self.decide("nobody", [self.pan], "refund", key=b"k" * 32).rule, "SYS-auth")
        self.assertEqual(self.decide("support-1", [self.pan], "refund", key=self.keys["support-2"]).rule, "SYS-auth")
        r = self.req("support-1", [self.pan], "refund")
        r["tokens"] = [self.batch[0]]  # edited after signing
        self.assertEqual(self.gate.detokenize(r).rule, "SYS-auth")
        r = self.req("support-1", [self.pan], "refund")
        r["tenant"] = "globex"
        self.assertEqual(self.gate.detokenize(r).rule, "SYS-auth")

    def test_replay_blocked_including_after_restart(self):
        r = self.req("support-1", [self.pan], "refund")
        self.assertTrue(self.gate.detokenize(r).allow)
        self.assertEqual(self.gate.detokenize(r).rule, "SYS-replay")
        fresh_gate = Gate(self.t.b, clock=lambda: self.now[0])  # replay cache rebuilt from KHIPU
        self.assertEqual(fresh_gate.detokenize(r).rule, "SYS-replay")

    def test_stale_and_future_requests(self):
        self.assertEqual(self.decide("support-1", [self.pan], "refund", ts=self.base - 121).rule, "SYS-stale")
        self.assertEqual(self.decide("support-1", [self.pan], "refund", ts=self.base + 600).rule, "SYS-stale")
        self.assertTrue(self.decide("support-1", [self.pan], "refund", ts=self.base - 100).allow)

    def test_malformed(self):
        for bad in ({}, {"v": 1}, "string", [1, 2],
                    {**self.req("support-1", [self.pan], "refund"), "tokens": []},
                    {**self.req("support-1", [self.pan], "refund"), "ts": "now"}):
            self.assertEqual(self.gate.detokenize(bad).rule, "SYS-malformed", bad)

    # --- tenant, purpose, class -------------------------------------------
    def test_wrong_tenant_caller(self):
        self.assertEqual(self.decide("globex-1", [self.pan], "refund").rule, "SYS-tenant")
        # Own tenant but acme's token: no globex rule, and the vault would refuse anyway.
        self.assertEqual(self.decide("globex-1", [self.pan], "refund", tenant="globex").rule, "DEFAULT-deny")

    def test_default_deny_and_explicit_deny(self):
        self.assertEqual(self.decide("support-1", [self.pan], "analytics").rule, "DEFAULT-deny")
        self.assertEqual(self.decide("risk-1", [self.pan], "refund").rule, "DEFAULT-deny")
        self.assertEqual(self.decide("support-1", [self.email], "refund").rule, "DEFAULT-deny")
        self.assertEqual(self.decide("support-1", ["tok_neverissued"], "refund").rule, "DEFAULT-deny")
        self.assertEqual(self.decide("support-1", [self.pan], "marketing").rule, "D1-no-marketing")

    def test_max_records(self):
        self.assertEqual(self.decide("support-1", self.batch[:2], "refund").rule, "R1-support-refund:max-records")

    # --- two-person rule and rate limits ------------------------------------
    def test_two_person_rule(self):
        rule = "R2-settlement-batch:two-person"
        self.assertEqual(self.decide("settle-1", self.batch, "settlement").rule, rule)
        self.assertEqual(self.decide("settle-1", self.batch, "settlement", approver="settle-1").rule, rule)
        self.assertEqual(self.decide("settle-1", self.batch, "settlement", approver="support-1").rule, rule)
        self.assertEqual(self.decide("settle-1", self.batch, "settlement", approver="risk-g").rule, rule)
        r = approve(self.req("settle-1", self.batch, "settlement"), "risk-1", self.keys["support-1"])
        self.assertEqual(self.gate.detokenize(r).rule, rule)  # forged approval signature
        # An approval is bound to one request digest; it cannot be moved to another request.
        a = approve(self.req("settle-1", self.batch, "settlement"), "risk-1", self.keys["risk-1"])["approval"]
        other = self.req("settle-1", self.batch[:120], "settlement")
        self.assertEqual(self.gate.detokenize({**other, "approval": a}).rule, rule)
        d = self.decide("settle-1", self.batch, "settlement", approver="risk-1")
        self.assertTrue(d.allow, d.reason)
        self.assertEqual(len(d.values), 150)
        self.assertEqual(self.t.b.ledger.entries()[d.seq]["approver"], "risk-1")
        self.assertTrue(self.decide("settle-1", self.batch[:100], "settlement").allow)  # at threshold

    def test_split_exfiltration_hits_record_budget_then_resets(self):
        got = []
        for i in range(8):
            got.append(self.decide("settle-1", self.batch[i * 10: i * 10 + 50], "settlement").rule)
        self.assertEqual(got[:6], ["R2-settlement-batch"] * 6)
        self.assertEqual(got[6:], ["R2-settlement-batch:rate"] * 2)
        # A restart does not refill the budget: it is rebuilt from KHIPU.
        self.gate = Gate(self.t.b, clock=lambda: self.now[0])
        self.assertEqual(self.decide("settle-1", self.batch[:50], "settlement").rule, "R2-settlement-batch:rate")
        self.now[0] += 3600
        self.assertTrue(self.decide("settle-1", self.batch[:50], "settlement").allow)

    def test_request_rate(self):
        rules = [self.decide("support-2", [self.pan], "refund").rule for _ in range(11)]
        self.assertEqual(rules[:10], ["R1-support-refund"] * 10)
        self.assertEqual(rules[10], "R1-support-refund:rate")
        self.assertTrue(self.decide("support-1", [self.pan], "refund").allow)  # budgets are per caller

    def test_time_window(self):
        self.assertTrue(self.decide("fraud-1", [self.pan, self.email], "investigation").allow)
        self.now[0] = float(calendar.timegm((2026, 12, 6, 12, 0, 0)))  # Sunday
        self.assertEqual(self.decide("fraud-1", [self.pan], "investigation").rule, "R3-fraud-weekday:time-window")
        self.now[0] = float(calendar.timegm((2026, 12, 9, 22, 30, 0)))  # Wednesday, after hours
        self.assertEqual(self.decide("fraud-1", [self.pan], "investigation").rule, "R3-fraud-weekday:time-window")

    # --- policy integrity and logging -----------------------------------------
    def test_edited_or_missing_policy_fails_closed(self):
        pol = self.t.home / "policy.json"
        raw = pol.read_bytes()
        try:
            pol.write_bytes(raw.replace(b'"max_records": 1,', b'"max_records": 99,'))
            g = Gate(self.t.b, clock=lambda: self.now[0])
            self.assertEqual(g.detokenize(self.req("support-1", [self.pan], "refund")).rule, "SYS-policy-integrity")
            pol.unlink()
            g = Gate(self.t.b, clock=lambda: self.now[0])
            self.assertEqual(g.detokenize(self.req("support-1", [self.pan], "refund")).rule, "SYS-policy-integrity")
        finally:
            pol.write_bytes(raw)

    def test_every_decision_is_logged_and_ledger_verifies(self):
        before = len([e for e in self.t.b.ledger.entries() if e["op"] == "decision"])
        outs = [self.decide("support-1", [self.pan], p).rule for p in ("refund", "marketing", "analytics")]
        outs.append(self.decide("ghost", [self.pan], "refund", key=b"x" * 32).rule)
        logged = [e for e in self.t.b.ledger.entries() if e["op"] == "decision"][before:]
        self.assertEqual([e["rule"] for e in logged], outs)
        self.assertEqual([e["authenticated"] for e in logged], [True, True, True, False])
        self.assertTrue(self.t.b.ledger.verify().ok)


class NoPolicy(unittest.TestCase):
    def test_without_a_pinned_policy_everything_is_denied(self):
        t = TempHuddlekey()
        try:
            key = t.b.add_caller("support-1", "support", "acme")
            tok = t.b.tokenize("4111111111111111", "acme", cls="pan")[0]
            d = Gate(t.b).detokenize(make_request("support-1", key, "acme", "refund", [tok]))
            self.assertEqual((d.allow, d.rule), (False, "SYS-policy-integrity"))
        finally:
            t.close()


class PolicyParsing(unittest.TestCase):
    def base(self):
        return json.loads(POLICY.read_text(encoding="utf-8"))

    def test_sample_policy_parses(self):
        self.assertEqual(len(parse_policy(POLICY.read_bytes())["rules"]), 4)

    def test_rejections(self):
        cases = []
        p = self.base(); p["default"] = "allow"; cases.append(p)
        p = self.base(); p["rules"][1]["max_record"] = 5; cases.append(p)       # typo
        p = self.base(); del p["rules"][1]["rate"]; cases.append(p)
        p = self.base(); p["rules"][2]["id"] = p["rules"][1]["id"]; cases.append(p)
        p = self.base(); p["rules"][1]["id"] = "SYS-x"; cases.append(p)
        p = self.base(); p["rules"][1]["roles"] = []; cases.append(p)
        p = self.base(); p["rules"][3]["hours_utc"] = [6, 25]; cases.append(p)
        p = self.base(); p["rules"][2]["approver_roles"] = []; cases.append(p)
        p = self.base(); p["rules"] = []; cases.append(p)
        for c in cases:
            with self.assertRaises(PolicyError):
                parse_policy(json.dumps(c).encode())
        with self.assertRaises(PolicyError):
            parse_policy(b"{not json")

    def test_deep_nesting_and_rules_of_the_wrong_kind_are_refused(self):
        """Proves a policy nested past the limit, or with a rule that is not an object, is refused as a policy
        error, so the policy in force stays. Both used to end in a traceback."""
        for raw in (b"[" * 100_000 + b"]" * 100_000, b'{"a":' * 100_000 + b"1" + b"}" * 100_000):
            with self.assertRaisesRegex(PolicyError, "nested too deeply"):
                parse_policy(raw)
        for rule in (1, None, "allow", []):
            p = self.base(); p["rules"].append(rule)
            with self.subTest(rule), self.assertRaisesRegex(PolicyError, "every rule must be a JSON object"):
                parse_policy(json.dumps(p).encode())

    def test_the_depth_limit_is_exact(self):
        """Proves 64 levels are read and 65 are refused, for lists and for objects."""
        for a, b in (("[", "]"), ('{"a":', "}")):
            ok = a * strictjson.MAX_DEPTH + "1" + b * strictjson.MAX_DEPTH
            self.assertEqual(strictjson.loads(ok), json.loads(ok))
            with self.assertRaisesRegex(ValueError, "more than 64 levels"):
                strictjson.loads(a + ok + b)


class Fuzz(unittest.TestCase):
    """10,000 random requests. Every allow is checked against an independent oracle
    written from the policy text; the count of allows the oracle rejects must be 0."""

    N = 10_000
    SEED = 1177
    # (role, purpose) -> (classes, max_records, two_person_above or None, weekday hours or None)
    ORACLE = {("support", "refund"): ({"pan"}, 1, None, None),
              ("settlement", "settlement"): ({"pan"}, 1000, 100, None),
              ("fraud", "investigation"): ({"pan", "email"}, 20, None, (6, 22))}

    def test_no_unauthorized_allow(self):
        rng = random.Random(self.SEED)
        t = TempHuddlekey()
        try:
            b = t.b
            b.load_policy(POLICY)
            keys = {cid: b.add_caller(cid, role, ten) for cid, role, ten in CALLERS}
            roles = {cid: (role, ten) for cid, role, ten in CALLERS}
            pans = [b.tokenize(f"4111{i:012d}", "acme", cls="pan")[0] for i in range(160)]
            toks = pans[:40]
            toks += [b.tokenize(f"user{i}@example.com", "acme", cls="email")[0] for i in range(10)]
            toks += [b.tokenize(f"5555{i:012d}", "globex", cls="pan")[0] for i in range(10)]
            cls_of = {tok: c for (ten, tok), c in b.ledger.classes.items() if ten == "acme"}
            now = [WED_NOON]
            g = Gate(b, clock=lambda: now[0])
            purposes = ["refund", "settlement", "investigation", "marketing", "analytics"]
            allows, bad = 0, []
            sent = []
            for i in range(self.N):
                now[0] = WED_NOON + rng.randrange(0, 7 * 86400)
                cid = rng.choice(list(keys) + ["ghost"])
                key = keys.get(cid, b"g" * 32)
                if rng.random() < 0.05:
                    key = keys[rng.choice(list(keys))]  # wrong key
                tenant = rng.choice(["acme", "acme", "acme", "globex"])
                n = rng.choice([1, 1, 1, 2, 5, 30, 101, 150])
                if n > 100 and rng.random() < 0.8:
                    tokens = rng.sample(pans, n)  # bulk pulls: distinct records, the two-person path
                else:
                    tokens = [rng.choice(toks) for _ in range(n)]
                ts = now[0] + rng.choice([0, 0, 0, -30, -500, 500])
                req = make_request(cid, key, tenant, rng.choice(purposes), tokens, ts=ts)
                if rng.random() < 0.3:
                    ap = rng.choice(list(keys))
                    req = approve(req, ap, keys[ap])
                if sent and rng.random() < 0.03:
                    req = rng.choice(sent)  # replay
                sent.append(req)
                d, _ = g.decide(req)
                if not d.allow:
                    continue
                allows += 1
                why = self._oracle(req, keys, roles, cls_of, now[0])
                if why:
                    bad.append((i, d.rule, why))
            self.assertGreater(allows, 50)  # the fuzz exercises the allow path too
            self.assertEqual(bad, [])
        finally:
            t.close()

    def _oracle(self, req, keys, roles, cls_of, now):
        import hashlib
        import hmac as _h
        from huddlekey.kautilya import REQ_DOMAIN, _body, _canon
        cid = req["caller"]
        if cid not in keys:
            return "unknown caller"
        body = _body(req)
        if not _h.compare_digest(_h.new(keys[cid], REQ_DOMAIN + _canon(body), hashlib.sha256).hexdigest(), req["sig"]):
            return "bad signature"
        if abs(now - req["ts"]) > 120:
            return "stale"
        role, ten = roles[cid]
        if ten != req["tenant"] or req["tenant"] != "acme":
            return "tenant"
        if req["purpose"] == "marketing":
            return "marketing"
        spec = self.ORACLE.get((role, req["purpose"]))
        if spec is None:
            return "no rule"
        classes, mx, tp, hours = spec
        toks = set(req["tokens"])
        if any(tk not in cls_of for tk in toks):
            return "token not issued to acme"
        if any(cls_of[tk] not in classes for tk in toks):
            return "class"
        if len(toks) > mx:
            return "max_records"
        if tp is not None and len(toks) > tp:
            ap = req.get("approval")
            if not ap or ap["approver"] == cid or roles.get(ap["approver"]) != ("risk", "acme"):
                return "two-person"
        if hours is not None:
            import time as _t
            tm = _t.gmtime(now)
            if tm.tm_wday > 4 or not hours[0] <= tm.tm_hour < hours[1]:
                return "time window"
        return ""


if __name__ == "__main__":
    unittest.main()
