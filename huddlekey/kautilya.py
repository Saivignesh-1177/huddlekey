"""KAUTILYA: detokenization policy engine. Default deny; every decision is logged.

The Arthashastra lists forty ways an official can embezzle from the treasury
and assumes officials will try. This module makes the same assumption about
callers: a valid identity asking for data is the normal shape of an insider
attack, so who is asking is only the first question.

A request is a JSON object signed by the caller with its HMAC-SHA256 API key:

  {"v": 1, "caller": "support-1", "tenant": "acme", "purpose": "refund",
   "tokens": ["tok_..."], "ts": 1765100000, "nonce": "<32 hex>", "sig": "<hex>"}

Checks, in order. The first one that fails decides, and its id goes in the ledger:

  SYS-policy-integrity  policy file missing, unparseable or not the pinned hash
  SYS-malformed         request shape
  SYS-auth              unknown caller or bad signature
  SYS-stale             ts outside +/- window (default 120 s)
  SYS-replay            (caller, nonce) already seen inside the window
  SYS-tenant            caller is bound to another tenant
  <deny rule id>        an explicit deny rule matches (deny wins)
  DEFAULT-deny          no allow rule matches role, tenant, purpose and every token class
  <id>:time-window      the matching rule is outside its hours or days
  <id>:max-records      more records than the rule allows in one request
  <id>:two-person       above the rule's threshold without a valid second approver
  <id>:rate             caller's request or record budget for the rule is spent
  <id>                  allow

Every decision (allow or deny) is appended to KHIPU before anything is
detokenized, and allowed detokenize entries carry the decision's seq.

Phase 3 (AI firewall) adds two optional rule properties and one request field:

  "tools": [...]     The request may carry "tool" (the agent tool the values are
                     for). An allow rule matches a tool request only if it lists
                     the tool, and never matches a request without one; an allow
                     rule without "tools" never matches a tool request. A deny
                     rule without "tools" applies to every request; with "tools"
                     it applies only to those tools.
  "reveal": "full" | "last4"   what an allowed caller gets back (default full).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

from . import strictjson

POLICY_FILE = "policy.json"
REQ_DOMAIN = b"bulla/kautilya/request/v1\n"
APPROVE_DOMAIN = b"bulla/kautilya/approve/v1\n"
DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
WINDOW_S = 120
REVEALS = ("full", "last4")


class PolicyError(ValueError):
    pass


class KeyFileError(ValueError):
    pass


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def _names(v) -> bool:
    """A non-empty list of non-empty strings. A bare string would match by substring."""
    return isinstance(v, list) and bool(v) and all(isinstance(x, str) and x for x in v)


# --- policy file -------------------------------------------------------------
_LIST_FIELDS = ("roles", "tenants", "classes", "purposes")


def parse_policy(raw: bytes) -> dict:
    """Parse and validate. Unknown keys are errors, so a typo cannot silently
    drop a constraint."""
    try:
        pol = strictjson.loads(raw)
    except ValueError as exc:
        raise PolicyError(f"policy is not valid JSON: {exc}") from None
    if not isinstance(pol, dict) or pol.get("version") != 1:
        raise PolicyError("policy needs \"version\": 1")
    if pol.get("default") != "deny":
        raise PolicyError("policy default must be \"deny\"; allow-by-default is not supported")
    extra = set(pol) - {"version", "default", "description", "rules"}
    if extra:
        raise PolicyError(f"unknown top-level keys: {sorted(extra)}")
    rules = pol.get("rules")
    if not isinstance(rules, list) or not rules:
        raise PolicyError("policy needs a non-empty \"rules\" list")
    allowed = {"id", "effect", "description", *_LIST_FIELDS, "hours_utc", "days", "max_records",
               "two_person_above", "approver_roles", "rate", "tools", "reveal"}
    ids = set()
    for r in rules:
        if not isinstance(r, dict):
            raise PolicyError("every rule must be a JSON object")
        rid = r.get("id")
        if not isinstance(rid, str) or not rid or rid in ids or rid.startswith(("SYS-", "DEFAULT")):
            raise PolicyError(f"rule id {rid!r} missing, duplicate or reserved")
        ids.add(rid)
        if set(r) - allowed:
            raise PolicyError(f"{rid}: unknown keys {sorted(set(r) - allowed)}")
        if r.get("effect") not in ("allow", "deny"):
            raise PolicyError(f"{rid}: effect must be allow or deny")
        for f in _LIST_FIELDS:
            if not _names(r.get(f)):
                raise PolicyError(f"{rid}: {f} must be a non-empty list of strings (use [\"*\"] for any)")
        if "hours_utc" in r:
            h = r["hours_utc"]
            if not (isinstance(h, list) and len(h) == 2 and all(isinstance(x, int) and 0 <= x <= 24 for x in h)):
                raise PolicyError(f"{rid}: hours_utc must be [start, end] with 0..24")
            if h != [0, 24] and h[0] % 24 == h[1] % 24:
                raise PolicyError(f"{rid}: hours_utc {h} covers no hour, so the rule would never apply")
        for f in ("tools", "approver_roles", "days"):
            if f in r and not _names(r[f]):
                raise PolicyError(f"{rid}: {f} must be a non-empty list of strings")
        if "reveal" in r and (r["effect"] != "allow" or r["reveal"] not in REVEALS):
            raise PolicyError(f"{rid}: reveal is for allow rules and must be one of {REVEALS}")
        if "days" in r and not set(r["days"]) <= set(DAYS):
            raise PolicyError(f"{rid}: days must be from {DAYS}")
        if r["effect"] == "allow":
            if not isinstance(r.get("max_records"), int) or r["max_records"] < 1:
                raise PolicyError(f"{rid}: allow rules need max_records >= 1")
            if "two_person_above" in r:
                if not isinstance(r["two_person_above"], int) or not r.get("approver_roles"):
                    raise PolicyError(f"{rid}: two_person_above needs an int and approver_roles")
            rate = r.get("rate")
            if not (isinstance(rate, dict) and set(rate) == {"window_s", "max_requests", "max_records"}
                    and all(isinstance(v, int) and v > 0 for v in rate.values())):
                raise PolicyError(f"{rid}: allow rules need rate {{window_s, max_requests, max_records}}")
    return pol


# --- requests (client side) --------------------------------------------------
def _body(req: dict) -> dict:
    body = {k: req[k] for k in ("v", "caller", "tenant", "purpose", "tokens", "ts", "nonce")}
    if "tool" in req:
        body["tool"] = req["tool"]
    return body


def request_digest(req: dict) -> str:
    return hashlib.sha256(_canon(_body(req))).hexdigest()


def make_request(caller: str, key: bytes, tenant: str, purpose: str, tokens: list[str],
                 ts: float | None = None, nonce: str | None = None, tool: str | None = None) -> dict:
    req = {"v": 1, "caller": caller, "tenant": tenant, "purpose": purpose, "tokens": list(tokens),
           "ts": int(time.time() if ts is None else ts), "nonce": nonce or secrets.token_hex(16)}
    if tool is not None:
        req["tool"] = tool
    req["sig"] = hmac.new(bytes(key), REQ_DOMAIN + _canon(req), hashlib.sha256).hexdigest()
    return req


def approve(req: dict, approver: str, key: bytes) -> dict:
    """Second person signs the request digest. Returns a new request with the approval."""
    sig = hmac.new(bytes(key), APPROVE_DOMAIN + request_digest(req).encode(), hashlib.sha256).hexdigest()
    return {**req, "approval": {"approver": approver, "sig": sig}}


def load_key_file(path: Path) -> tuple[str, bytes]:
    import base64
    try:
        d = strictjson.loads(Path(path).read_text(encoding="utf-8"))
        caller, key = d["caller"], base64.b64decode(d["key"], validate=True)
    except (ValueError, KeyError, TypeError):
        caller = key = None
    if not (isinstance(caller, str) and caller and key):
        raise KeyFileError(f"{Path(path).name} is not a caller key file")
    return caller, key


def write_key_file(path: Path, caller: str, key: bytes) -> None:
    import base64
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"caller": caller, "key": base64.b64encode(key).decode()}), encoding="utf-8")


# --- gate (server side) ------------------------------------------------------
@dataclass
class Decision:
    allow: bool
    rule: str
    reason: str
    records: int = 0
    seq: int | None = None
    values: dict = field(default_factory=dict)
    reveal: str = "full"
    cls: str = ""      # set by the AI firewall when it asks per token class

    def line(self) -> str:
        return f"{'ALLOW' if self.allow else 'DENY '} rule={self.rule}  ({self.reason})"


def _match(lst: list[str], v: str) -> bool:
    return "*" in lst or v in lst


def _in_window(rule: dict, now: float) -> bool:
    tm = time.gmtime(now)
    if "days" in rule and DAYS[tm.tm_wday] not in rule["days"]:
        return False
    if "hours_utc" in rule:
        start, end = rule["hours_utc"]
        h = tm.tm_hour
        return start <= h < end if start <= end else (h >= start or h < end)
    return True


class Gate:
    def __init__(self, huddlekey, policy_path: Path | None = None, clock=time.time, window: int = WINDOW_S):
        self.b = huddlekey
        self.clock = clock
        self.window = window
        self.policy: dict | None = None
        self.policy_problem = ""
        path = Path(policy_path) if policy_path else self.b.home / POLICY_FILE
        pinned = self.b.keyring.policy_sha256
        try:
            raw = path.read_bytes()
            if pinned is None:
                self.policy_problem = "no policy pinned in the keyring"
            elif not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), pinned):
                self.policy_problem = "policy file does not match the pinned hash (edited on disk?)"
            else:
                self.policy = parse_policy(raw)
        except FileNotFoundError:
            self.policy_problem = f"policy file {path.name} missing"
        except PolicyError as exc:
            self.policy_problem = str(exc)
        self.nonces: dict[tuple[str, str], int] = {}
        self.usage: dict[tuple[str, str], deque] = {}
        # Phase 4: the gateway serves requests concurrently. Replay and rate state
        # are decided and logged under one lock, so two requests cannot both
        # spend the last unit of a budget.
        self._lock = threading.Lock()
        self._seed_state()

    def _seed_state(self) -> None:
        """Rebuild the replay cache and the rate budgets from the ledger, so a
        restart neither reopens the replay window nor refills anyone's budget."""
        now = self.clock()
        windows = {r["id"]: r["rate"]["window_s"] for r in (self.policy or {}).get("rules", [])
                   if r["effect"] == "allow"}
        for e in self.b.ledger.entries():
            if e.get("op") != "decision" or not e.get("authenticated") or not isinstance(e.get("rts"), int):
                continue
            if abs(now - e["rts"]) <= self.window:
                self.nonces[(e["caller"], e["nonce"])] = e["rts"]
            at = e.get("at")
            if (e.get("effect") == "allow" and e.get("rule") in windows and isinstance(at, (int, float))
                    and 0 <= now - at < windows[e["rule"]]):
                self.usage.setdefault((e["caller"], e["rule"]), deque()).append((at, e.get("records", 0)))

    # --- the decision ---------------------------------------------------------
    def decide(self, req: dict) -> tuple[Decision, dict]:
        """Pure decision plus the fields to log. Mutates replay and rate state."""
        info = {"caller": str(req.get("caller"))[:64] if isinstance(req, dict) else "?",
                "authenticated": False}

        def deny(rule, reason, n=0):
            return Decision(False, rule, reason, n), info

        if self.policy is None:
            return deny("SYS-policy-integrity", self.policy_problem)
        try:
            body = _body(req)
            sig = req["sig"]
            ok_shape = (body["v"] == 1 and isinstance(body["tokens"], list) and body["tokens"]
                        and all(isinstance(t, str) for t in body["tokens"])
                        and isinstance(body["ts"], int) and isinstance(body["nonce"], str)
                        and len(body["nonce"]) >= 16 and isinstance(sig, str)
                        and isinstance(body.get("tool", ""), str)
                        and all(isinstance(body[k], str) for k in ("caller", "tenant", "purpose")))
        except (KeyError, TypeError):
            ok_shape = False
        if not ok_shape:
            return deny("SYS-malformed", "request is missing fields or has wrong types")
        info.update(tenant=body["tenant"], purpose=body["purpose"], nonce=body["nonce"], rts=body["ts"],
                    req=request_digest(req))
        tool = body.get("tool")
        if tool is not None:
            info["tool"] = tool
        caller = self.b.keyring.caller(body["caller"])
        if caller is None:
            return deny("SYS-auth", "unknown caller")
        expect = hmac.new(bytes(caller["key"]), REQ_DOMAIN + _canon(body), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expect, sig):
            return deny("SYS-auth", "bad request signature")
        info["authenticated"] = True
        now = self.clock()
        info["at"] = round(now, 3)
        if abs(now - body["ts"]) > self.window:
            return deny("SYS-stale", f"request ts is {int(now - body['ts'])} s off, window is {self.window} s")
        nkey = (body["caller"], body["nonce"])
        if nkey in self.nonces:
            return deny("SYS-replay", "nonce already used")
        self.nonces[nkey] = body["ts"]
        if len(self.nonces) > 10000:
            self.nonces = {k: v for k, v in self.nonces.items() if abs(now - v) <= self.window}
        role, tenant = caller["role"], body["tenant"]
        info["role"] = role
        if caller["tenant"] != tenant:
            return deny("SYS-tenant", f"caller is bound to tenant {caller['tenant']!r}")
        tokens = list(dict.fromkeys(body["tokens"]))
        n = len(tokens)
        classes = sorted({self.b.ledger.classes.get((tenant, t), "unknown") for t in tokens})
        info["classes"] = classes

        def base_match(r):
            if r["effect"] == "allow":
                # allow: tool requests need a rule that names the tool, and tool rules
                # are for tool requests only
                if ("tools" in r) != (tool is not None) or (tool is not None and not _match(r["tools"], tool)):
                    return False
            elif "tools" in r and (tool is None or not _match(r["tools"], tool)):
                return False
            return (_match(r["roles"], role) and _match(r["tenants"], tenant)
                    and _match(r["purposes"], body["purpose"]))

        for r in self.policy["rules"]:
            if r["effect"] == "deny" and base_match(r) and any(_match(r["classes"], c) for c in classes) \
                    and _in_window(r, now):
                return deny(r["id"], "explicit deny rule", n)
        cands = [r for r in self.policy["rules"] if r["effect"] == "allow" and base_match(r)
                 and all(_match(r["classes"], c) for c in classes)]
        if not cands:
            return deny("DEFAULT-deny", f"no allow rule for role={role} purpose={body['purpose']} "
                                        f"classes={','.join(classes)}", n)
        timely = [r for r in cands if _in_window(r, now)]
        if not timely:
            return deny(f"{cands[0]['id']}:time-window", "outside the rule's hours or days", n)
        r = timely[0]
        if n > r["max_records"]:
            return deny(f"{r['id']}:max-records", f"{n} records > max_records {r['max_records']}", n)
        if n > r.get("two_person_above", n):
            ok, why = self._check_approval(req, body, r)
            if not ok:
                return deny(f"{r['id']}:two-person",
                            f"{n} records > {r['two_person_above']} needs a second approver: {why}", n)
            info["approver"] = req["approval"]["approver"]
        rate = r["rate"]
        q = self.usage.setdefault((body["caller"], r["id"]), deque())
        while q and now - q[0][0] >= rate["window_s"]:
            q.popleft()
        used_req, used_rec = len(q), sum(x for _, x in q)
        if used_req + 1 > rate["max_requests"] or used_rec + n > rate["max_records"]:
            return deny(f"{r['id']}:rate", f"budget {used_req}/{rate['max_requests']} requests, "
                                           f"{used_rec}/{rate['max_records']} records per "
                                           f"{rate['window_s']} s; this asks for {n}", n)
        q.append((now, n))
        reveal = r.get("reveal", "full")
        if reveal != "full":
            info["reveal"] = reveal
        return Decision(True, r["id"], "allowed", n, reveal=reveal), info

    def _check_approval(self, req: dict, body: dict, rule: dict) -> tuple[bool, str]:
        ap = req.get("approval")
        if not isinstance(ap, dict) or not isinstance(ap.get("approver"), str) or not isinstance(ap.get("sig"), str):
            return False, "no approval attached"
        if ap["approver"] == body["caller"]:
            return False, "self-approval"
        who = self.b.keyring.caller(ap["approver"])
        if who is None:
            return False, "unknown approver"
        if who["tenant"] != body["tenant"]:
            return False, "approver is bound to another tenant"
        if who["role"] not in rule["approver_roles"]:
            return False, f"approver role {who['role']!r} is not in {rule['approver_roles']}"
        expect = hmac.new(bytes(who["key"]), APPROVE_DOMAIN + request_digest(req).encode(),
                          hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expect, ap["sig"]):
            return False, "approval signature invalid"
        return True, ""

    def _stage_decision(self, req: dict) -> Decision:
        with self._lock:
            d, info = self.decide(req)
            r = self.b.ledger.stage("decision", effect="allow" if d.allow else "deny", rule=d.rule,
                                    reason=d.reason, records=d.records, outcome="allow" if d.allow else "deny",
                                    **info)
        d.seq = r["seq"]
        m = getattr(self.b, "metrics", None)
        if m is not None:
            m.inc("huddlekey_policy_decisions_total", "allow" if d.allow else "deny", d.rule)
        return d

    def evaluate(self, req: dict) -> Decision:
        """Decide and log the decision to KHIPU. Nothing is detokenized here.
        Returns once the decision is durable."""
        d = self._stage_decision(req)
        self.b.ledger.sync(d.seq)
        return d

    def detokenize(self, req: dict) -> Decision:
        """Evaluate, then (on allow) detokenize each token. Per-token failures are
        reported by exception name; they are already in the ledger. A rule with
        "reveal": "last4" returns masked values; the ledger entry says so.

        The decision is in the ledger (in order, before any detokenize entry that
        cites it) before anything is decrypted. Phase 4 makes the decision and every
        detokenize entry durable in one group commit, and nothing is returned
        before that commit: a 150-record request costs one fsync, not 151."""
        d = self._stage_decision(req)
        try:
            if d.allow:
                extra = {"reveal": d.reveal} if d.reveal != "full" else {}
                if "tool" in req:
                    extra["tool"] = req["tool"]
                for tok in dict.fromkeys(req["tokens"]):
                    try:
                        v, _ = self.b.detokenize(tok, req["tenant"], caller=req["caller"], decision=d.seq,
                                                 defer=True, **extra)
                        d.values[tok] = mask(v, d.reveal)
                    except Exception as exc:  # noqa: BLE001  (logged by core.detokenize)
                        d.values[tok] = {"error": type(exc).__name__}
            self.b.ledger.sync()
        except BaseException:
            d.values.clear()   # never hand out values whose log entries may not be durable
            raise
        return d


def mask(value: str, reveal: str) -> str:
    """full: the value. last4: every character but the last four replaced, separators kept."""
    if reveal == "full":
        return value
    keep = 4
    out, seen = [], 0
    for ch in reversed(value):
        if ch.isalnum():
            out.append(ch if seen < keep else "*")
            seen += 1
        else:
            out.append(ch)
    return "".join(reversed(out))
