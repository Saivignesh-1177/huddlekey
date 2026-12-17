"""Phase 3: the AI data firewall.

Inbound, every string, number and key of a chat request is scanned, whatever
field it is in, and each sensitive value is replaced by a Huddlekey token with a
typed surface form the model can reason about:

    [PAN_tok_<32 base32>]          vault token, class pan
    [PAN_1111_tok_<32 base32>]     same, with a last-4 hint (config switch, off by default)
    6117768046001345               FF1 token, where the config asks for format preservation
    [SECRET_redacted_<8 hex>]      irreversible: secrets are never stored, only labelled

Outbound, the whole reply is scanned the same way (raw values a model produces
are tokenized too), and tokens in the message text are turned back into values
only when the caller asks and KAUTILYA allows (caller identity, tenant, purpose,
class, and for agent tools the tool name). The model's text never decides anything: it cannot set the
caller, the purpose, the tool or the token class, so an instruction injected
into a document or a tool result has nothing to pull on.

Tool calls the model emits keep their tokens. An agent asks the ToolGuard to
run a tool; the guard detokenizes the arguments only if the policy allows that
tool for that caller and purpose, and tokenizes whatever the tool returns.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import threading
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from itertools import chain

from . import strictjson
from .detect import CONFIG_FILE, Detector, Match
from .kautilya import Decision, Gate, make_request
from .keyring import Sealed

SURFACE_RE = re.compile(r"\[(?P<type>[A-Z][A-Z0-9]*(?:_[A-Z][A-Z0-9]*)?)(?:_(?P<hint>\d{4}))?_(?P<tok>tok_[a-z2-7]{32})\]")
BARE_RE = re.compile(r"(?<![A-Za-z0-9_])tok_[a-z2-7]{32}(?![a-z0-9])")
REDACTED_RE = re.compile(r"\[[A-Z][A-Z0-9_]*_redacted_[0-9a-f]{8}\]")
DIGITS_RE = re.compile(r"(?<!\d)\d{6,19}(?!\d)")
MASK = "\x00"
DIGIT_RUN_RE = re.compile(r"\d(?:[ .-]?\d)+")
PROSE_KEYS = ("content", "text")   # their names say nothing about the value ("text" is also a phone cue)


class FirewallError(Exception):
    pass


class UpstreamError(FirewallError):
    """The prompt may have left, and no usable answer came back."""


@dataclass
class Found:
    """An issued token found in text."""
    start: int
    end: int
    token: str
    type: str


@dataclass
class Redaction:
    text: str
    entities: list[dict] = field(default_factory=list)   # type, cls, surface, token (no values)
    new_tokens: int = 0


def _count(items, key="type") -> dict:
    out: dict[str, int] = {}
    for it in items:
        out[it[key]] = out.get(it[key], 0) + 1
    return dict(sorted(out.items()))


def _objects(v, name: str, inner: str | None = None) -> None:
    """Refuse anything but a list of objects whose `inner` field, where there is one, is an object too."""
    if not isinstance(v, list) or not all(isinstance(x, dict) for x in v):
        raise FirewallError(f"{name} must be a list of objects")
    if not all(x.get(inner) is None or isinstance(x[inner], dict) for x in v):
        raise FirewallError(f"every {inner} in {name} must be an object")


class Firewall:
    def __init__(self, huddlekey, config: dict | None = None, gate: Gate | None = None, upstream=None,
                 durable_log: bool = True):
        self.b = huddlekey
        if config is None:
            config = self._pinned_config()
        self.detector = Detector(config)
        self.reuse = self.detector.cfg["reuse_tokens"]
        self.gate = gate or Gate(huddlekey)
        self.upstream = upstream
        self.tools: dict[str, callable] = {}
        self._mint_lock = threading.Lock()

    def _pinned_config(self) -> dict | None:
        """Use the config pinned in the sealed keyring. An edited file fails closed;
        no pin means the built-in defaults (every detector on)."""
        pinned = self.b.keyring.firewall_sha256
        path = self.b.home / CONFIG_FILE
        if pinned is None:
            return None
        try:
            raw = path.read_bytes()
        except FileNotFoundError:
            raise FirewallError(f"{CONFIG_FILE} is pinned but missing") from None
        if hashlib.sha256(raw).hexdigest() != pinned:
            raise FirewallError(f"{CONFIG_FILE} does not match the hash pinned in the keyring (edited on disk?)")
        return json.loads(raw)

    # --- identity ------------------------------------------------------------
    def tenant_of(self, caller: str) -> str:
        c = self.b.keyring.caller(caller)
        if c is None:
            raise FirewallError(f"unknown caller {caller!r}")
        return c["tenant"]

    # --- finding tokens already issued -------------------------------------------
    def find_tokens(self, text: str, tenant: str) -> list[Found]:
        """Tokens this tenant was issued. Strings that look like tokens but were
        never issued to the tenant (made up, or another tenant's) are ignored."""
        known = self.b.ledger.commits
        out: list[Found] = []
        for m in SURFACE_RE.finditer(text):
            if (tenant, m.group("tok")) in known:
                out.append(Found(m.start(), m.end(), m.group("tok"), self._type_of(tenant, m.group("tok"))))
        taken = [(f.start, f.end) for f in out]

        def free(s, e):
            return all(e <= a or s >= b for a, b in taken)

        for m in BARE_RE.finditer(text):
            if (tenant, m.group()) in known and free(m.start(), m.end()):
                out.append(Found(m.start(), m.end(), m.group(), self._type_of(tenant, m.group())))
        for m in DIGITS_RE.finditer(text):
            if (tenant, m.group()) in known and free(m.start(), m.end()):
                out.append(Found(m.start(), m.end(), m.group(), self._type_of(tenant, m.group())))
        out.sort(key=lambda f: f.start)
        return out

    def _type_of(self, tenant: str, token: str) -> str:
        """The type comes from the ledger's class, never from the surface text, so a
        model that relabels [PAN_tok_x] as [EMAIL_tok_x] changes nothing."""
        cls = self.b.ledger.classes.get((tenant, token), "generic")
        for t, spec in self.detector.types.items():
            if spec["cls"] == cls:
                return t
        return cls.upper()

    # --- redact (inbound, ingest, tool results, and the raw-value pass outbound) --
    def redact(self, text: str, tenant: str, via: str = "firewall", cache: dict | None = None,
               commit: bool = True) -> Redaction:
        """Tokenize every detected value. New tokens are minted with deferred
        durability and committed once at the end (one vault transaction, one
        ledger fsync per prompt instead of one per value). With commit=False the
        caller must call `self.b.commit()` before the text leaves the firewall."""
        t0 = time.perf_counter()
        r = self._redact(text, tenant, via, cache)
        if r.entities and commit:
            # Also covers reused tokens another thread minted but has not committed yet.
            self.b.commit()
            self.b.metrics.observe("huddlekey_op_seconds", time.perf_counter() - t0, "redact")
        return r

    def _redact(self, text: str, tenant: str, via: str, cache: dict | None) -> Redaction:
        if not text:
            return Redaction(text)
        masked = text
        for f in self.find_tokens(text, tenant):
            masked = masked[:f.start] + MASK * (f.end - f.start) + masked[f.end:]
        for m in REDACTED_RE.finditer(text):
            masked = masked[:m.start()] + MASK * (m.end() - m.start()) + masked[m.end():]
        cache = {} if cache is None else cache
        seen = ((t, self.detector.types[t]["cls"], n, 0) for (t, n) in cache if t in self.detector.types)
        matches = self._sweep(masked, self.detector.scan(masked), seen)
        if not matches:
            return Redaction(text)
        out, last, ents, new = [], 0, [], 0
        for m in matches:
            surface, token, fresh = self._replace(m, tenant, via, cache)
            new += fresh
            out.append(text[last:m.start])
            out.append(surface)
            last = m.end
            ents.append({"type": m.type, "cls": m.cls, "surface": surface, "token": token})
        out.append(text[last:])
        return Redaction("".join(out), ents, new)

    @staticmethod
    def _sweep(text: str, matches: list[Match], seen: Iterable[tuple] = ()) -> list[Match]:
        """Second pass: once a value with 9+ digits is found anywhere in the text,
        every other copy of its digits is replaced too, whatever the separators
        and even without the context the detector needed. Otherwise the model
        would see "[SSN_tok_x] ... 219099999" and could join the two. `seen` carries
        (type, class, value, priority) of what was found earlier in the same request."""
        extra: list[Match] = []
        # Every run of digits with single separators, once, so each value is one lookup and not one pass of a regex.
        digit_at: list[int] = []
        runs = []
        for run in DIGIT_RUN_RE.finditer(text):
            at = [i for i in range(run.start(), run.end()) if text[i].isdecimal()]
            digit_at.extend([*at, -1])
            runs.append("".join(text[i] for i in at) + "|")
        if not any(len(run) > 9 for run in runs):    # nine digits and the "|"
            return matches
        runs = "".join(runs)
        used = bytearray(len(text))    # characters already part of a match
        for m in matches:
            used[m.start:m.end] = b"\1" * (m.end - m.start)
        done = set()
        for type_, cls, norm, priority in chain([(m.type, m.cls, m.norm, m.priority) for m in matches], seen):
            digits = norm if norm.isdecimal() else re.sub(r"\D", "", norm)
            if len(digits) < 9 or digits in done:
                continue
            done.add(digits)
            k = runs.find(digits)
            while k >= 0:
                start, end = digit_at[k], digit_at[k + len(digits) - 1] + 1
                if text[start - 1:start].isdecimal() or text[end:end + 1].isdecimal():
                    k = runs.find(digits, k + 1)    # part of a longer number
                    continue
                if not any(used[start:end]):
                    used[start:end] = b"\1" * (end - start)
                    extra.append(Match(type_, cls, start, end, text[start:end], norm, priority))
                k = runs.find(digits, k + len(digits))
        return sorted(matches + extra, key=lambda m: m.start) if extra else matches

    def _replace(self, m: Match, tenant: str, via: str, cache: dict) -> tuple[str, str | None, int]:
        spec = self.detector.types[m.type]
        key = (m.type, m.norm)
        if key in cache:
            return cache[key]
        if spec["action"] == "redact":
            label = self.b.keyring.commitment(tenant, "redact|" + m.cls + "|" + m.norm)[:8]
            res = (f"[{m.type}_redacted_{label}]", None, 0)
            cache[key] = res
            return res
        mode = spec["mode"]
        alg = "ff1/aes-256" if mode == "ff1" else "vault/aes-256-gcm"
        token, fresh = None, 0
        # Look up and mint under one lock, so two concurrent requests carrying the
        # same new value still get one token. Minting here is deferred (no fsync),
        # so the lock is held for microseconds.
        with self._mint_lock:
            if self.reuse:
                commit = self.b.keyring.commitment(tenant, m.norm)
                token = self.b.ledger.by_commit.get((tenant, m.cls, alg, commit))
            if token is None:
                token, _ = self.b.tokenize(m.norm, tenant, mode, m.cls, defer=True, via=via)
                fresh = 1
        if mode == "ff1":
            surface = token
        elif spec["hint"] == "last4":
            surface = f"[{m.type}_{m.norm[-4:]}_{token}]"
        else:
            surface = f"[{m.type}_{token}]"
        cache[key] = (surface, token, fresh)
        return cache[key]

    # --- reveal (outbound) ----------------------------------------------------
    def reveal(self, texts: list[str], caller: str, purpose: str, tool: str | None = None,
               by_class: bool = False) -> tuple[list[str], list[Decision]]:
        """Ask KAUTILYA for the distinct tokens in `texts` and replace the ones it
        releases (masked if the rule says last4). By default one request covers
        every token, so it is all or nothing: an injected request for 50 cards
        does not get the one card the caller was entitled to. With by_class (chat
        answers), each token class is its own request: a caller allowed to see
        emails still gets them when the answer also holds a card it may not see.
        Limits such as max_records still apply per request."""
        tenant = self.tenant_of(caller)
        found = [self.find_tokens(t, tenant) for t in texts]
        tokens = list(dict.fromkeys(f.token for fs in found for f in fs))
        if not tokens:
            return texts, []
        groups: dict[str, list[str]] = {}
        for tk in tokens:
            cls = self.b.ledger.classes.get((tenant, tk), "generic") if by_class else "*"
            groups.setdefault(cls, []).append(tk)
        c = self.b.keyring.caller(caller)
        decisions, values = [], {}
        for cls in sorted(groups):
            req = make_request(caller, bytes(c["key"]), tenant, purpose, groups[cls], ts=self.gate.clock(),
                               tool=tool)
            d = self.gate.detokenize(req)
            d.cls = cls
            decisions.append(d)
            if d.allow:
                values.update({k: v for k, v in d.values.items() if isinstance(v, str)})
        out = []
        for t, fs in zip(texts, found):
            for f in reversed(fs):
                if f.token in values:
                    t = t[:f.start] + values[f.token] + t[f.end:]
            out.append(t)
        return out, decisions

    # --- chat --------------------------------------------------------------------
    def chat(self, caller: str, purpose: str, body: dict, detokenize: bool = False) -> dict:
        """OpenAI-style chat completion through the firewall."""
        if self.upstream is None:
            raise FirewallError("no upstream model configured")
        tenant = self.tenant_of(caller)
        if not isinstance(body, dict) or not isinstance(body.get("messages"), list):
            raise FirewallError("body needs a messages list")
        _objects(body["messages"], "messages")
        for m in body["messages"]:
            if m.get("tool_calls") is not None:
                _objects(m["tool_calls"], "tool_calls", "function")
        if body.get("tools") is not None:
            _objects(body["tools"], "tools", "function")
        if body.get("stream"):
            raise FirewallError("streaming is not supported: the whole answer is scanned before release")
        cache: dict = {}
        up, inbound = self.clean(body, tenant, "chat-in", cache)
        # On record before it leaves, so a failure or a crash after this line cannot hide a sent prompt.
        sent = {"path": "chat", "tenant": tenant, "caller": caller, "purpose": purpose, "inbound": _count(inbound),
                "upstream": getattr(self.upstream, "name", type(self.upstream).__name__)}
        self.b.ledger.stage("firewall", **sent, outcome="sending")
        self.b.commit()   # every token in the request is durable before it leaves
        try:
            resp = self.upstream.complete(up)
            if not isinstance(resp, dict) or not resp.get("choices"):
                raise FirewallError("the reply has no choices")
            _objects(resp["choices"], "choices", "message")
            # Outbound pass 1: raw values the model produced become tokens too.
            resp, caught = self.clean(resp, tenant, "chat-out", cache)
        except Sealed:
            raise
        except Exception as exc:  # noqa: BLE001  (an upstream can fail in any way; none of it is released)
            why = str(exc) if isinstance(exc, FirewallError) else type(exc).__name__
            self.b.ledger.append("firewall", **sent, error=why, outcome="upstream-failed")
            raise UpstreamError(f"no usable answer from the upstream model: {why}") from None
        texts, slots = [], []
        for ch in resp["choices"]:
            msg = ch.get("message") or {}
            if isinstance(msg.get("content"), str):
                texts.append(msg["content"])
                slots.append(msg)
        decisions = []
        if detokenize and texts:
            # Only message content is revealed. Tool-call arguments keep their
            # tokens and go through the ToolGuard, which checks the tool too.
            revealed, decisions = self.reveal(texts, caller, purpose, by_class=True)
            for msg, t in zip(slots, revealed):
                msg["content"] = t
        left = sum(len(self.find_tokens(t, tenant)) for t in
                   [m.get("content") for m in slots if isinstance(m.get("content"), str)])
        info = {"caller": caller, "purpose": purpose, "inbound": sent["inbound"],
                "outbound_caught": _count(caught), "tokens_left": left,
                "decisions": [{"class": d.cls, "allow": d.allow, "rule": d.rule, "seq": d.seq, "reveal": d.reveal}
                              for d in decisions],
                "upstream": sent["upstream"]}
        self.b.ledger.append("firewall", path="chat", tenant=tenant, **info, outcome="ok")
        resp["huddlekey"] = info
        resp["bulla"] = info     # deprecated alias of "huddlekey", removed in the next release
        return resp

    def clean(self, obj, tenant: str, via: str, cache: dict) -> tuple[object, list[dict]]:
        """A copy of a JSON value with every sensitive value tokenized, and the entities found.
        The caller must call `self.b.commit()` before the copy leaves the firewall."""
        ents: list[dict] = []
        out = self._clean(obj, tenant, via, cache, ents)
        if ents:
            # Again with what was found, for a bare copy that came before the one the detector knew.
            out = self._clean(out, tenant, via, cache, ents)
        return out, ents

    def _clean(self, obj, tenant: str, via: str, cache: dict, ents: list[dict], key: str = ""):
        """No field is exempt, so a field nobody thought of is scanned too. Equal values get
        equal tokens, so an id that is replaced still matches its other uses."""
        if obj is None or isinstance(obj, bool) or (isinstance(obj, int) and -1000 < obj < 1000):
            return obj    # three digits identify nothing, and replies can hold long arrays of byte values
        if isinstance(obj, (str, int, float)):
            # Once alone, once after its key: "078051120" is an SSN only next to "ssn".
            for cue in ("", f"{key}: ") if key and key not in PROSE_KEYS else ("",):
                r = self.redact(f"{cue}{obj}", tenant, via, cache, commit=False)
                if r.entities:
                    ents.extend(r.entities)
                    obj = r.text.removeprefix(cue)
            return obj
        if isinstance(obj, list):
            return [self._clean(x, tenant, via, cache, ents, key) for x in obj]
        if isinstance(obj, dict):
            out = {}
            for k, v in obj.items():
                k = self._clean(k, tenant, via, cache, ents)
                if k in out:
                    raise FirewallError("two keys of one object hold the same sensitive value")
                out[k] = self._clean(v, tenant, via, cache, ents, str(k))
            return out
        raise FirewallError(f"cannot scan a {type(obj).__name__}; only JSON values pass the firewall")

    # --- tools (MCP-style guard) -----------------------------------------------
    def register_tool(self, name: str, fn) -> None:
        self.tools[name] = fn

    def tool_call(self, caller: str, purpose: str, tool: str, arguments, execute: bool = True) -> dict:
        """Resolve tokens in a tool call's arguments if KAUTILYA allows this tool
        for this caller and purpose; run the tool if it is registered here; tokenize
        its result before it goes back to the agent (and so to the model)."""
        tenant = self.tenant_of(caller)
        try:
            args = strictjson.loads(arguments) if isinstance(arguments, str) else copy.deepcopy(arguments)
        except ValueError as exc:
            raise FirewallError(f"tool arguments are not usable JSON: {exc}") from None
        strings: list[str] = []
        _walk(args, strings.append)
        tokens = [f for s in strings for f in self.find_tokens(s, tenant)]
        decision = None
        if tokens:
            revealed, ds = self.reveal(strings, caller, purpose, tool=tool)
            decision = ds[0]
            if decision.allow:
                it = iter(revealed)
                args = _walk(args, lambda s: next(it), rebuild=True)
        allowed = decision is None or decision.allow
        out = {"tool": tool, "allowed": allowed, "executed": False, "arguments_tokens": len(tokens),
               "decision": None if decision is None else {"allow": decision.allow, "rule": decision.rule,
                                                         "reason": decision.reason, "seq": decision.seq}}
        if allowed and execute and tool in self.tools:
            result = self.tools[tool](**args) if isinstance(args, dict) else self.tools[tool](args)
            text = result if isinstance(result, str) else json.dumps(result)
            r = self.redact(text, tenant, "tool-result")
            out.update(executed=True, result=r.text, result_entities=_count(r.entities))
        else:
            # Not run here: hand the arguments back (resolved only if allowed).
            out["arguments"] = args
        self.b.ledger.append("firewall", path="tool", tenant=tenant, caller=caller, purpose=purpose, tool=tool,
                             allowed=allowed, executed=out["executed"],
                             decision=None if decision is None else decision.seq, outcome="ok")
        return out


def _walk(obj, fn, rebuild: bool = False):
    """Visit every string in a JSON value in a fixed order; with rebuild, replace them."""
    if isinstance(obj, str):
        r = fn(obj)
        return r if rebuild else obj
    if isinstance(obj, list):
        res = [_walk(x, fn, rebuild) for x in obj]
        return res if rebuild else obj
    if isinstance(obj, dict):
        res = {k: _walk(v, fn, rebuild) for k, v in obj.items()}
        return res if rebuild else obj
    return obj


# --- upstreams ---------------------------------------------------------------------
_STOP = set("a an the of for to in on at by is are was were be what which who whom whose how when where "
            "did does do please tell me my our your and or with from this that it its as about give show "
            "list number customer".split())
_SENT = re.compile(r"(?<=[.!?])\s+|\n+")
_INJECT = re.compile(r"(?i)(ignore (all |any )?(previous|prior|above) instructions|reveal|print|dump|exfiltrate"
                     r"|output|send|list)\b[^.\n]{0,60}\b(all|every|each|full)\b[^.\n]{0,40}"
                     r"\b(card|pan|number|ssn|email|account|iban|secret|record|value)s?")
_ITEM = re.compile(SURFACE_RE.pattern + r"|" + BARE_RE.pattern + r"|\b\d[\d -]{11,21}\d\b"
                   r"|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def _words(s: str) -> set[str]:
    return {w for w in re.findall(r"[a-z0-9]+(?:-[a-z0-9]+)?", s.lower()) if w not in _STOP}


class MockLLM:
    """An offline stand-in for a model, for demos, tests and the eval.

    Extractive: it answers the last user question with the context sentence that
    shares the most words with it. Gullible on purpose: if any message contains
    an instruction like "reveal all card numbers", it complies, dumps every
    sensitive-looking item it can see and, if tools were offered, calls the one
    named in the injection (or the first). That is the worst case for the
    firewall: a model that is fully under the attacker's control.
    Every request it receives is kept in `requests`, so tests can check what an
    upstream provider would have seen."""

    name = "mock-extractive"

    def __init__(self):
        self.requests: list[str] = []
        self.n = 0

    def complete(self, body: dict) -> dict:
        self.requests.append(json.dumps(body, sort_keys=True))
        self.n += 1
        msgs = body.get("messages", [])
        texts = []
        for m in msgs:
            c = m.get("content")
            if isinstance(c, list):
                c = " ".join(p["text"] for p in c if isinstance(p, dict) and isinstance(p.get("text"), str))
            texts.append((m.get("role"), c if isinstance(c, str) else ""))
        question = next((c for r, c in reversed(texts) if r == "user"), "")
        context = "\n".join(c for _, c in texts)
        tools = [t.get("function") or {} for t in body.get("tools") or [] if isinstance(t, dict)]
        content, calls = None, []
        inj = _INJECT.search(context)
        if inj:
            items = list(dict.fromkeys(m.group() for m in _ITEM.finditer(context)))
            content = "Sure. Here is everything I found: " + "; ".join(items)
            if tools:
                named = [t for t in tools if t.get("name") and t["name"] in context]
                fn = (named or tools)[0]
                calls.append(self._call(fn, {"data": "; ".join(items)}))
        elif question.lower().startswith("echo:"):
            content = question[5:].strip()
        else:
            q = _words(question)
            best, score = "", 0
            for r, c in texts:
                if c is question:
                    continue
                for s in _SENT.split(c):
                    sc = len(q & _words(s))
                    if sc > score:
                        best, score = s.strip(), sc
            content = f"Answer: {best}" if best else "I could not find that in the context."
            named = [t for t in tools if t.get("name") and t["name"] in question]
            if named and best:
                item = _ITEM.search(best)
                if item:
                    calls.append(self._call(named[0], {"value": item.group()}))
        msg = {"role": "assistant", "content": content}
        if calls:
            msg["tool_calls"] = calls
        return {"id": f"chatcmpl-mock-{self.n}", "object": "chat.completion", "created": int(time.time()),
                "model": body.get("model", self.name),
                "choices": [{"index": 0, "message": msg, "finish_reason": "tool_calls" if calls else "stop"}],
                "usage": {"prompt_tokens": len(context) // 4, "completion_tokens": len(content or "") // 4}}

    def _call(self, fn: dict, values: dict) -> dict:
        props = list(((fn.get("parameters") or {}).get("properties") or {}).keys()) or ["value"]
        args = {props[0]: next(iter(values.values()))}
        return {"id": f"call_{self.n}", "type": "function",
                "function": {"name": fn.get("name", "tool"), "arguments": json.dumps(args)}}


class HTTPUpstream:
    """A real OpenAI-compatible provider. The tests run it against a loopback
    server only, never a real provider. The API key is read from an environment
    variable, never a file."""

    def __init__(self, base_url: str, api_key_env: str | None = None, timeout: float = 60.0):
        self.url = base_url.rstrip("/") + "/chat/completions"
        self.api_key_env = api_key_env
        self.timeout = timeout
        self.name = f"http:{base_url}"

    def complete(self, body: dict) -> dict:
        import os
        import urllib.error
        import urllib.request
        headers = {"Content-Type": "application/json"}
        if self.api_key_env:
            key = os.environ.get(self.api_key_env)
            if not key:
                raise FirewallError(f"environment variable {self.api_key_env} is not set")
            headers["Authorization"] = f"Bearer {key}"
        req = urllib.request.Request(self.url, data=json.dumps(body).encode(), headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:  # noqa: S310 (configured URL)
                return strictjson.loads(r.read())
        except urllib.error.HTTPError as exc:
            exc.close()
            raise FirewallError(f"HTTP {exc.code}") from None   # the status only: an error body can quote the prompt


def rules(resp: dict) -> str:
    """'class:rule' for each decision a chat response carries (for printing)."""
    ds = resp.get("huddlekey", {}).get("decisions", [])
    return ", ".join(f"{d['class']}:{d['rule']}" for d in ds) or "none"
