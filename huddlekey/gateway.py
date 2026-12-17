"""Phase 3: local HTTP gateway in front of the firewall (stdlib http.server).

  POST /v1/chat/completions   OpenAI-compatible; tokenize in, scan out, reveal only if allowed
  POST /v1/redact             {"text": "..."} or {"texts": [...]} -> tokenized text, entity types
  POST /v1/tool-call          {"tool": name, "arguments": {...}} -> MCP-style guard
  GET  /healthz                liveness: the process answers
  GET  /readyz                 readiness: unsealed, policy and config pinned and loaded,
                               ledger writable, vault readable (503 otherwise)
  GET  /metrics                Prometheus text format (counts and latencies, no values)

Every POST is signed by the caller with its KAUTILYA API key:

  X-Huddlekey-Caller, X-Huddlekey-Purpose, X-Huddlekey-Detokenize (0/1), X-Huddlekey-Ts, X-Huddlekey-Nonce,
  X-Huddlekey-Signature = HMAC-SHA256(key, domain | method | path | caller | purpose |
                                  detokenize | ts | nonce | SHA-256(body))

The purpose and the detokenize flag are inside the signature, so neither a
proxy nor anything the model writes can change them.

Phase 3 handled one request at a time under a lock, because the ledger had a
single writer. Phase 4 serves requests concurrently: KHIPU orders entries
under its own lock and shares fsyncs across requests (group commit), KAUTILYA
decides and logs under its lock, and only the nonce check here is serialized.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import strictjson
from .compat import gateway_headers
from .firewall import Firewall, FirewallError, UpstreamError
from .keyring import Sealed

HTTP_DOMAIN = b"bulla/gateway/http/v1\n"
MAX_BODY = 1 << 20
WINDOW_S = 120
READ_TIMEOUT_S = 30    # shortcut: per read, not per request; put a proxy in front if slow senders matter


def _canon(method, path, caller, purpose, detok, ts, nonce, body: bytes) -> bytes:
    return HTTP_DOMAIN + "\n".join([method, path, caller, purpose, detok, str(ts), nonce,
                                    hashlib.sha256(body).hexdigest()]).encode()


def sign_http(caller: str, key: bytes, method: str, path: str, body: bytes, purpose: str,
              detokenize: bool = False, ts: int | None = None, nonce: str | None = None) -> dict:
    ts = int(time.time()) if ts is None else int(ts)
    nonce = nonce or secrets.token_hex(16)
    d = "1" if detokenize else "0"
    sig = hmac.new(bytes(key), _canon(method, path, caller, purpose, d, ts, nonce, body), hashlib.sha256).hexdigest()
    return {"X-Huddlekey-Caller": caller, "X-Huddlekey-Purpose": purpose, "X-Huddlekey-Detokenize": d,
            "X-Huddlekey-Ts": str(ts), "X-Huddlekey-Nonce": nonce, "X-Huddlekey-Signature": sig,
            "Content-Type": "application/json"}


ROUTES = ("/v1/chat/completions", "/v1/redact", "/v1/tool-call", "/healthz", "/readyz", "/metrics")


class Gateway:
    def __init__(self, fw: Firewall, clock=time.time):
        self.fw = fw
        self.clock = clock
        self.lock = threading.Lock()     # guards the nonce cache only
        self.nonces: dict[tuple[str, str], int] = {}
        self.metrics = fw.b.metrics

    def authenticate(self, method: str, path: str, headers, body: bytes) -> tuple[str, str, bool]:
        h = gateway_headers({k.lower(): v for k, v in headers.items()})
        try:
            caller, purpose, d = h["x-huddlekey-caller"], h["x-huddlekey-purpose"], h.get("x-huddlekey-detokenize", "0")
            ts, nonce, sig = int(h["x-huddlekey-ts"]), h["x-huddlekey-nonce"], h["x-huddlekey-signature"]
        except (KeyError, ValueError):
            raise PermissionError("missing or malformed X-Huddlekey-* headers") from None
        c = self.fw.b.keyring.caller(caller)
        if c is None or d not in ("0", "1") or len(nonce) < 16:
            raise PermissionError("unknown caller or bad header values")
        expect = hmac.new(bytes(c["key"]), _canon(method, path, caller, purpose, d, ts, nonce, body),
                          hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expect.encode(), sig.encode()):
            raise PermissionError("bad signature")
        now = self.clock()
        if not now - WINDOW_S <= ts <= now + WINDOW_S:    # compared, not subtracted: ts can be too big for a float
            raise PermissionError("stale request")
        with self.lock:
            if (caller, nonce) in self.nonces:
                raise PermissionError("replayed nonce")
            self.nonces[(caller, nonce)] = ts
            if len(self.nonces) > 10000:
                self.nonces = {k: v for k, v in self.nonces.items() if abs(now - v) <= WINDOW_S}
        return caller, purpose, d == "1"

    def readiness(self) -> tuple[bool, dict]:
        """What a load balancer should know before sending traffic here."""
        b = self.fw.b
        checks = {"unsealed": not b.keyring.sealed,
                  "policy": self.fw.gate.policy is not None,
                  "ledger_writable": b.ledger.broken is None}
        try:
            b.vault._reader().execute("SELECT 1").fetchone()
            checks["vault"] = True
        except Exception:  # noqa: BLE001
            checks["vault"] = False
        return all(checks.values()), checks

    def handle(self, method: str, path: str, headers, body: bytes) -> tuple[int, dict | str]:
        t0 = time.perf_counter()
        try:
            code, out = self._handle(method, path, headers, body)
        except Exception as exc:  # noqa: BLE001  (a tool or the disk failed: answer, and release nothing)
            print(f"huddlekey: {type(exc).__name__} while answering {method}", file=sys.stderr)
            code, out = 500, {"error": {"message": "internal error"}}
        route = path if path in ROUTES else "other"
        self.metrics.inc("huddlekey_http_requests_total", route, str(code))
        if route.startswith("/v1/"):
            self.metrics.observe("huddlekey_http_request_seconds", time.perf_counter() - t0, route)
        return code, out

    def _handle(self, method: str, path: str, headers, body: bytes) -> tuple[int, dict | str]:
        if method == "GET" and path == "/healthz":
            return 200, {"ok": True, "upstream": getattr(self.fw.upstream, "name", None)}
        if method == "GET" and path == "/readyz":
            ok, checks = self.readiness()
            return (200 if ok else 503), {"ready": ok, "checks": checks}
        if method == "GET" and path == "/metrics":
            return 200, self.metrics.render()
        if method != "POST" or path not in ("/v1/chat/completions", "/v1/redact", "/v1/tool-call"):
            return 404, {"error": {"message": "not found"}}
        if len(body) > MAX_BODY:
            return 413, {"error": {"message": "body too large"}}
        if self.fw.b.keyring.sealed:
            return 503, {"error": {"message": "sealed"}}
        try:
            caller, purpose, detok = self.authenticate(method, path, headers, body)
        except PermissionError as exc:
            return 401, {"error": {"message": str(exc), "type": "auth"}}
        try:
            req = strictjson.loads(body or b"{}")
        except ValueError:
            return 400, {"error": {"message": "body is not JSON, or is nested too deeply"}}
        if not isinstance(req, dict):
            return 400, {"error": {"message": "body must be a JSON object"}}
        try:
            if path == "/v1/chat/completions":
                return 200, self.fw.chat(caller, purpose, req, detokenize=detok)
            tenant = self.fw.tenant_of(caller)
            if path == "/v1/redact":
                texts = req.get("texts") if "texts" in req else [req.get("text", "")]
                if not isinstance(texts, list) or not all(isinstance(t, str) for t in texts):
                    return 400, {"error": {"message": "text must be a string, texts a list of strings"}}
                cache: dict = {}
                res = [self.fw.redact(t, tenant, "redact-api", cache, commit=False) for t in texts]
                ents = [{"type": e["type"], "surface": e["surface"]} for r in res for e in r.entities]
                self.fw.b.ledger.append("firewall", path="redact", tenant=tenant, caller=caller,
                                        purpose=purpose, entities=len(ents), outcome="ok")
                out = {"entities": ents}
                if "texts" in req:
                    out["texts"] = [r.text for r in res]
                else:
                    out["text"] = res[0].text
                return 200, out
            tool = req.get("tool")
            if not isinstance(tool, str) or "arguments" not in req:
                return 400, {"error": {"message": "need tool and arguments"}}
            out = self.fw.tool_call(caller, purpose, tool, req["arguments"])
            return (200 if out["allowed"] else 403), out
        except UpstreamError as exc:
            return 502, {"error": {"message": str(exc), "type": "upstream"}}
        except FirewallError as exc:
            return 400, {"error": {"message": str(exc)}}
        except UnicodeEncodeError:
            return 400, {"error": {"message": "a string holds half of a character pair"}}
        except Sealed:
            return 503, {"error": {"message": "sealed"}}


def make_server(gw: Gateway, host: str = "127.0.0.1", port: int = 8088) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        server_version = "huddlekey-gateway"
        sys_version = ""

        timeout = READ_TIMEOUT_S

        def _answer(self) -> tuple[int, dict | str]:
            # Nothing is authenticated yet, so the length is settled before a byte of the body is read.
            if "Transfer-Encoding" in self.headers:
                return 501, {"error": {"message": "Transfer-Encoding is not supported; send Content-Length"}}
            lengths = self.headers.get_all("Content-Length") or (["0"] if self.command == "GET" else [])
            if not lengths:
                return 411, {"error": {"message": "Content-Length is required"}}
            if len(lengths) > 1 or not re.fullmatch("[0-9]{1,20}", lengths[0]):
                return 400, {"error": {"message": "Content-Length must be given once, as a whole number"}}
            n = int(lengths[0])
            if n > MAX_BODY:
                return 413, {"error": {"message": "body too large"}}
            try:
                body = self.rfile.read(n)
            except TimeoutError:
                return 408, {"error": {"message": "the body did not arrive in time"}}
            return gw.handle(self.command, self.path, dict(self.headers), body)

        def _go(self):
            code, out = self._answer()
            if isinstance(out, str):
                data, ctype = out.encode(), "text/plain; version=0.0.4; charset=utf-8"
            else:
                data, ctype = json.dumps(out).encode(), "application/json"
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = _go

        def log_message(self, fmt, *args):  # quiet; the ledger is the log
            pass

    return ThreadingHTTPServer((host, port), Handler)
