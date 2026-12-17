"""Every reader of outside input against the same wrong values."""

import argparse
import contextlib
import hashlib
import io
import json
import socket
import unittest
from unittest import mock

from huddlekey import cli, kms
from huddlekey.core import ATTEMPTS, UNREADABLE, Huddlekey
from huddlekey.detect import ConfigError, Detector
from huddlekey.firewall import Firewall, FirewallError, HTTPUpstream, UpstreamError
from huddlekey.gateway import Gateway, sign_http
from huddlekey.hufu import ShareError, load_share
from huddlekey.kautilya import KeyFileError, PolicyError, load_key_file, parse_policy
from huddlekey.khipu import ReceiptError
from huddlekey.kms import KeyProviderError

from .helpers import Replies, TempHuddlekey

NOT_JSON = {"empty": b"", "half an object": b'{"a": ', "a word": b"hello", "not UTF-8": b'{"a": "\xff\xfe"}',
            "two values": b"{} {}", "nested 100,000 deep": b"[" * 100_000 + b"]" * 100_000,
            "nested just past the limit": b"[" * 66 + b"]" * 66, "a 5,000-digit number": b"9" * 5000}
WRONG_SHAPE = {"list": b"[]", "list of null": b"[null]", "null": b"null", "true": b"true", "number": b"5",
               "infinity": b"1e999", "string": b'"x"', "empty object": b"{}", "other object": b'{"a": 1}'}
EVERYTHING = {**NOT_JSON, **WRONG_SHAPE}
CHAT = {"messages": [{"role": "user", "content": "card 4111111111111111"}]}


class Refused(Exception):
    """The gateway said 400, or a command said why and exited with 2."""


class OutsideInput(unittest.TestCase):
    def setUp(self):
        self.t = TempHuddlekey()
        self.addCleanup(self.t.close)
        self.b, self.home = self.t.b, self.t.home
        self.key = self.b.add_caller("support-1", "support", "acme")
        self.server = Replies()
        self.addCleanup(self.server.close)
        self.fw = Firewall(self.b, upstream=HTTPUpstream(self.server.url, timeout=5))
        self.gw = Gateway(self.fw)

    def post(self, path, raw):
        h = sign_http("support-1", self.key, "POST", path, raw, "support-chat")
        return self.gw.handle("POST", path, h, raw)

    def entries(self):
        return [e for e in self.b.ledger.entries() if e["op"] == "firewall"]

    def test_every_reader_refuses_by_name(self):
        """Proves no reader meets a wrong value with a traceback, an accepted value or somebody else's error: each
        one raises the error its callers catch. Only values a reader documents as valid are left out."""
        path = self.home / "outside.json"
        vault = kms.VaultTransitProvider(self.server.url, "k", token="t")

        def from_file(read):
            def run(raw):
                path.write_bytes(raw)
                read(path)
            return run

        def from_server(call, status=200):
            def run(raw):
                self.server.status, self.server.body = status, raw
                call()
            return run

        def from_gateway(route):
            def run(raw):
                if self.post(route, raw)[0] == 400:
                    raise Refused
            return run

        def receipt(raw):
            err = io.StringIO()
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                code = cli._verify(self.home, argparse.Namespace(pin=None, receipt=raw.decode("utf-8", "replace")))
            if code == 2 and "--receipt is not usable" in err.getvalue():
                raise Refused

        def chat():
            self.fw.chat("support-1", "support-chat", CHAT)

        readers = [
            ("policy", parse_policy, PolicyError, ()),
            ("firewall config", Detector.parse_config, ConfigError, ("empty", "empty object")),
            ("share file", from_file(load_share), ShareError, ()),
            ("caller key file", from_file(load_key_file), KeyFileError, ()),
            ("verify --receipt", receipt, Refused, ()),
            ("chat body", from_gateway("/v1/chat/completions"), Refused, ()),
            ("redact body", from_gateway("/v1/redact"), Refused, ("empty", "empty object", "other object")),
            ("tool-call body", from_gateway("/v1/tool-call"), Refused, ()),
            ("tool arguments", lambda raw: self.fw.tool_call("support-1", "p", "t", raw.decode("utf-8", "strict")),
             FirewallError, ("not UTF-8", *WRONG_SHAPE)),
            ("model reply", from_server(chat), UpstreamError, ()),
            ("model error reply", from_server(chat, 500), UpstreamError, ()),
            ("vault encrypt reply", from_server(lambda: vault.wrap_key(b"k" * 32, {})), KeyProviderError, ()),
            ("vault decrypt reply", from_server(lambda: vault.unwrap_key({"ciphertext": "vault:v1:x"}, {})),
             KeyProviderError, ()),
            ("vault error reply", from_server(lambda: vault.wrap_key(b"k" * 32, {}), 500), KeyProviderError, ()),
        ]
        for name, read, error, valid in readers:
            for what, raw in EVERYTHING.items():
                if what not in valid:
                    with self.subTest(reader=name, value=what), self.assertRaises(error):
                        read(raw)

    def test_wrong_types_inside_the_right_shape(self):
        """Proves a file or reply with every field present, one of them of the wrong type, is refused the same way."""
        share = json.loads(self.t.shares[0].read_text(encoding="utf-8"))
        path = self.home / "outside.json"
        for field in ("set", "set_id", "custodian", "x", "t", "n", "y"):
            for v in (None, True, 1.5, float("inf"), [], {}, *((5,) if isinstance(share[field], str) else ("5",))):
                with self.subTest(share=field, value=v), self.assertRaises(ShareError):
                    path.write_text(json.dumps({**share, field: v}), encoding="utf-8")
                    load_share(path)
        good = {"caller": "a", "key": "aaaa"}
        for bad in ({"caller": 5}, {"caller": ""}, {"caller": None}, {"key": 5}, {"key": ""}, {"key": "a"},
                    {"key": "!!aaaa"}, {"key": None}):
            with self.subTest(key_file=bad), self.assertRaises(KeyFileError):
                path.write_text(json.dumps({**good, **bad}), encoding="utf-8")
                load_key_file(path)
        receipt = self.b.tokenize("4111111111111111", "acme", "vault", "pan")[1]
        self.assertTrue(self.b.ledger.check_receipt(receipt))
        for bad in ({"seq": "0"}, {"seq": -1}, {"seq": True}, {"seq": receipt["size"]}, {"size": None}, {"size": 1.5},
                    {"root": 5}, {"root": "zz"}, {"leaf": None}):
            with self.subTest(receipt=bad), self.assertRaises(ReceiptError):
                self.b.ledger.check_receipt({**receipt, **bad})
        vault = kms.VaultTransitProvider(self.server.url, "k", token="t")
        for data in (5, [], None, {"plaintext": 5}, {"plaintext": "a"}, {"plaintext": "\u00e9"}, {}):
            with self.subTest(vault=data), self.assertRaises(KeyProviderError):
                self.server.body = json.dumps({"data": data}).encode()
                vault.unwrap_key({"ciphertext": "vault:v1:x"}, {})
        self.server.status = 500
        for errors in (5, "x", {"a": 1}, None, [None, 5]):
            with self.subTest(vault_errors=errors), self.assertRaises(KeyProviderError):
                self.server.body = json.dumps({"errors": errors}).encode()
                vault.wrap_key(b"k" * 32, {})

    def test_malformed_chat_shapes_are_400_and_never_leave(self):
        """Proves a chat whose messages, tool calls or tools have the wrong shape is refused before it is sent."""
        msgs = CHAT["messages"]
        for body in ({"messages": [1]}, {"messages": 5}, {"messages": [{"tool_calls": 5}]},
                     {"messages": [{"tool_calls": [5]}]}, {"messages": [{"tool_calls": [{"function": 5}]}]},
                     {"messages": msgs, "tools": 5}, {"messages": msgs, "tools": [5]},
                     {"messages": msgs, "tools": [{"function": "x"}]}):
            with self.subTest(body=body):
                self.assertEqual(self.post("/v1/chat/completions", json.dumps(body).encode())[0], 400)
        self.assertEqual(self.entries(), [])

    def test_upstream_failures_are_502_and_on_record(self):
        """Proves every way an upstream can fail gets a 502 that repeats nothing the upstream said, and that the ledger
        shows both the prompt that left and the failure. Before, the connection dropped and nothing was recorded."""
        raw = json.dumps(CHAT).encode()
        ok = b'{"choices": [{"message": {"role": "assistant", "content": "hi"}}]}'
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            closed = s.getsockname()[1]
            cases = [("HTTP 429", 429, ok), ("HTTP 500", 500, b"prompt was 4111"), ("a list", 200, b"[]"),
                     ("null", 200, b"null"), ("no choices", 200, b'{"error": "x"}'),
                     ("choices number", 200, b'{"choices": 5}'), ("choices empty", 200, b'{"choices": []}'),
                     ("choice number", 200, b'{"choices": [5]}'), ("message text", 200, b'{"choices": [{"message": "x"}]}'),
                     ("same key twice after tokenizing", 200,
                      b'{"choices": [{"4111111111111111": 1, "4111-1111-1111-1111": 2}]}'),
                     ("refused", None, f"http://127.0.0.1:{closed}"), ("timeout", None, None)]
            for name, status, body in cases:
                with self.subTest(name):
                    before = len(self.entries())
                    up = self.fw.upstream
                    if status is None:
                        if body is None:
                            s.listen()   # accepts the connection and never answers
                            up = HTTPUpstream(f"http://127.0.0.1:{closed}", timeout=0.3)
                        else:
                            up = HTTPUpstream(body, timeout=5)
                    else:
                        self.server.status, self.server.body = status, body
                    with mock.patch.object(self.fw, "upstream", up):
                        code, out = self.post("/v1/chat/completions", raw)
                    self.assertEqual((code, out["error"]["type"]), (502, "upstream"))
                    self.assertNotIn("4111", json.dumps(out))
                    new = self.entries()[before:]
                    self.assertEqual([e["outcome"] for e in new], ["sending", "upstream-failed"])
                    self.assertEqual([e["inbound"] for e in new], [{"PAN": 1}] * 2)
        self.server.status, self.server.body = 200, ok
        self.assertEqual(self.post("/v1/chat/completions", raw)[0], 200)
        self.assertEqual([e["outcome"] for e in self.entries()[-2:]], ["sending", "ok"])

    def test_the_prompt_is_on_record_before_it_leaves(self):
        """Proves the record does not depend on the reply: it is already durable when the upstream is called."""
        seen = []

        class Upstream:
            def complete(_, body):
                seen.extend(e["outcome"] for e in self.entries())
                raise KeyError("x")

        self.fw.upstream = Upstream()
        with self.assertRaises(UpstreamError):
            self.fw.chat("support-1", "support-chat", CHAT)
        self.assertEqual(seen, ["sending"])

    def test_odd_headers_and_failing_tools_get_an_answer(self):
        """Proves a signature that is not ASCII, a timestamp too large for a float, half a character pair and a hosted
        tool that raises each get a status. Each used to drop the connection."""
        raw = b'{"text": "hello"}'
        h = sign_http("support-1", self.key, "POST", "/v1/redact", raw, "p")
        for sig in ("\u00e9" * 64, ""):
            self.assertEqual(self.gw.handle("POST", "/v1/redact", {**h, "X-Huddlekey-Signature": sig}, raw)[0], 401)
        for ts in (10**400, -10**400):
            h = sign_http("support-1", self.key, "POST", "/v1/redact", raw, "p", ts=ts)
            self.assertEqual(self.gw.handle("POST", "/v1/redact", h, raw)[0], 401)
        pem = "-----BEGIN PRIVATE KEY-----\ud800" + "a" * 40 + "-----END PRIVATE KEY-----"
        self.assertEqual(self.post("/v1/redact", json.dumps({"text": pem}).encode())[0], 400)
        self.fw.register_tool("broken", lambda: None)
        with contextlib.redirect_stderr(io.StringIO()) as err:
            code, out = self.post("/v1/tool-call", b'{"tool": "broken", "arguments": {"secret": 1}}')
        self.assertEqual((code, out), (500, {"error": {"message": "internal error"}}))
        self.assertNotIn("secret", err.getvalue())

    def test_unreadable_approver_key_is_named(self):
        """Proves detokenize refuses a broken approver key file like a broken caller key file, before it asks the gate."""
        mine, theirs = self.home / "mine.key", self.home / "theirs.key"
        mine.write_text(json.dumps({"caller": "support-1", "key": "aaaa"}), encoding="utf-8")
        theirs.write_text("[]", encoding="utf-8")
        args = cli.build_parser().parse_args(["detokenize", "--caller", "support-1", "--purpose", "p", "--tenant", "acme",
                                              "--key", str(mine), "--approver-key", str(theirs), "tok_x"])
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.run_command(args, self.b), 2)
        self.assertIn("theirs.key is not a caller key file", err.getvalue())

    def test_unusable_share_is_queued_for_the_ledger(self):
        """Proves an unseal with a share file holding any wrong value is refused by name, queued, and signed into the
        ledger by the next good unseal. Some values used to end in a traceback with nothing queued."""
        self.b.close()
        bad = self.home / "bad.share"
        for raw in EVERYTHING.values():
            bad.write_bytes(raw)
            with self.assertRaises(ShareError):
                Huddlekey.open(self.home, [*self.t.shares[:2], bad], durable=False)
        self.t.b = Huddlekey.open(self.home, self.t.shares, durable=False)
        failed = [e["attempt"]["bad"] for e in self.t.b.ledger.entries() if e["op"] == "unseal-failed"]
        self.assertEqual(failed, [["bad.share"]] * len(EVERYTHING))

    def test_unreadable_attempts_do_not_block_an_unseal(self):
        """Proves broken lines in the queue of failed attempts are kept byte for byte, counted and hashed in the ledger,
        and do not stop a quorum from unsealing. One such line used to block every unseal."""
        self.b.close()
        wrong = [v for k, v in EVERYTHING.items() if v and k not in ("empty object", "other object")]
        lines = [b'{"presented": 1}', *wrong, b"", b'{"presented": 2}']
        (self.home / ATTEMPTS).write_bytes(b"\n".join(lines) + b"\n")
        self.t.b = b = Huddlekey.open(self.home, self.t.shares, durable=False)
        kept = (self.home / UNREADABLE).read_bytes()
        self.assertEqual(kept, b"\n".join(wrong) + b"\n")
        failed = [e for e in b.ledger.entries() if e["op"] == "unseal-failed"]
        self.assertEqual([e["attempt"]["presented"] for e in failed if "attempt" in e], [1, 2])
        self.assertEqual((failed[-1]["lines"], failed[-1]["sha256"]), (len(wrong), hashlib.sha256(kept).hexdigest()))
        self.assertFalse((self.home / ATTEMPTS).exists())
        self.assertTrue(b.ledger.verify().ok)


if __name__ == "__main__":
    unittest.main()
