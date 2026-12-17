"""A local stand-in for the OpenBao / HashiCorp Vault Transit engine, for the
demo and the tests. Loopback only, keys in memory, no persistence, no auth
beyond one static token. It implements just the two calls Huddlekey makes:

  POST /v1/<mount>/encrypt/<key>   {"plaintext": b64}   -> {"data": {"ciphertext": "vault:v1:...", "key_version": 1}}
  POST /v1/<mount>/decrypt/<key>   {"ciphertext": ...}   -> {"data": {"plaintext": b64}}

with X-Vault-Token checked and {"errors": [...]} bodies on failure, as the real
engine returns them. Never point a real deployment at this.
"""

from __future__ import annotations

import base64
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class TransitServer:
    """Minimal OpenBao / Vault Transit engine on 127.0.0.1."""

    def __init__(self, token: str = "s.test-token", mount: str = "transit", keys: tuple = ("huddlekey-kdk",)):
        self.token = token
        self.mount = mount
        self.keys = {k: AESGCM.generate_key(256) for k in keys}
        self.requests: list[dict] = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n) or b"{}")
                outer.requests.append({"path": self.path, "headers": dict(self.headers), "body": body})
                code, out = outer.handle(self.path, self.headers, body)
                data = json.dumps(out).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.addr = f"http://127.0.0.1:{self.srv.server_address[1]}"
        self.t = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.t.start()

    def handle(self, path, headers, body):
        if headers.get("X-Vault-Token") != self.token:
            return 403, {"errors": ["permission denied"]}
        parts = path.strip("/").split("/")
        if len(parts) != 4 or parts[0] != "v1" or parts[1] != self.mount or parts[2] not in ("encrypt", "decrypt"):
            return 404, {"errors": ["no handler for route"]}
        key = self.keys.get(parts[3])
        if key is None:
            return 400, {"errors": ["encryption key not found"]}
        if parts[2] == "encrypt":
            try:
                pt = base64.b64decode(body["plaintext"], validate=True)
            except (KeyError, ValueError):
                return 400, {"errors": ["failed to base64-decode plaintext"]}
            n = secrets.token_bytes(12)
            ct = "vault:v1:" + base64.b64encode(n + AESGCM(key).encrypt(n, pt, None)).decode()
            return 200, {"request_id": "r", "data": {"ciphertext": ct, "key_version": 1}}
        ct = body.get("ciphertext", "")
        if not ct.startswith("vault:v1:"):
            return 400, {"errors": ["invalid ciphertext: no prefix"]}
        raw = base64.b64decode(ct[len("vault:v1:"):])
        try:
            pt = AESGCM(key).decrypt(raw[:12], raw[12:], None)
        except (InvalidTag, ValueError):
            return 400, {"errors": ["cipher: message authentication failed"]}
        return 200, {"request_id": "r", "data": {"plaintext": base64.b64encode(pt).decode()}}

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()
