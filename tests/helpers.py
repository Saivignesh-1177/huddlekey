import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from huddlekey.core import Huddlekey


class TempHuddlekey:
    """An unsealed Huddlekey in a throwaway directory (fsync off to keep tests fast).

    Phase 2: custody is initialized 3-of-5 (recovery 4-of-5) and the helper keeps
    three custodian shares so reopen() can unseal again."""

    def __init__(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="huddlekey-test-", ignore_cleanup_errors=True)
        self.home = Path(self._tmp.name)
        self.b, self.init = Huddlekey.init(self.home, durable=False)
        self.shares = self.init.custody_shares[:3]

    def reopen(self) -> Huddlekey:
        self.b.close()
        self.b = Huddlekey.open(self.home, self.shares, durable=False)
        return self.b

    def close(self):
        self.b.close()
        self._tmp.cleanup()


class Replies:
    """A loopback server that answers every POST with the status and bytes it was last given."""

    def __init__(self):
        self.status, self.body, outer = 200, b"", self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                self.send_response(outer.status)
                self.send_header("Content-Length", str(len(outer.body)))
                self.end_headers()
                self.wfile.write(outer.body)

            def log_message(self, fmt, *args):
                pass

        self.srv = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()
