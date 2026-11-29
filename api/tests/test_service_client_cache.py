"""EG-13: the Python service client caches DEKs with a TTL and a max-uses bound."""

from __future__ import annotations

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from eg_crypto.service import ServiceClient

TOKEN = "_".join(["egs", "0123456789abcdef", "b" * 43])


def _server(calls):
    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["content-length"]))
            calls.append(self.path)
            body = json.dumps({"key_id": "a/b", "kid": "a.b.v1", "dek_b64": base64.b64encode(bytes(32)).decode(),
                               "wrapped_dek": "w"}).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_max_uses_forces_a_fresh_unwrap():
    calls: list[str] = []
    srv = _server(calls)
    try:
        eg = ServiceClient(f"http://127.0.0.1:{srv.server_port}", TOKEN, dek_cache_max_uses=2)
        for _ in range(5):
            assert eg.decrypt_datakey("a/b", "w") == bytes(32)
        # miss, hit, hit, miss (uses exhausted), hit
        assert calls.count("/v2/datakey/decrypt") == 2
    finally:
        srv.shutdown()
