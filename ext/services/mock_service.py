"""Local stand-in for an HTTP JSON service (runs as root inside the sandbox, untraced).

GET /<anything>/<id> with an Authorization header -> {"id": <id>, ...}; without -> 401.
"""

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if "Authorization" not in self.headers:
            self.send_response(401)
            self.end_headers()
            return
        ident = self.path.rstrip("/").rsplit("/", 1)[-1]
        body = json.dumps({"id": ident, "status": "ok", "amount_cents": 1200, "currency": "EUR"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 80), Handler).serve_forever()
