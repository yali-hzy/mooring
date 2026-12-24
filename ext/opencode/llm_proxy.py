"""Forward /v1/* to one upstream OpenAI-compatible endpoint.

The sandbox sits on an internal Docker network whose only other member is this proxy,
so the agent can reach the model and nothing else.  The proxy adds the API key (the
sandbox never holds it) and appends one JSON line per request to the call log.

    python3 llm_proxy.py --upstream https://host/v1 --log /logs/calls.jsonl
    (API key from the OPENAI_API_KEY environment variable)
"""

from __future__ import annotations

import argparse
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import requests

HOP = {"host", "content-length", "authorization", "connection", "accept-encoding", "transfer-encoding"}
_lock = threading.Lock()


def make_handler(upstream: str, key: str, log_path: str, session: str | None = None):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"                  # body ends when we close: fine for SSE

        def log_message(self, *a):
            pass

        def _forward(self, method: str) -> None:
            if not self.path.startswith("/v1/"):
                self.send_error(404)
                return
            body = self.rfile.read(int(self.headers.get("content-length") or 0))
            headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP}
            headers["Authorization"] = f"Bearer {key}"
            if session and not any(k.lower() == "x-opencode-session" for k in headers):
                headers["x-opencode-session"] = session         # clients that cannot set it (Inspect)
            t0 = time.time()
            status, n = 0, 0
            try:
                with requests.request(method, upstream + self.path[3:], data=body, headers=headers,
                                      stream=True, timeout=(30, 600)) as r:
                    status = r.status_code
                    self.send_response(status)
                    for k, v in r.headers.items():
                        if k.lower() not in HOP | {"content-encoding"}:
                            self.send_header(k, v)
                    self.end_headers()
                    for chunk in r.iter_content(chunk_size=None):
                        n += len(chunk)
                        self.wfile.write(chunk)
                        self.wfile.flush()
            except Exception as e:                      # upstream or client went away
                if not status:
                    self.send_error(502, str(e)[:200])
            finally:
                try:
                    req = json.loads(body or b"{}")
                except ValueError:
                    req = {}
                rec = {"t": round(t0, 3), "seconds": round(time.time() - t0, 2), "path": self.path,
                       "status": status, "bytes": n, "session": self.headers.get("x-opencode-session") or session,
                       "model": req.get("model"), "messages": len(req.get("messages") or []),
                       "temperature": req.get("temperature"), "stream": req.get("stream")}
                with _lock, open(log_path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(rec) + "\n")

        def do_POST(self):
            self._forward("POST")

        def do_GET(self):
            self._forward("GET")

    return H


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--upstream", required=True)
    ap.add_argument("--log", default="/logs/calls.jsonl")
    ap.add_argument("--port", type=int, default=8080)
    a = ap.parse_args()
    key = os.environ["OPENAI_API_KEY"]
    up = a.upstream.rstrip("/").removesuffix("/v1")
    ThreadingHTTPServer(("0.0.0.0", a.port), make_handler(up + "/v1", key, a.log)).serve_forever()


if __name__ == "__main__":
    main()
