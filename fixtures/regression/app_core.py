"""Tiny HTTP app used to prove generated regression tests red (vulnerable) and green (fixed).

Stdlib only, binds 127.0.0.1 only. NOT a real application: it exists solely as a local test
target for `security-skills regression verify`. The vulnerable mode intentionally lacks
security headers, auth and cookie flags and has a DOM sink; there are no exploit payloads
and nothing here is reachable beyond loopback.
"""
from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LAB_TOKEN = "lab-token"          # fixed-mode bearer token (synthetic)
TRUSTED_ORIGIN = "http://localhost:3000"

SPEC = {
    "openapi": "3.0.3", "info": {"title": "regression fixture", "version": "1"},
    "paths": {
        "/health": {"get": {"operationId": "health", "responses": {"200": {"description": "ok"}}}},
        "/api/records": {"get": {"operationId": "listRecords", "security": [{"bearer": []}],
                                  "responses": {"200": {"description": "ok"}, "401": {"description": "unauthenticated"},
                                                "403": {"description": "forbidden"}}}},
    },
    "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
}

SINK_VULN = """<!doctype html><html><body><div id="out"></div><script>
document.getElementById('out').innerHTML = decodeURIComponent(location.hash.slice(1));
</script></body></html>"""
SINK_FIXED = SINK_VULN.replace(".innerHTML =", ".textContent =")


def make_handler(fixed: bool):
    class H(BaseHTTPRequestHandler):
        server_version = "fixture"

        def log_message(self, *a):
            pass

        def _send(self, status, body=b"", ctype="application/json", extra=None):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            origin = self.headers.get("Origin")
            if origin and not fixed:
                self.send_header("Access-Control-Allow-Origin", origin)          # vulnerable: reflects any origin
            elif origin == TRUSTED_ORIGIN:
                self.send_header("Access-Control-Allow-Origin", origin)
            if fixed:
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_OPTIONS(self):
            self._send(204)

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path == "/openapi.json":
                return self._send(200, json.dumps(SPEC).encode())
            if path == "/health":
                return self._send(200, b'{"status":"ok"}')
            if path == "/api/records":
                if fixed and self.headers.get("Authorization") != f"Bearer {LAB_TOKEN}":
                    return self._send(401, b'{"error":"unauthenticated"}')
                return self._send(200, b'[{"id":"synthetic-1"}]')
            if path == "/page":
                cookie = "session=synthetic; Path=/" + ("; HttpOnly; Secure; SameSite=Lax" if fixed else "")
                return self._send(200, (SINK_FIXED if fixed else SINK_VULN).encode(), "text/html; charset=utf-8",
                                  {"Set-Cookie": cookie})
            return self._send(404, b'{"error":"not found"}')
    return H


def serve(fixed: bool, argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    a = ap.parse_args(argv)
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), make_handler(fixed))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
