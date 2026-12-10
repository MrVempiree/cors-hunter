"""Deliberately misconfigured CORS fixture server (local demo only).

Reflects any Origin and allows credentials — the classic
wildcard/reflection misconfiguration cors-hunter is built to catch.
Binds to loopback only; run it, scan it, kill it.
"""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class H(BaseHTTPRequestHandler):
    def _cors(self):
        origin = self.headers.get("Origin", "")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.end_headers()

    def do_GET(self):
        self._cors()
        self.wfile.write(json.dumps({"user": "alice", "email": "alice@example.invalid"}).encode())

    def do_OPTIONS(self):
        origin = self.headers.get("Origin", "")
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", origin or "*")
        self.send_header("Access-Control-Allow-Credentials", "true")
        acrh = self.headers.get("Access-Control-Request-Headers", "")
        if acrh:
            self.send_header("Access-Control-Allow-Headers", acrh)
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE")
        self.end_headers()

    def log_message(self, *a):
        pass

if __name__ == "__main__":
    srv = ThreadingHTTPServer(("127.0.0.1", 8899), H)
    print("cors fixture listening on http://127.0.0.1:8899", flush=True)
    srv.serve_forever()
