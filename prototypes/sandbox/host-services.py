#!/usr/bin/env python3
"""Host-side services for the sandbox tests (run OUTSIDE the sandbox).

- fake upstream API on 127.0.0.1:UP_PORT (stand-in for the model provider; never
  the real one). It reports whether the expected credential arrived, without
  echoing the credential.
- model bridge on a unix socket: the credential-injecting reverse proxy. It only
  forwards /v1/* to the configured upstream, strips any client Authorization header
  and adds the provider key from the launcher's environment. The key never enters
  the sandbox. (In a real session this is the launcher's bridge.)
- "other local service" on 127.0.0.1:OTHER_PORT and an abstract unix socket:
  things that exist on the host and must NOT be reachable from the sandbox.

Fixed lifetime (--lifetime seconds) so it can never outlive the test.
"""
import argparse, http.client, http.server, json, os, socket, socketserver, threading, time

ap = argparse.ArgumentParser()
ap.add_argument("--bridge-sock", required=True)
ap.add_argument("--up-port", type=int, required=True)
ap.add_argument("--other-port", type=int, required=True)
ap.add_argument("--abstract", required=True)
ap.add_argument("--lifetime", type=float, default=120)
a = ap.parse_args()

KEY = os.environ["OBL_DUMMY_PROVIDER_KEY"]  # dummy, non-secret test value
EXPECTED = "Bearer " + KEY


class Upstream(http.server.BaseHTTPRequestHandler):
    def _reply(self):
        body = json.dumps({
            "upstream": "fake-provider",
            "path": self.path,
            "auth_injected": self.headers.get("Authorization") == EXPECTED,
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    do_GET = do_POST = _reply
    def log_message(self, *x): pass


class Other(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"host-local-service\n")
    def log_message(self, *x): pass


class Bridge(http.server.BaseHTTPRequestHandler):
    def _forward(self):
        if not self.path.startswith("/v1/"):
            self.send_response(403); self.end_headers(); self.wfile.write(b"bridge: path not allowed\n")
            return
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else None
        headers = {k: v for k, v in self.headers.items()
                   if k.lower() not in ("authorization", "host", "content-length", "connection")}
        headers["Authorization"] = EXPECTED
        conn = http.client.HTTPConnection("127.0.0.1", a.up_port, timeout=10)
        conn.request(self.command, self.path, body=body, headers=headers)
        r = conn.getresponse()
        data = r.read()
        self.send_response(r.status)
        self.send_header("Content-Type", r.getheader("Content-Type", "application/octet-stream"))
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    do_GET = do_POST = _forward
    def log_message(self, *x): pass


class UnixHTTP(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    def get_request(self):
        req, _ = super().get_request()
        return req, ("sandbox", 0)


class TCPHTTP(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def abstract_listener():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind("\0" + a.abstract)
    s.listen(4)
    s.settimeout(1)
    while True:
        try:
            c, _ = s.accept()
            c.sendall(b"host-abstract-socket\n"); c.close()
        except socket.timeout:
            pass


try:
    os.unlink(a.bridge_sock)
except FileNotFoundError:
    pass
old = os.umask(0o077)
servers = [
    TCPHTTP(("127.0.0.1", a.up_port), Upstream),
    TCPHTTP(("127.0.0.1", a.other_port), Other),
    UnixHTTP(a.bridge_sock, Bridge),
]
os.umask(old)
for s in servers:
    threading.Thread(target=s.serve_forever, daemon=True).start()
threading.Thread(target=abstract_listener, daemon=True).start()
print("host-services ready", flush=True)
time.sleep(a.lifetime)
