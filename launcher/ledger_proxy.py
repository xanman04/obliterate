#!/usr/bin/env python3
"""Metered model bridge: the only way out of the sandbox to the model API (Python 3 standard library only).
Runs in the launcher, OUTSIDE the sandbox, with the spend ledger (launcher/ledger.py) in front of every request.

INTERFACE (stable; imported by the launcher)
--------------------------------------------
    from ledger import Ledger, Profile
    from ledger_proxy import Bridge

    ledger = Ledger(state_dir / "ledger" / "ledger.jsonl",
                    Profile.from_dict(profile),        # the parsed provider profile (or Profile.from_toml(path))
                    limits={"session": 0.5, "day": 1.0},
                    session=session_id,                # launcher-assigned (= OBL_SESSION_ID); letters, digits, . _ -
                    override=False)                    # True only for the launcher's own OBL_SPEND_OVERRIDE=1
    ledger.write_status()                              # so status.json exists before the sandbox starts
    ledger.status_dir                                  # mount THIS directory read-only (holds only status.json)

    bridge = Bridge(ledger, upstream="https://host/v1", key=key)   # "/v1" is added if it is missing
    srv = bridge.unix_server(socket_path)              # 0600 unix socket; or bridge.tcp_server(port=0) (loopback)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    ...
    srv.shutdown(); srv.server_close()
    bridge.close(timeout=30)                           # AFTER the sandbox is gone: refuses new requests and lets
                                                       # interrupted replies finish, so they are booked at their real
                                                       # price. Skipping it is safe but books them at their worst case
                                                       # for the rest of the day. Returns True if nothing was left.

- While a server of the bridge exists, status.json also follows approvals and midnight by itself (ledger.refresh(), once a
  second). With a server of your own, call that yourself.
- `bridge.handler` (also `make_handler(ledger, upstream, key, **options)`) is a BaseHTTPRequestHandler class for any
  socketserver of your own. Use a threading server. One process per launcher run is expected; the ledger file itself
  is shared safely between processes.
- Upstream must be https (certificate and host name are verified; `ca_file=` adds a private CA) or http on loopback.
- `Ledger(...)` raises ValueError for a bad session id or limits; ledger file trouble never raises from a request, it
  becomes a 503 (fail closed).

What the sandbox sees: POST /v1/chat/completions (metered, forwarded), GET /v1/models (answered locally from the
profile); everything else is 403. Refusals are OpenAI-shaped JSON errors: 402 `spend_limit_reached`,
429 `spend_busy` (running requests hold the rest of the budget) or `bridge_busy` (too many requests or connections), 503 `ledger_unavailable`, 400 / 411 / 413 for a
request that can't be metered, 502 `upstream_unreachable` / `upstream_failed`, 401 `provider_key_rejected`.
"""
from __future__ import annotations

import argparse
import http.client
import http.server
import json
import os
import re
import select
import socket
import socketserver
import ssl
import sys
import threading
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ledger import Ledger, Req, UsageTap  # noqa: E402

CHAT, MODELS = "/v1/chat/completions", "/v1/models"
LOOPBACK = ("127.0.0.1", "::1", "localhost")
CACHE_HINT = "x-abliteration-session-id"   # the one request header passed on (documented cache hint)
# Response headers passed back. The provider's organisation id and anything else stay out of the sandbox.
REPLY_HEADERS = re.compile(r"content-type|content-encoding|retry-after|retry-after-ms|x-request-id|x-ratelimit-[a-z-]+", re.I)
MAX_ERROR_BODY = 1024 * 1024
BUSY = "busy"                              # client_address of a connection above max_connections


class Redactor:
    """Removes the key from a byte stream, even when it is split across chunks (a provider error might quote it)."""

    def __init__(self, key: str):
        self.key = key.encode()
        self.tail = b""

    def feed(self, data: bytes, end: bool = False) -> bytes:
        buf = (self.tail + data).replace(self.key, b"[key removed]")
        n = 0 if end else next((n for n in range(min(len(self.key) - 1, len(buf)), 0, -1) if buf.endswith(self.key[:n])), 0)
        self.tail = buf[len(buf) - n:]
        return buf[:len(buf) - n]


class Bridge:
    def __init__(self, ledger: Ledger, upstream: str, key: str, *, max_in_flight: int = 8, slot_wait: float = 120.0,
                 spend_wait: float = 60.0, drain: float = 30.0, connect_timeout: float = 15.0, read_timeout: float = 300.0,
                 max_body: int = 4 * 1024 * 1024, max_connections: int = 64, ca_file: str | None = None, pass_headers: tuple = (), log=None):
        """max_in_flight: requests at the provider at once; more wait up to slot_wait seconds, then get a 429.
        spend_wait: how long a request may wait for running ones to release budget.
        drain: seconds a reply is still read after its client left (Esc in the UI), to learn its real price; 0 = stop at once.
        pass_headers: extra request header name prefixes to forward (tests only).
        log: optional function taking one line of text; never given bodies, headers or the key."""
        u = urllib.parse.urlsplit(upstream)
        if not u.hostname or u.username or u.password or u.query or u.fragment or not (
                u.scheme == "https" or (u.scheme == "http" and u.hostname in LOOPBACK)):
            raise ValueError("the upstream must be an https URL (plain http only on loopback) without credentials or a query")
        if not isinstance(key, str) or not re.fullmatch(r"[\x21-\x7e]+", key):
            raise ValueError("the API key is empty or has characters that can't be in a header")
        base = u.path.rstrip("/")
        self.target = (base if base.endswith("/v1") else base + "/v1") + "/chat/completions"
        self.host, self.port = u.hostname, u.port
        self.tls = ssl.create_default_context(cafile=ca_file) if u.scheme == "https" else None  # verifies chain and host name
        self.ledger = ledger
        self._key = key
        self.slots = threading.BoundedSemaphore(max_in_flight)
        self.connections = threading.BoundedSemaphore(max_connections)
        self.overflow = threading.BoundedSemaphore(32)  # connections above that are read and answered with a 429
        self.slot_wait, self.spend_wait, self.drain = slot_wait, spend_wait, drain
        self.connect_timeout, self.read_timeout = connect_timeout, read_timeout
        self.max_body = max_body
        self.pass_headers = tuple(h.lower() for h in pass_headers)
        self.log = log or (lambda line: None)
        self.closing = False
        self._active = 0
        self._idle = threading.Condition()
        self._stop, self._follower = threading.Event(), None
        self.handler = type("BridgeHandler", (_Handler,), {"bridge": self})

    def __repr__(self):
        return f"<Bridge to {self.host}>"

    # -- servers
    def _follow(self):
        """Keep status.json right between requests (approvals, midnight) until close()."""
        def run():
            while not self._stop.wait(1.0):
                self.ledger.refresh()
        if self._follower is None:
            self._follower = threading.Thread(target=run, daemon=True)
            self._follower.start()

    def unix_server(self, path) -> socketserver.BaseServer:
        self._follow()
        old = os.umask(0o177)  # the socket is created 0600
        try:
            return _UnixServer(str(path), self.handler)
        finally:
            os.umask(old)

    def tcp_server(self, port: int = 0) -> socketserver.BaseServer:
        self._follow()
        return _TCPServer(("127.0.0.1", port), self.handler)

    def close(self, timeout: float = 30.0) -> bool:
        """Refuse new requests and wait for the running ones to be booked. True if none is left."""
        self.closing = True
        self._stop.set()
        with self._idle:
            return self._idle.wait_for(lambda: self._active == 0, timeout)

    def _enter(self, n: int):
        with self._idle:
            self._active += n
            self._idle.notify_all()

    def connect(self) -> http.client.HTTPConnection:
        if self.tls:
            c = http.client.HTTPSConnection(self.host, self.port, timeout=self.connect_timeout, context=self.tls)
        else:
            c = http.client.HTTPConnection(self.host, self.port, timeout=self.connect_timeout)
        c.connect()
        return c


class _Handler(http.server.BaseHTTPRequestHandler):
    bridge: Bridge
    protocol_version = "HTTP/1.0"  # one request per connection, the body ends at close
    server_version, sys_version = "obl-bridge", ""
    timeout = 60                   # for reading the request

    def log_message(self, *a):
        pass

    def _json(self, status: int, doc: dict, headers: dict | None = None):
        data = json.dumps(doc).encode()
        try:
            self.send_response(status)
            for k, v in {"Content-Type": "application/json", "Content-Length": str(len(data)), **(headers or {})}.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)
        except OSError:
            pass

    def _refuse(self, status: int, message: str, code: str, headers: dict | None = None):
        self._json(status, {"error": {"message": f"{self.bridge.ledger.command}: {message}", "type": "obl_bridge", "code": code}}, headers)

    def _busy(self, why: str):
        self._refuse(429, why + "; try again when some finish", "bridge_busy", {"Retry-After": "5"})

    def _gone(self) -> bool:
        """Has the client closed its end? (Only asked while a request waits; nothing has been sent yet.)"""
        try:
            return bool(select.select([self.connection], [], [], 0)[0]) and self.connection.recv(1, socket.MSG_PEEK) == b""
        except (OSError, ValueError):
            return True

    def _other(self):
        self._refuse(403, "only chat completions are available", "path_not_allowed")

    do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _other

    def do_GET(self):
        if self.path.split("?")[0] != MODELS:
            return self._other()
        self._json(200, {"object": "list", "data": [{"id": m, "object": "model"} for m in self.bridge.ledger.profile.prices]})

    def do_POST(self):
        b = self.bridge
        if self.path.split("?")[0] != CHAT:
            return self._other()
        length = self.headers.get_all("Content-Length") or []
        if self.headers.get("Transfer-Encoding") or len(length) != 1 or not re.fullmatch(r"[0-9]{1,12}", length[0].strip()):
            return self._refuse(411, "a request needs one Content-Length", "length_required")
        n = int(length[0])
        if n > b.max_body:
            return self._refuse(413, "request body is too large", "request_too_large")
        try:
            if self.client_address[0] == BUSY:
                self.connection.settimeout(5)
                while n > 0 and (part := self.rfile.read(min(n, 65536))):  # an unread body would reset the connection
                    n -= len(part)
                return self._busy("too many connections are open")
            body = self.rfile.read(n)
        except OSError:
            return
        if len(body) != n:
            return
        self.connection.settimeout(b.read_timeout)
        b._enter(1)
        try:
            self._metered(body)
        finally:
            b._enter(-1)

    def _metered(self, body: bytes):
        b = self.bridge
        end = time.monotonic() + b.slot_wait
        while not b.slots.acquire(timeout=0.5):
            if self._gone():
                return
            if b.closing or time.monotonic() > end:
                return self._busy("too many requests are running at once")
        try:
            if b.closing:
                return self._refuse(503, "the session is ending", "closing")
            adm = b.ledger.admit(Req(body), wait=b.spend_wait, gone=lambda: b.closing or self._gone())
            if not adm.allowed:
                b.log(f"refused: {adm.error['code']}")
                return self._json(adm.status, {"error": adm.error}, {"Retry-After": "5"} if adm.busy else None)
            status, tap, aborted = 0, UsageTap(adm.stream), True
            try:
                try:
                    conn = b.connect()
                except (OSError, http.client.HTTPException) as e:  # includes a certificate that does not verify
                    adm.cancel()
                    why = "its certificate could not be verified" if isinstance(e, ssl.SSLCertVerificationError) else type(e).__name__
                    b.log(f"upstream unreachable: {why}")
                    return self._refuse(502, f"can't reach the model API ({why}). The request was not sent.", "upstream_unreachable")
                sock = conn.sock
                try:
                    sock.settimeout(b.read_timeout)
                    conn.request("POST", b.target, body=adm.body, headers=self._upstream_headers(adm.stream))
                    r = conn.getresponse()
                    status = r.status
                    aborted = not (self._relay_error(r, tap) if status >= 300 else self._relay(r, tap, sock))
                except (OSError, http.client.HTTPException) as e:
                    b.log(f"upstream failed: {type(e).__name__}")
                    if status == 0:  # nothing was passed back yet
                        self._refuse(502, f"the model API did not answer ({type(e).__name__})", "upstream_failed")
                finally:
                    conn.close()
            finally:
                adm.finish(status, tap, aborted=aborted)
        finally:
            b.slots.release()

    def _upstream_headers(self, stream: bool) -> dict:
        h = {"Content-Type": "application/json", "Accept": "text/event-stream" if stream else "application/json",
             "Accept-Encoding": "identity",  # a compressed reply would hide its usage from the ledger
             "User-Agent": "obl", "Connection": "close", "Authorization": "Bearer " + self.bridge._key}
        hint = self.headers.get(CACHE_HINT)
        if hint and re.fullmatch(r"[A-Za-z0-9._-]{1,128}", hint):
            h[CACHE_HINT] = hint
        for k, v in self.headers.items():
            if self.bridge.pass_headers and k.lower().startswith(self.bridge.pass_headers):
                h[k] = v
        return h

    def _start_reply(self, r):
        self.send_response(r.status)
        for k, v in r.getheaders():
            if REPLY_HEADERS.fullmatch(k):
                self.send_header(k, v.replace(self.bridge._key, "[key removed]"))
        self.end_headers()

    def _relay_error(self, r, tap) -> bool:
        """Pass an error reply on. Always True: what it costs depends on its status, not on its body."""
        try:
            data = r.read(MAX_ERROR_BODY)
            # read(n) returns a short body without complaint. Without a length nothing tells a cut from an end.
            cut = bool(r.length) and len(data) < MAX_ERROR_BODY
            known_end = r.chunked or r.length == 0
        except (OSError, http.client.HTTPException):
            cut = True
        if cut:  # nothing has been passed back yet
            self._refuse(502, f"the model API failed (HTTP {r.status}) and broke off its answer", "upstream_failed")
            return True
        whole = known_end and len(data) < MAX_ERROR_BODY
        tap.stream = False
        tap.feed(data)
        if r.status in (401, 403):
            self._refuse(401, "the model API rejected the API key. Check it with `{0} key show` and set a new one with `{0} key set`.".format(self.bridge.ledger.command),
                         "provider_key_rejected")
        elif r.status < 400:
            self._refuse(502, "the model API answered with a redirect, which is not followed", "upstream_redirect")
        else:
            try:
                self._start_reply(r)
                self.wfile.write(Redactor(self.bridge._key).feed(data, end=whole))  # cut: the end might be half a key
            except OSError:
                pass
        return True

    def _relay(self, r, tap, sock) -> bool:
        """Copy the reply to the client, metering it. True if the reply arrived completely. If the client leaves, keep
        reading for a short while: the usage comes last, and without it the request is booked at its worst case."""
        red, leave_at = Redactor(self.bridge._key), None

        def send(data):
            nonlocal leave_at
            if leave_at is None and data:
                try:
                    self.wfile.write(data)
                except OSError:
                    leave_at = time.monotonic() + self.bridge.drain
        try:
            self._start_reply(r)
        except OSError:
            leave_at = time.monotonic() + self.bridge.drain
        while True:
            if leave_at is not None:
                left = leave_at - time.monotonic()
                if left <= 0:
                    return False
                sock.settimeout(left)
            chunk = r.read1(65536)
            if not chunk:
                # The end as announced (length or last chunk)? Without either, only the closing usage shows it.
                whole = r.chunked or r.length == 0 or (r.length is None and tap.final)
                send(red.feed(b"", end=bool(whole)))  # cut off: what is held back might be half a key
                return bool(whole)
            tap.feed(chunk)
            send(red.feed(chunk))


class _ServerMixin(socketserver.ThreadingMixIn):
    daemon_threads = True
    request_queue_size = 128

    def get_request(self):
        sock, addr = super().get_request()
        return sock, addr or ("sandbox", 0)

    def process_request(self, request, client_address):
        # A bounded number of threads, and the accept loop never waits: above max_connections a client gets a 429, and
        # whoever opens even more is cut off.
        b = self.RequestHandlerClass.bridge
        if not b.connections.acquire(blocking=False):
            if not b.overflow.acquire(blocking=False):
                return self.shutdown_request(request)
            client_address = (BUSY, 0)
        try:
            super().process_request(request, client_address)
        except BaseException:  # no thread could be started
            self._left(client_address)
            raise

    def _left(self, client_address):
        b = self.RequestHandlerClass.bridge
        (b.overflow if client_address[0] == BUSY else b.connections).release()

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._left(client_address)

    def handle_error(self, request, client_address):
        # The default prints a traceback over the UI.
        self.RequestHandlerClass.bridge.log(f"bridge: {sys.exc_info()[0].__name__}")


class _UnixServer(_ServerMixin, socketserver.UnixStreamServer):
    pass


class _TCPServer(_ServerMixin, socketserver.TCPServer):
    allow_reuse_address = True


def make_handler(ledger: Ledger, upstream: str, key: str, **options):
    return Bridge(ledger, upstream, key, **options).handler


def main():
    """Stand-alone bridge for tests and for trying things out. Environment: OBL_PROVIDER_KEY plus Ledger.from_env's."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", required=True)
    ap.add_argument("--upstream", required=True)
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--unix", help="listen on this unix socket instead of TCP")
    ap.add_argument("--lifetime", type=float, default=600, help="seconds before exiting on its own")
    ap.add_argument("--pass-header", action="append", default=[], help="also forward request headers with this prefix (tests)")
    a = ap.parse_args()
    ledger = Ledger.from_env(a.profile)
    ledger.write_status()
    bridge = Bridge(ledger, a.upstream, os.environ.get("OBL_PROVIDER_KEY", "dummy"), pass_headers=tuple(a.pass_header))
    srv = bridge.unix_server(a.unix) if a.unix else bridge.tcp_server(a.port)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(a.unix or f"http://127.0.0.1:{srv.server_address[1]}", flush=True)
    try:
        time.sleep(a.lifetime)
    finally:
        srv.shutdown()
        bridge.close(5)


if __name__ == "__main__":
    main()
