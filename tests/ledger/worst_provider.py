#!/usr/bin/env python3
"""A provider that bills the worst case the ledger allows for: one token per byte of the (normalised) body, nothing cached,
the whole output cap, whether or not the client stays. `billed` is the true spend, kept apart from what it reports.
Also a "realistic" mode (about 4.3 bytes per token, prefix caching) for the usability tests. Standard library only."""
import json
import threading
import time
import unicodedata
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def worst_usage(body: bytes) -> dict:
    """What the worst provider charges for a request body."""
    j = json.loads(body)
    text = body.decode()
    prompt = len(body) if text.isascii() else max(len(unicodedata.normalize(f, text).encode()) for f in ("NFC", "NFKC"))
    prompt = max(prompt, len(body))
    cap = j["max_tokens"]
    return {"prompt_tokens": prompt, "completion_tokens": cap, "prompt_tokens_details": {"cached_tokens": 0, "created_cache_tokens": 0},
            "completion_tokens_details": {"reasoning_tokens": cap}}


class Realistic:
    """About 4.3 bytes per token (the recorded ratio) and 128-token cache blocks shared by identical prefixes."""

    def __init__(self, bytes_per_token=4.3):
        self.ratio, self.seen = bytes_per_token, {}

    def usage(self, body: bytes, completion: int) -> dict:
        j = json.loads(body)
        items = [json.dumps([j["model"], j.get("tools")])] + [json.dumps(m, ensure_ascii=False) for m in j["messages"]]
        total = cached = 0
        key = ""
        for it in items:
            key += "|" + str(hash(it))
            total += len(it.encode()) / self.ratio
            if key in self.seen:
                cached = total
            self.seen[key] = True
        total, cached = int(total) + 10, int(cached) // 128 * 128
        return {"prompt_tokens": total, "completion_tokens": min(completion, j["max_tokens"]),
                "prompt_tokens_details": {"cached_tokens": cached, "created_cache_tokens": (total - cached) // 128 * 128},
                "completion_tokens_details": {"reasoning_tokens": 0}}


class WorstProvider:
    """HTTP server on loopback. Mode per request from the last message's text: "no-usage", "inf-usage", "huge-usage",
    "cut" (connection dropped mid-stream), "echo-key" (an error quoting the key), "slow" (a stream of about 1.5 s)."""

    def __init__(self, prices, delay=0.0, tls=None):
        self.prices, self.delay = prices, delay
        self.lock = threading.Lock()
        self.billed, self.requests, self.now, self.peak = 0.0, [], 0, 0
        outer = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                with outer.lock:
                    outer.now += 1
                    outer.peak = max(outer.peak, outer.now)
                try:
                    self.answer(body)
                except OSError:
                    pass
                finally:
                    with outer.lock:
                        outer.now -= 1

            def send(self, data, ctype, status=200, length=None):
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("abliteration-organization", "org_secret")
                self.send_header("Content-Length", str(length if length is not None else len(data)))
                self.end_headers()
                self.wfile.write(data)

            def answer(self, body):
                self.close_connection = True
                j = json.loads(body)
                mode = str(j["messages"][-1].get("content"))[:12]
                auth = self.headers.get("Authorization")
                if mode.startswith("echo-key"):
                    with outer.lock:
                        outer.requests.append((j, dict(self.headers)))
                    return self.send(json.dumps({"error": {"message": f"bad key {auth}"}}).encode(), "application/json", 400)
                if mode.startswith("bad-key"):
                    return self.send(json.dumps({"error": {"message": f"Incorrect API key provided: {auth}"}}).encode(), "application/json", 401)
                u = worst_usage(body)
                p = outer.prices[j["model"]]
                with outer.lock:  # billed on arrival, whatever happens next
                    outer.billed += (u["prompt_tokens"] * p.input + u["completion_tokens"] * p.output) / 1e6
                    outer.requests.append((j, dict(self.headers)))
                time.sleep(outer.delay)
                usage = json.dumps(u)
                if mode.startswith("inf-usage"):
                    usage = '{"prompt_tokens": 1e999, "completion_tokens": 5}'
                elif mode.startswith("huge-usage"):
                    usage = '{"prompt_tokens": 1%s, "completion_tokens": 5}' % ("0" * 400)
                elif mode.startswith("no-usage"):
                    usage = "null"
                if not j.get("stream"):
                    return self.send(('{"choices": [{"message": {"content": "x"}}], "usage": %s}' % usage).encode(), "application/json")
                chunk = b'data: {"choices": [{"delta": {"content": "x"}}]}\n\n'
                tail = f'data: {{"choices": [], "usage": {usage}}}\n\ndata: [DONE]\n\n'.encode()
                n = 30 if mode.startswith("slow") else 3
                if mode.startswith("cut"):
                    return self.send(chunk, "text/event-stream", length=10000)
                self.send(b"", "text/event-stream", length=n * len(chunk) + len(tail))
                for _ in range(n):
                    self.wfile.write(chunk)
                    self.wfile.flush()
                    if mode.startswith("slow"):
                        time.sleep(0.05)
                self.wfile.write(tail)

        class S(ThreadingHTTPServer):
            daemon_threads = True
            request_queue_size = 128

            def handle_error(self, *a):
                pass

        self.srv = S(("127.0.0.1", 0), H)
        if tls:
            self.srv.socket = tls.wrap_socket(self.srv.socket, server_side=True)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()
