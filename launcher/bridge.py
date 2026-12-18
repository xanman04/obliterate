"""The model bridge inside the launcher process: ledger + forwarding server on a private unix socket. The provider key
lives only in this process's memory."""
from __future__ import annotations

import os
import socket
import sys
import threading
from pathlib import Path

from .common import APP_ROOT, NAME, Paths, UserError, say
from .settings import Settings

sys.path.insert(0, str(APP_ROOT / "launcher"))
import ledger as L  # noqa: E402
import ledger_proxy as P  # noqa: E402


def open_ledger(s: Settings, paths: Paths, sid: str):
    try:
        return L.Ledger(paths.ledger / "ledger.jsonl", L.Profile.from_dict(s.profile), limits=dict(s.limits), session=sid,
                        override=os.environ.get("OBL_SPEND_OVERRIDE") == "1")
    except ValueError as e:
        raise UserError(f"spend ledger: {e}", 3)


class Bridge:
    def __init__(self, sock: Path, s: Settings, paths: Paths, sid: str, key: str):
        self.sock = sock
        self.ledger = open_ledger(s, paths, sid)
        self.ledger.write_status()
        self.status_dir = Path(self.ledger.status_dir)
        self.bridge = P.Bridge(self.ledger, upstream=s.profile["provider"]["base_url"], key=key)
        self.srv = self.bridge.unix_server(str(sock))
        threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()

    def health_check(self):
        """A request for a path that is never forwarded must be answered by the bridge itself."""
        try:
            with socket.socket(socket.AF_UNIX) as c:
                c.settimeout(3)
                c.connect(str(self.sock))
                c.sendall(b"GET /health HTTP/1.0\r\n\r\n")
                if c.recv(64).startswith(b"HTTP/1."):
                    return
        except OSError:
            pass
        raise UserError(f"the model bridge doesn't answer, so {NAME} won't run", 3)

    def close(self, skip=lambda: False):
        """After the sandbox is gone. Replies cut off half way are read to the end so they're billed at their real price;
        skipping is safe, they then count at their worst case for the day."""
        self.srv.shutdown()
        self.srv.server_close()
        if self.bridge.close(timeout=1.5):
            return
        say("waiting up to 30 s for the last reply's usage, so it's billed at its real price (Ctrl+C skips)")
        skip()                                           # forget signals from before the message
        for _ in range(60):
            if self.bridge.close(timeout=0.5) or skip():
                return
