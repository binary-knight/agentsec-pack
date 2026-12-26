"""A page that shows what `agentsec monitor` found, for a browser on this machine or at the other end of an SSH tunnel.

It is read-only: it reads the monitor's log and the process table, and accepts nothing that changes anything. The monitor
itself runs on its own and does not know about it.

* It binds 127.0.0.1 and there is no option for another address. To read it from another computer, something that does the
  encryption and the login has to bring the request here: an SSH tunnel, or a private network's own proxy such as
  `tailscale serve`. Both also give the browser an address on which it allows notifications, which plain http:// is not.
* What the log holds is only given to a request with the token. The token is in the part of the address after "#", which a
  browser does not send, and it is kept in the monitor's own folder, so that a bookmark goes on working.
* The Host header must name this machine, as localhost or as a name given with --host. A hostile page whose own name
  resolves to 127.0.0.1 is refused (DNS rebinding).
* No CORS header is sent, and the page may load nothing from elsewhere.

The request for news is answered when there is some, or after 25 seconds. A browser slows down the timers of a page in the
background, but not the answer to a request.
"""
from __future__ import annotations

import json
import os
import secrets
import socket
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from typing import Any

from .. import explain as x
from .. import monitor as m
from .. import watch as w

PORT = 8766
WAIT = 25.0             # seconds a request for news is held open
SHOWN = 300             # changes sent to the page
CSP = ("default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; manifest-src 'self'; "
       "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
ICON = ("<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'><rect width='32' height='32' rx='6' fill='#0E7263'/>"
        "<path d='M6 17h5l3-8 5 15 3-7h4' fill='none' stroke='#fff' stroke-width='2.6' stroke-linecap='round' stroke-linejoin='round'/></svg>")
MANIFEST = {"name": "agentsec monitor", "short_name": "agentsec", "start_url": "/", "display": "standalone",
            "background_color": "#0C1317", "theme_color": "#0E7263",
            "icons": [{"src": "/icon.svg", "sizes": "any", "type": "image/svg+xml"}]}


def token(directory: str) -> str:
    """The token kept from the last time, or a new one, readable by this user only."""
    os.makedirs(directory, mode=0o700, exist_ok=True)
    path = os.path.join(directory, "web-token")
    try:
        with open(path, encoding="ascii") as f:
            old = f.read(200).strip()
        if len(old) >= 30:
            return old
    except (OSError, UnicodeDecodeError):
        pass
    new = secrets.token_urlsafe(24)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        os.fchmod(fd, 0o600)
        f.write(new)
    return new


def row(e: dict[str, Any]) -> dict[str, Any] | None:
    """One entry of the log as the page shows it, or None when it is damaged. The log can be written by the agents."""
    try:
        if e["event"] == "interrupted":
            asked = "stopped_with" in e
            return {"id": f"interrupted-{e['time']}", "time": e["time"], "level": "fades" if asked else "stays", "facts": [],
                    "title": "The monitor was not running for a while" if asked else "The monitor was interrupted",
                    "what": (f"It was stopped with {w.show(str(e['stopped_with']))} running." if asked else "It did not stop normally.")
                    + " Changes made until it was started again were not seen."}
        if e["event"] == "not-checked":
            return {"id": f"unchecked-{e['time']}-{w.show(str(e['path']))}", "time": e["time"], "level": "log" if e.get("first") else "stays",
                    "title": "Something is not checked", "what": w.show(str(e["reason"])), "path": w.show(str(e["path"])),
                    "project": w.show(str(e.get("project") or "")), "facts": []}
        if e["event"] == "summary":
            n = int(e["changes"])
            return {"id": f"summary-{e['time']}", "time": e["time"], "level": "sent", "facts": [],
                    "title": f"{n} change{'s' if n != 1 else ''} made while agents were running", "what": "Listed below as \"summary\"."}
        why, names, detail = e.get("why"), " and ".join(e["agents"]), w._detail(e)
        if why:
            title = x.headline(why, names)
        else:
            title = "Expected" if e["expected"] else "Not explained yet" if names else "No agent was running"
        out = {"id": e["id"], "time": e["time"], "level": e.get("level") or "log", "waiting": bool(names and not e["expected"] and not why),
               "title": title[:1].upper() + title[1:], "path": f"{e['change']} {e['path']}", "what": w.KIND_TEXT[e["kind"]] + (f" ({detail})" if detail else ""),
               "project": e["project"] or "", "agents": names, "facts": x.facts(why) if why else []}
        if why and why.get("session"):
            out["facts"].append("Session: " + str(why["session"]))
        return json.loads(json.dumps(out), object_hook=lambda d: {k: w.show(v) if isinstance(v, str) else v for k, v in d.items()})
    except (KeyError, TypeError, AttributeError, ValueError):
        return None


class View:
    def __init__(self, directory: str, host: str | None = None):
        self.directory = directory
        self.token = token(directory)
        self.host = host or socket.gethostname()

    def version(self) -> str:
        """Changes whenever there is something new to show."""
        try:
            st = os.stat(os.path.join(self.directory, "monitor.jsonl"))
            log = f"{st.st_ino}-{st.st_size}"
        except OSError:
            log = "none"
        return f"{log}-{int(m.running(self.directory))}"

    def state(self) -> dict[str, Any]:
        version = self.version()
        log = m.read_all(self.directory)
        entries = m.changes(log) + [e for e in log if e["event"] == "summary"]
        rows = [r for r in map(row, sorted(entries, key=lambda e: e["time"])[-SHOWN:]) if r]
        agents: dict[tuple[str, str], int] = {}
        if os.path.isdir("/proc/self"):
            for a in m.find_agents(m.AGENTS):
                key = (a["name"], w.show(a["cwd"] or ""))
                agents[key] = agents.get(key, 0) + 1
        return {"version": version, "host": self.host, "running": m.running(self.directory), "rows": rows,
                "agents": [{"name": n, "folder": f, "count": c} for (n, f), c in sorted(agents.items())]}

    def wait(self, known: str) -> dict[str, Any]:
        end = time.monotonic() + WAIT
        while self.version() == known and time.monotonic() < end:
            time.sleep(0.5)
        return self.state()


def make_handler(view: View, hosts: list[str] | None = None):
    names = {"localhost", "127.0.0.1", *(h.lower().rstrip(".") for h in hosts or [])}
    page = resources.files("agentsec").joinpath("ui/monitor.html").read_bytes()
    static = {"/": (page, "text/html; charset=utf-8"), "/icon.svg": (ICON.encode(), "image/svg+xml"),
              "/manifest.webmanifest": (json.dumps(MANIFEST).encode(), "application/manifest+json")}

    class Handler(BaseHTTPRequestHandler):
        server_version = "agentsec"
        sys_version = ""
        timeout = 60

        def log_message(self, fmt, *args):
            pass

        def _send(self, code: int, body: bytes, kind: str) -> None:
            self.send_response(code)
            for name, value in (("Content-Type", kind), ("Content-Length", str(len(body))), ("Content-Security-Policy", CSP),
                                ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"), ("Cache-Control", "no-store")):
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            # Any port is fine, since a tunnel can use another one at its other end.
            if (self.headers.get("Host") or "").rsplit(":", 1)[0].lower() not in names:
                return self._send(400, b"unexpected Host header", "text/plain")
            path, _, query = self.path.partition("?")
            if path in static:
                return self._send(200, *static[path])
            if path != "/api/state":
                return self._send(404, b"not found", "text/plain")
            given = (self.headers.get("X-Agentsec-Token") or "").encode("utf-8", "replace")
            if not secrets.compare_digest(given, view.token.encode()):
                return self._send(401, b"missing or wrong token", "text/plain")
            try:
                self._send(200, json.dumps(view.wait(query.removeprefix("known="))).encode(), "application/json")
            except (BrokenPipeError, ConnectionResetError):
                pass        # the page was closed while it waited

    return Handler


def serve(port: int = PORT, hosts: list[str] | None = None) -> int:
    view = View(m.state_dir())
    ThreadingHTTPServer.daemon_threads = True
    try:
        httpd = ThreadingHTTPServer(("127.0.0.1", port), make_handler(view, hosts))
    except OSError as e:
        print(f"error: could not use port {port}: {e.strerror or e}. If the page is already being served there, open it, or "
              "choose another port with --port.", file=sys.stderr)
        return 1
    actual = httpd.server_address[1]
    print("Open this address in a browser:\n\n" + "".join(f"  https://{h}/#{view.token}\n" for h in hosts or [])
          + f"  http://localhost:{actual}/#{view.token}\n\n"
          + (f"The https address needs a proxy for that name, such as: tailscale serve --bg {actual}\n\n" if hosts else
             f"On another computer, start this through SSH so that the address works there:\n"
             f"  ssh -t -L {actual}:localhost:{actual} USER@{view.host} agentsec monitor --web --port {actual}\n\n")
          + ("" if m.running(view.directory) else "The monitor itself is NOT running yet. Start it with: agentsec monitor\n\n")
          + "Whoever has the address can read what the monitor logged. Ctrl-C stops the page and leaves the monitor running.", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print()
    finally:
        httpd.server_close()
    return 0
