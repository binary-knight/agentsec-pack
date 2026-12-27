"""The console of `agentsec monitor --web`: what the agents do, what holds them in and what needs a look, in a browser on this
machine or at the other end of an SSH tunnel or a private network.

It is read-only: it reads the monitor's log, the agents' saved sessions, the process table and saved measurements, and
accepts nothing that changes anything. With --chat it also takes questions and starts an agent to answer them; chat.py says
what that agent can and cannot do. The monitor itself runs on its own and does not know about it.

* It binds 127.0.0.1 and there is no option for another address. To read it from another computer, something that does the
  encryption and the login has to bring the request here: an SSH tunnel, or a private network's own proxy such as
  `tailscale serve`. Both also give the browser an address on which it allows notifications, which plain http:// is not.
* Nothing but the empty page is given to a request without the token. The token is in the part of the address after "#",
  which a browser does not send, and it is kept in the monitor's own folder, so that a bookmark goes on working.
* The Host header must name this machine, as localhost or as a name given with --host. A hostile page whose own name
  resolves to 127.0.0.1 is refused (DNS rebinding).
* No CORS header is sent, and the page may load nothing from elsewhere and run no script but its own file. What agents
  wrote and what commands printed is only ever set as text.

The request for news is answered when there is some, or after 25 seconds. A browser slows down the timers of a page in the
background, but not the answer to a request.
"""
from __future__ import annotations

import gzip
import json
import os
import secrets
import socket
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from typing import Any

from .. import explain as x
from .. import findings as f
from .. import live
from .. import monitor as m
from .. import sessions as ss
from .. import watch as w
from . import chat as c
from . import data

PORT = 8766
WAIT = 25.0             # seconds a request for news is held open
SHOWN = 300             # changes sent to the page
CSP = ("default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; manifest-src 'self'; "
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
               "title": title[:1].upper() + title[1:], "path": str(e["path"]), "change": str(e["change"]), "what": w.KIND_TEXT[e["kind"]] + (f" ({detail})" if detail else ""),
               "project": e["project"] or "", "agents": names, "facts": x.facts(why) if why else []}
        if why and why.get("session"):
            out["facts"].append("Session: " + str(why["session"]))
        return json.loads(json.dumps(out), object_hook=lambda d: {k: w.show(v) if isinstance(v, str) else v for k, v in d.items()})
    except (KeyError, TypeError, AttributeError, ValueError):
        return None


class View:
    def __init__(self, directory: str, host: str | None = None, index: ss.Index | None = None, reports: list[str] | None = None):
        self.directory = directory
        self.token = token(directory)
        self.host = host or socket.gethostname()
        self.index = index              # None when the sessions are not to be read
        self.reports = data.Reports(reports)
        self.chats: c.Chats | None = None       # only with --chat
        self._kept: dict[str, tuple[Any, float, Any]] = {}
        self._lock = threading.Lock()

    def _keep(self, name: str, stamp: Any, seconds: float, make: Any) -> Any:
        """The answer from before when nothing has changed since, or when it is only seconds old. Many open pages ask the same."""
        with self._lock:
            old = self._kept.get(name)
            if old and time.monotonic() - old[1] < (60 if stamp is not None and old[0] == stamp else seconds):
                return old[2]
            new = make()
            if len(self._kept) > 60:
                self._kept.clear()
            self._kept[name] = (stamp, time.monotonic(), new)
            return new

    def _stamp(self) -> tuple[str, int]:
        return self._log_stamp(), self.index.version if self.index else 0

    def findings(self) -> list[dict[str, Any]]:
        return self._keep("findings", self._stamp(), 2.0, lambda: f.everything(self.directory, self.index))

    def urgent(self) -> list[dict[str, Any]]:
        """What the sessions show that is worth an alert, while it is new. The log's own notices are alerts already."""
        return [{k: e[k] for k in ("id", "level", "title", "about", "project", "agent", "time")} for e in (self.findings() if self.index and self.index.ready else [])
                if e["source"] == "session" and e["level"] in ("critical", "high") and e["time"] > time.time() - 900 and e["first"] > time.time() - 900]

    def about(self) -> dict[str, Any]:
        i = self.index
        return {"host": self.host, "running": m.running(self.directory), "chat": bool(self.chats and self.chats.program), "sessions": None if i is None else {
            "ready": i.ready, "part": round(i.read / i.total, 3) if i.total and not i.ready else 1.0, "days": i.days, "count": len(i.sessions), "skipped": i.skipped, "error": w.show(i.error)}}

    def ask(self, what: str, given: dict[str, str]) -> Any:
        """The answer to one question of the page, or None when there is no such thing."""
        i = self.index
        if what == "chat":
            return self.chats.read(given, WAIT) if self.chats else None
        if what == "findings":
            return {"rows": self.findings(), **self.about()}
        if what == "live":
            return self._keep("live", None, 1.0, lambda: (time.time(), live.look(i)))[1] | self.about()
        if what == "storage":
            return self._keep("storage", None, 60.0, lambda: data.storage(i, self.directory))
        if what == "reports":
            return self._keep("reports", None, 5.0, lambda: self.reports.list(i))
        if what == "report":
            found = self.reports.all(i).get(given.get("id", ""))
            return {**found[1], "path": ss.short(found[0], 400)} if found else None
        if i is None:
            return {"off": True} if what in ("overview", "steps", "sessions", "network", "session", "step", "document") else None
        key = what + json.dumps(given, sort_keys=True)
        if what in ("overview", "steps", "network"):
            make = {"overview": data.overview, "steps": data.steps, "network": data.network}[what]
            return self._keep(key, i.version, 5.0 if what != "steps" else 1.0, lambda: make(i, given)) | {"about": self.about()}
        if what == "sessions":
            return self._keep(key, self._stamp(), 5.0, lambda: data.session_list(i, self.directory, given)) | {"about": self.about()}
        s = i.ids.get(given.get("id", ""))
        if s is None:
            return None
        if what == "session":
            return self._keep(key, self._stamp(), 3.0, lambda: data.session(i, self.directory, s))
        if what == "document":
            return {"text": data.report(i, self.directory, s)}
        if what == "step":
            e = s.event(int(data.number(given.get("n"), 0, 1 << 40, -1)))
            return i.detail(s, e) if e else None
        return None

    def version(self) -> str:
        """Changes whenever there is something new to tell."""
        return "-".join([self._log_stamp(), str(int(m.running(self.directory))), *(e["id"][:8] for e in self.urgent())])

    def _log_stamp(self) -> str:
        try:
            st = os.stat(os.path.join(self.directory, "monitor.jsonl"))
            log = f"{st.st_ino}-{st.st_size}"
        except OSError:
            log = "none"
        return log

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
        return {"version": version, "host": self.host, "running": m.running(self.directory), "rows": rows, "urgent": self.urgent(), "chat": bool(self.chats and self.chats.program),
                "agents": [{"name": n, "folder": f, "count": c} for (n, f), c in sorted(agents.items())]}

    def wait(self, known: str) -> dict[str, Any]:
        end = time.monotonic() + WAIT
        while self.version() == known and time.monotonic() < end:
            time.sleep(0.5)
        return self.state()


def make_handler(view: View, hosts: list[str] | None = None):
    names = {"localhost", "127.0.0.1", *(h.lower().rstrip(".") for h in hosts or [])}
    file = resources.files("agentsec").joinpath
    static = {"/": (file("ui/monitor.html").read_bytes(), "text/html; charset=utf-8"), "/monitor.js": (file("ui/monitor.js").read_bytes(), "text/javascript; charset=utf-8"),
              "/monitor.css": (file("ui/monitor.css").read_bytes(), "text/css; charset=utf-8"), "/icon.svg": (ICON.encode(), "image/svg+xml"),
              "/manifest.webmanifest": (json.dumps(MANIFEST).encode(), "application/manifest+json")}

    class Handler(BaseHTTPRequestHandler):
        server_version = "agentsec"
        sys_version = ""
        timeout = 60

        def log_message(self, fmt, *args):
            pass

        def _send(self, code: int, body: bytes, kind: str) -> None:
            self.send_response(code)
            if len(body) > 4000 and "gzip" in (self.headers.get("Accept-Encoding") or ""):
                body = gzip.compress(body, 4)
                self.send_header("Content-Encoding", "gzip")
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
            if not path.startswith("/api/"):
                return self._send(404, b"not found", "text/plain")
            given = (self.headers.get("X-Agentsec-Token") or "").encode("utf-8", "replace")
            if not secrets.compare_digest(given, view.token.encode()):
                return self._send(401, b"missing or wrong token", "text/plain")
            given = dict(urllib.parse.parse_qsl(query[:4000], max_num_fields=30))
            what = path.removeprefix("/api/")
            try:
                answer = view.wait(given.get("known", "")) if what == "state" else view.ask(what, given)
                if answer is None:
                    return self._send(404, b"not found", "text/plain")
                self._send(200, json.dumps(answer).encode(), "application/json")
            except (BrokenPipeError, ConnectionResetError):
                pass        # the page was closed while it waited

        def do_POST(self) -> None:
            """Questions, and the lookups of the agent that answers them. Without --chat the page only reads."""
            if (self.headers.get("Host") or "").rsplit(":", 1)[0].lower() not in names:
                return self._send(400, b"unexpected Host header", "text/plain")
            chats, lookup = view.chats, self.path == "/lookup"
            if not chats:
                return self._send(501, b"unsupported method", "text/plain")
            if self.path not in ("/api/chat", "/api/chat/stop", "/lookup"):
                return self._send(404, b"not found", "text/plain")
            # A page elsewhere cannot set these headers without a permission that is never given.
            if not (chats.knows(self.headers.get("X-Agentsec-Chat") or "") if lookup else
                    secrets.compare_digest((self.headers.get("X-Agentsec-Token") or "").encode("utf-8", "replace"), view.token.encode())):
                return self._send(401, b"missing or wrong token", "text/plain")
            try:
                size = int(self.headers.get("Content-Length") or "")
                if not 0 < size <= 400_000:
                    raise ValueError
                given = json.loads(self.rfile.read(size))
                if not isinstance(given, dict):
                    raise ValueError
            except (ValueError, RecursionError):
                self.close_connection = True
                return self._send(400, b"not a question", "text/plain")
            try:
                answer = chats.lookup(given) if lookup else chats.stop(given) if self.path.endswith("stop") else chats.ask(given)
                code = 200 if answer is not None else 202 if lookup else 404
            except c.Refused as e:
                code, answer = 409, {"error": str(e)}
            self._send(code, json.dumps(answer).encode() if answer is not None else b"", "application/json")

    return Handler


def serve(port: int = PORT, hosts: list[str] | None = None, history: bool = True, days: float = ss.DAYS, reports: list[str] | None = None, chat: bool = False) -> int:
    view = View(m.state_dir(), index=ss.Index(days=days, rules=f.check) if history else None, reports=reports)
    ThreadingHTTPServer.daemon_threads = True
    try:
        httpd = ThreadingHTTPServer(("127.0.0.1", port), make_handler(view, hosts))
    except OSError as e:
        print(f"error: could not use port {port}: {e.strerror or e}. If the page is already being served there, open it, or "
              "choose another port with --port.", file=sys.stderr)
        return 1
    actual = httpd.server_address[1]
    if view.index:
        view.index.start()
    if chat:
        view.chats = c.Chats(view, actual)
        if not view.chats.program:
            print("--chat needs Claude Code, and no `claude` was found. The page works without it.\n", file=sys.stderr)
    print("Open this address in a browser:\n\n" + "".join(f"  https://{h}/#{view.token}\n" for h in hosts or [])
          + f"  http://localhost:{actual}/#{view.token}\n\n"
          + (f"The https address needs a proxy for that name, such as: tailscale serve --bg {actual}\n\n" if hosts else
             f"On another computer, start this through SSH so that the address works there:\n"
             f"  ssh -t -L {actual}:localhost:{actual} USER@{view.host} agentsec monitor --web --port {actual}\n\n")
          + ("" if m.running(view.directory) else "The monitor itself is NOT running yet. Start it with: agentsec monitor\n\n")
          + "Whoever has the address can read what your agents did, with commands and their output. Ctrl-C stops the page and leaves the monitor running.", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print()
    finally:
        httpd.server_close()
        if view.chats:
            view.chats.close()
        if view.index:
            view.index.stop()
    return 0
