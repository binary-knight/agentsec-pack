"""Watch every coding agent this user runs, from one process that stays running.

`agentsec watch` covers a session you remembered to start through it. This covers the rest.
It finds agents in the process table, compares the same files `watch` does, and tells the
user when one changes while an agent is running:

  * Files in the home directory are compared all the time.
  * Files in a project are compared from when an agent is first seen working there until
    ten minutes after the last one has gone.
  * A change made while no agent was running is only written to the log, since
    it is most likely the user's own.

"While an agent was running" is what it knows. It does not know which program made the
change: that needs root (fanotify or eBPF), and this runs as the user.

Each change is then looked up in the agents' own saved sessions (agentsec/explain.py). That
and where the file is decide how the user hears of it: a notice that stays, a notice that
fades, or a line in a summary, sent when the agents have ended or after eight hours. With
`--no-history` the sessions are not read, and only where the file is counts.

It tells the user and never blocks, deletes or puts anything back. It runs under the account the
agents have, so a hostile one can stop it or edit its log. A run that ended without saying
so, or was stopped while an agent was running, is announced at the next start.
"""
from __future__ import annotations

import fcntl
import fnmatch
import json
import os
import shlex
import signal
import sys
import threading
import time
from typing import Any

from . import explain as x
from . import watch as w

# The command each agent is started as. Checked against the process name, so a file or a
# folder of the same name does not count.
AGENTS = {"claude": "Claude Code", "codex": "Codex", "gemini": "Gemini CLI", "agy": "Antigravity CLI", "aider": "Aider",
          "cursor-agent": "Cursor", "opencode": "OpenCode", "copilot": "Copilot CLI", "openclaw": "OpenClaw", "grok": "Grok"}
INTERPRETERS = ("node", "bun", "deno", "python", "python3")
GRACE = 60              # seconds after an agent ends in which a change is still put down to its session
KEEP_PROJECT = 600      # seconds a project is still compared after its last agent ended
REPEAT = 600            # seconds before the same path gives a notice again, unless it is a louder one
SUMMARY_AFTER = 8 * 3600        # seconds a change waits for the agents to end before the summary is sent anyway
MAX_LOG = 5 * 1024 * 1024       # the log then starts again, and the one before it is kept
CRON_EVERY = 30
SETTLE = 6              # seconds to wait for a session file to catch up before calling a change unexplained


class MonitorError(Exception):
    pass


def state_dir() -> str:
    base = os.environ.get("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local", "state")
    return os.path.join(base, "agentsec")


def agent_name(argv: list[str], agents: dict[str, str]) -> str | None:
    """The agent this command line runs, or None. `vim claude` is not one; `node /usr/bin/gemini` is."""
    if not argv:
        return None
    first = os.path.basename(argv[0].split(" ")[0])     # an agent that sets its process title leaves one string
    if first in agents:
        return agents[first]
    if first in INTERPRETERS or first.startswith("python3."):
        script = next((a for a in argv[1:] if not a.startswith("-")), "")
        stem = os.path.basename(script)
        stem = stem.rsplit(".", 1)[0] if stem.endswith((".js", ".mjs", ".cjs", ".py")) else stem
        return agents.get(stem)
    return None


def find_agents(agents: dict[str, str], proc: str = "/proc") -> list[dict[str, Any]]:
    """This user's running agents, with the directory each one works in when it can be told."""
    out = []
    for pid in os.listdir(proc):
        if not pid.isdigit() or int(pid) == os.getpid():
            continue
        try:
            if os.stat(f"{proc}/{pid}").st_uid != os.geteuid():
                continue
            with open(f"{proc}/{pid}/cmdline", "rb") as f:
                argv = [os.fsdecode(a) for a in f.read(65536).split(b"\0") if a]
            name = agent_name(argv, agents)
            if not name:
                continue
        except OSError:
            continue        # it ended while being looked at
        cwd = None
        try:
            there = os.readlink(f"{proc}/{pid}/cwd")
            # In a container the same path is another directory.
            if os.path.samestat(os.stat(f"{proc}/{pid}/cwd"), os.stat(there)):
                cwd = there
        except OSError:
            pass
        out.append({"name": name, "pid": int(pid), "cwd": cwd})
    return sorted(out, key=lambda a: a["pid"])


class Place:
    """A set of watched locations and how they last looked."""

    def __init__(self, watched: list[dict[str, str]]):
        self.watched = watched
        self._cache: dict = {}
        self.last, self.unchecked = w.snapshot(watched, self._cache)

    def move(self, watched: list[dict[str, str]]) -> None:
        """Look at other locations from now on, keeping what is known. A git directory that is new here was empty before, so what
        is in it by now is reported. Anything else that is new here is only what there is to compare with."""
        def within(path: str, some: list[dict[str, str]]) -> str | None:
            for t in some:
                if path == t["path"] or t["how"] == "tree" and path.startswith(t["path"] + "/"):
                    return t["name"] + path[len(t["path"]):]
            return None

        old, known = self.watched, self.last
        now, self.unchecked = w.snapshot(watched, self._cache)
        self.last = {n: v for n, v in now.items() if v[0] not in ("git-hooks", "git-config") and not within(w.locate(watched, n), old)}
        for name, value in known.items():
            new_name = within(w.locate(old, name), watched)
            if new_name:
                self.last[new_name] = value
        self.watched = watched

    def changes(self) -> list[dict[str, Any]]:
        """What differs from the last look. That look then becomes the one to compare with."""
        # Forget remembered states for files that have changed since, or a long run would keep them all.
        if len(self._cache) > 4 * (len(self.last) + 1000):
            self._cache = {}
        now, self.unchecked = w.snapshot(self.watched, self._cache)
        for tree in self.unchecked:     # what a listing that was cut short leaves out is not gone
            for name in [n for n in self.last if n.startswith(tree + "/") and n not in now]:
                now[name] = self.last[name]
        diff = w.differences(self.last, now)
        for name, change in diff.items():
            if change.get("note"):      # caught half written, so compare with what was there before, or with nothing
                if name in self.last:
                    now[name] = self.last[name]
                else:
                    del now[name]
        self.last = now
        return [c for c in diff.values() if not c.get("note")]


class Log:
    """One JSON object a line, readable by this user only. Paths and setting names, no file contents."""

    def __init__(self, directory: str):
        self.directory = directory
        self.path = os.path.join(directory, "monitor.jsonl")
        self._lock = self._take_lock()

    def _take_lock(self) -> int:
        os.makedirs(self.directory, mode=0o700, exist_ok=True)
        fd = os.open(os.path.join(self.directory, "monitor.lock"), os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            raise MonitorError("a monitor is already running for this user") from None
        return fd

    def _append(self, event: str, fields: dict[str, Any]) -> None:
        line = json.dumps({"time": int(time.time()), "event": event, **fields}, sort_keys=True) + "\n"
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_CLOEXEC | os.O_NONBLOCK, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(line)

    def write(self, event: str, **fields: Any) -> bool:
        """Whether it was written. A full disk or a deleted folder must not end the monitor, which can still tell the user."""
        try:
            if os.path.exists(self.path) and os.stat(self.path).st_size > MAX_LOG:
                os.replace(self.path, self.path + ".1")
                self._append("started", {"pid": os.getpid(), "continued": True})
            self._append(event, fields)
            return True
        except OSError:
            return False

    def still_there(self) -> bool:
        """False, once, when the log or its lock was deleted or replaced. Both are then made again."""
        try:
            if os.path.exists(self.path) and os.path.samestat(os.fstat(self._lock), os.stat(os.path.join(self.directory, "monitor.lock"))):
                return True
        except OSError:
            pass
        try:
            new = self._take_lock()
            os.close(self._lock)
            self._lock = new
        except (OSError, MonitorError):
            pass
        return False

    def close(self) -> None:
        os.close(self._lock)


def read_log(path: str) -> list[dict[str, Any]]:
    out = []
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    e = json.loads(line)
                except (ValueError, RecursionError):
                    continue
                if isinstance(e, dict) and isinstance(e.get("event"), str) and isinstance(e.get("time"), int) and 0 <= e["time"] < 1 << 33:
                    out.append(e)
    except OSError:
        pass
    return out


def read_all(directory: str) -> list[dict[str, Any]]:
    """The log, with the one before it."""
    path = os.path.join(directory, "monitor.jsonl")
    return read_log(path + ".1") + read_log(path)


def changes(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The change entries, each with the explanation that was written after it."""
    later = {e["id"]: e for e in events if e["event"] == "explained" and isinstance(e.get("id"), str)}
    out = []
    for e in events:
        if e["event"] == "change":
            found = later.get(e["id"]) if isinstance(e.get("id"), str) else None
            out.append({**e, "why": found.get("why"), "level": found.get("level")} if found else e)
        elif e["event"] in ("interrupted", "not-checked"):
            out.append(e)
    return out


class Monitor:
    def __init__(self, extra_agents: list[str] | None = None, expect: list[str] | None = None, desktop: bool = True,
                 directory: str | None = None, history: bool = True):
        if not os.path.isdir("/proc/self"):
            raise MonitorError("the monitor needs Linux's /proc to find agents. On macOS use: agentsec watch -- <agent>")
        self.agents = {**AGENTS, **{n: n for n in extra_agents or []}}
        self.expect = expect or []
        self.desktop = desktop
        self.history = history
        self._waiting: list[dict[str, Any]] = []
        self._later: list[dict[str, Any]] = []      # changes for the summary
        self._count = 0
        self.log = Log(directory or state_dir())
        w.pin_tools()
        home = os.path.expanduser("~")
        self.home = Place([t for t in w.targets(home) if t["name"].startswith("~/")])
        self._cron, self._cron_at = w.crontab_state(), time.monotonic()
        self.projects: dict[str, Place] = {}            # by the directory an agent works in
        self._used: dict[str, float] = {}               # when an agent was last seen in each
        self._git: dict[str, tuple[str, str]] = {}      # the project root and git directory each was set up for
        self.sessions: dict[int, dict[str, Any]] = {}   # pid -> agent, when last seen, and when in each project root
        self._unchecked: dict[tuple[str, str], tuple[float, bool]] = {}     # what cannot be checked, since when, and whether it was told
        self._alerted: dict[tuple[str, str], tuple[float, str]] = {}    # what was told, when, and how loudly
        self._seen: set[tuple[str, str | None]] = set()
        self._stop = threading.Event()

    def _say(self, title: str, body: str, urgent: bool = True) -> bool:
        sent = self.desktop and w.send(title, body, urgent)
        self._print(f"{title}\n{body}")
        return sent

    @staticmethod
    def _print(text: str) -> None:
        try:
            print(text, flush=True)
        except (OSError, ValueError):       # the terminal was closed, or whatever read this has ended
            sys.stdout = open(os.devnull, "w")

    def start(self) -> None:
        past = [e for e in read_all(self.log.directory) if e["event"] in ("started", "stopped", "alive")]
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(past[-1]["time"])) if past else ""
        if past and past[-1]["event"] == "stopped" and past[-1].get("agents"):
            names = " and ".join(map(str, past[-1]["agents"])) if isinstance(past[-1]["agents"], list) else "an agent"
            self.log.write("interrupted", last_known=past[-1]["time"], stopped_with=names)
            self._say("agentsec: the monitor was not running for a while",
                      f"It was stopped at {when} with {w.show(names)} running. Changes made since then were not seen.", False)
        elif past and past[-1]["event"] != "stopped":
            self.log.write("interrupted", last_known=past[-1]["time"])
            self._say("agentsec: monitoring was interrupted",
                      f"The monitor was last known to be running at {when} and did not stop normally. "
                      "Changes made since then were not seen.")
        self.log.write("started", pid=os.getpid(), files=len(self.home.last), not_checked=self.home.unchecked)

    def _update_sessions(self, now: float) -> None:
        for a in find_agents(self.agents):
            known = self.sessions.get(a["pid"])
            if known is None or known["name"] != a["name"]:
                self.sessions[a["pid"]] = known = {**a, "roots": {}}
            # Worked out each time: an agent can move, or run `git init` above the directory it is in.
            root = w.project_root(a["cwd"]) if a["cwd"] else None
            if (a["name"], root) not in self._seen:     # an agent can start hundreds of others in a day
                self._seen.add((a["name"], root))
                self.log.write("agent-seen", agent=a["name"], pid=a["pid"], project=root)
            known["seen"] = known["roots"][root] = now
            if a["cwd"]:
                self._used[a["cwd"]] = now
                self._look_at(a["cwd"])
        for pid in [p for p, s in self.sessions.items() if now - s["seen"] > KEEP_PROJECT]:
            del self.sessions[pid]
        for cwd in [c for c, at in self._used.items() if now - at > KEEP_PROJECT]:
            del self._used[cwd]
            self.projects.pop(cwd, None)
            self._git.pop(cwd, None)
        for cwd in list(self.projects):     # those whose agent has just ended too: `git init` can be the last thing it did
            self._look_at(cwd)

    def _look_at(self, cwd: str, again: bool = False) -> None:
        """Start to compare the project, or go on with where its files are now. An agent started in a subdirectory also reads
        that directory's settings."""
        place, root = self.projects.get(cwd), w.project_root(cwd)
        try:
            git = (root, w._git_dir(root))
            if place and self._git.get(cwd) == git and not again:
                return
            watched = [t for t in w.targets(cwd) if not t["name"].startswith("~/")]
            if place:
                place.move(watched)
                before = self._git[cwd][0]
                for s in self.sessions.values():
                    if before in s["roots"]:
                        s["roots"].setdefault(root, s["roots"][before])
            else:
                self.projects[cwd] = Place(watched)
            self._git[cwd] = git
        except Exception as e:
            self._cannot_check("set up " + cwd, root, {"the project's files": f"the check failed ({type(e).__name__})"})
        else:
            self._cannot_check("set up " + cwd, root, {})

    def _cannot_check(self, where: str, root: str | None, reasons: dict[str, str], first: bool = False) -> None:
        """Log, and tell once, what is not being checked. What could not be read the first time is only logged."""
        now = time.monotonic()
        for key in [k for k in self._unchecked if k[0] == where and k[1] not in reasons]:
            del self._unchecked[key]
        rows = []
        for name, reason in reasons.items():
            since, told = self._unchecked.setdefault((where, name), (now, False))
            # A file is often unreadable for a moment, while it is being written.
            if told or not first and reason == "could not be read" and now - since < GRACE:
                continue
            self._unchecked[(where, name)] = (since, True)
            self.log.write("not-checked", project=root, path=name, reason=reason, first=first)
            rows.append(f"{w.show(name)}: {reason}")
        if rows and not first:
            more = [f"and {len(rows) - 3} more"] if len(rows) > 3 else []
            self._say("agentsec: something is no longer checked", "\n".join([*rows[:3], *more, *([f"in {w.show(root)}"] if root else [])]))

    def _look(self, where: str, place: Place, root: str | None) -> list[dict[str, Any]]:
        """The changes in one place. What an agent wrote there must not be able to end the monitor."""
        try:
            found = place.changes()
            reasons = place.unchecked
        except Exception as e:
            found, reasons = [], {"every file here": f"the check failed ({type(e).__name__})"}
        first = not getattr(place, "looked", False)
        place.looked = True
        self._cannot_check(where, root, reasons, first and "every file here" not in reasons)
        return found

    def _cron_change(self, now: float) -> list[dict[str, Any]]:
        if now - self._cron_at < CRON_EVERY:
            return []
        self._cron_at = now
        old, new = self._cron, w.crontab_state()
        if (new or {}).get("id") == "unreadable" or old == new:
            return []
        self._cron = new
        if (old or {}).get("id") == "unreadable":
            return []       # nothing to compare the first readable one with
        return [w.describe("crontab", "scheduled", old, new)]

    @staticmethod
    def _moves_hooks(change: dict[str, Any]) -> bool:
        return change["kind"] == "git-config" and any(x.lower() in ("core.hookspath", "include.path") or x.lower().startswith("includeif.")
                                                      for x in change.get("settings") or ())

    def tick(self) -> list[dict[str, Any]]:
        """One look at everything. Returns the changes that gave a notice at once."""
        now = time.monotonic()
        # Agents first: one that started and made a change since the last look must be known when that change is found.
        self._update_sessions(now)
        if not self.log.still_there():
            self.log.write("started", pid=os.getpid(), continued=True)
            self.log.write("not-checked", project=None, path="the monitor's own log", reason="it was deleted while the monitor was running")
            self._say("agentsec: the monitor's log was deleted", "The monitor is still running and has started a new log. What the old one held is gone.")
        found = [(None, c, w.locate(self.home.watched, c["path"])) for c in self._look("~", self.home, None) + self._cron_change(now)]
        hooks_moved = any(self._moves_hooks(c) for _, c, _ in found)
        reported = set()
        for cwd, place in list(self.projects.items()):
            root = w.project_root(cwd)
            some = self._look(cwd, place, root)
            if hooks_moved or any(map(self._moves_hooks, some)):
                self._look_at(cwd, again=True)
                some += self._look(cwd, place, root)
            for c in some:
                if (root, c["path"]) not in reported:       # two agents in one repository
                    reported.add((root, c["path"]))
                    found.append((root, c, w.locate(place.watched, c["path"])))
        recent = [s for s in self.sessions.values() if now - s["seen"] <= GRACE]
        for root, change, path in found:
            active = sorted({s["name"] for s in recent if root is None or now - s["roots"].get(root, -GRACE - now) <= GRACE})
            expected = any(fnmatch.fnmatchcase(change["path"], p) for p in self.expect)
            self._count += 1
            entry = {"id": f"{os.getpid()}-{int(time.time())}-{self._count}", "root": root, "change": change, "path": path,
                     "active": active, "since": now}
            # Written at once, so that stopping the monitor while it looks for the reason does not lose the change.
            self.log.write("change", id=entry["id"], project=root, agents=active, expected=expected, **w.public(change))
            if active and not expected:
                self._waiting.append(entry)
        told = self._explain_waiting(now)
        if self._later and (not recent or now - self._later[0]["since"] >= SUMMARY_AFTER):
            self._summary()
        return told

    def _explain_waiting(self, now: float, final: bool = False) -> list[dict[str, Any]]:
        """Explain the changes being held. One with no answer yet is held until the session file has had time to catch up."""
        if not self._waiting:
            return []
        history = None
        if self.history:
            try:
                history = x.History()
            except Exception as e:      # a session file is the agent's to write, and must not be able to stop the monitor
                self.log.write("history-failed", error=type(e).__name__)
        done, held = [], []
        for entry in self._waiting:
            why: dict[str, Any] = {"cause": "no-history", "installs": []}
            if history:
                try:
                    why = x.explain(entry["change"], entry["path"], history, self.agents)
                except Exception as e:
                    self.log.write("history-failed", error=type(e).__name__)
            if self.history and why["cause"] in ("install", "unexplained", "no-history") and not final and now - entry["since"] < SETTLE:
                held.append(entry)
                continue
            level = x.level(entry["change"], why)
            key = (entry["root"] or "~", entry["change"]["path"])
            if level in ("stays", "fades"):
                before = self._alerted.get(key)
                if before and now - before[0] < REPEAT and before[1] in ("stays", level):
                    level = "summary"
                else:
                    self._alerted[key] = (now, level)
            self.log.write("explained", id=entry["id"], level=level, why=why)
            if level in ("stays", "fades"):
                done.append((entry, why, level))
            elif level == "summary":
                self._later.append(entry)
        self._waiting = held
        self._alerted = {k: v for k, v in self._alerted.items() if now - v[0] < REPEAT}
        self._notice(done)
        return [entry["change"] for entry, _, _ in done]

    def _notice(self, items: list[tuple[dict[str, Any], dict[str, Any], str]]) -> None:
        """One notification for each project, explanation and level."""
        groups: dict[str, list[tuple[dict[str, Any], dict[str, Any], str]]] = {}
        for entry, why, level in items:
            key = json.dumps([entry["root"], entry["active"], level, {**why, "call_time": 0}], sort_keys=True)
            groups.setdefault(key, []).append((entry, why, level))
        for group in groups.values():
            entry, why, level = group[0]
            rows = w.by_folder([e["change"] for e, _, _ in group])
            lines = rows[:3] + ([f"and {len(rows) - 3} more"] if len(rows) > 3 else [])
            lines += [w.show(f) for f in x.facts(why)] + ([f"in {w.show(entry['root'])}"] if entry["root"] else [])
            self._say("agentsec: " + w.show(x.headline(why, " and ".join(entry["active"]))),
                      "\n".join([*lines, "Details: agentsec monitor --status"]), level == "stays")

    def _summary(self) -> None:
        """The changes that gave no notice of their own, together, once."""
        last: dict[tuple[str | None, str], dict[str, Any]] = {}
        for entry in self._later:
            key, change = (entry["root"], entry["change"]["path"]), entry["change"]
            first = last.pop(key, None)
            if first and first["change"] == "added":
                if change["change"] == "removed":
                    continue        # nothing is left of it
                change = {**change, "change": "added"}
            last[key] = change
        self._later = []
        by_root: dict[str | None, list[dict[str, Any]]] = {}
        for (root, _), change in last.items():
            by_root.setdefault(root, []).append(change)
        rows = [row + (f" (in {w.show(os.path.basename(root))})" if root else "") for root, some in by_root.items() for row in w.by_folder(some)]
        if rows:
            self.log.write("summary", changes=len(last))
            self._say(f"agentsec: {len(last)} change{'s' if len(last) > 1 else ''} made while agents were running",
                      "\n".join([*rows[:5], *([f"and {len(rows) - 5} more"] if len(rows) > 5 else []), "Details: agentsec monitor --status"]), False)

    def run(self, interval: float) -> int:
        previous = {s: signal.signal(s, lambda *_: self._stop.set()) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
        try:
            self.start()
            self._print(f"agentsec monitor: watching {len(self.home.last)} files in your home directory, and each project an agent "
                        f"works in. Log: {self.log.path}")
            alive = time.monotonic()
            while not self._stop.wait(interval):
                self.tick()
                if time.monotonic() - alive >= 3600:
                    alive = time.monotonic()
                    self.log.write("alive")
            self.tick()
            self._explain_waiting(time.monotonic(), final=True)
            self._summary()
            now = time.monotonic()
            self.log.write("stopped", agents=sorted({s["name"] for s in self.sessions.values() if now - s["seen"] <= 2 * interval + 1}))
        finally:
            self.log.close()
            for s, handler in previous.items():
                signal.signal(s, handler)
        return 0


def running(directory: str) -> bool:
    try:
        # Read-only, because an agent asked for the status may be in a sandbox that cannot write here.
        fd = os.open(os.path.join(directory, "monitor.lock"), os.O_RDONLY | os.O_CLOEXEC)
    except OSError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return False
    except OSError:
        return True
    finally:
        os.close(fd)


def status(limit: int = 20) -> int:
    """Print what the monitor knows. 0 when it is running, 1 when it is not."""
    directory = state_dir()
    up = running(directory)
    print("The monitor is running." if up else "The monitor is NOT running, so nothing is being checked.")
    log = read_all(directory)
    pid = next((e.get("pid") for e in reversed(log) if e["event"] == "started"), None)
    if up and not os.path.isdir(f"/proc/{pid}"):
        print("Agents running now: cannot be told from here. This command cannot see the monitor's own process, "
              "so it is probably in a sandbox.")
    elif os.path.isdir("/proc/self"):
        active = find_agents(AGENTS)
        print("Agents running now: " + (", ".join(f"{a['name']} (pid {a['pid']}, {w.show(a['cwd'] or 'directory unknown')})"
                                                  for a in active) or "none"))
    events = changes(log)
    print(f"Changes, newest last ({min(limit, len(events))} of {len(events)}):" if events else "No changes recorded.")
    for e in events[-limit:] if limit > 0 else []:
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e["time"]))
        if e["event"] == "interrupted":
            print(f"  {when}  monitoring was interrupted before this; changes in the gap were not seen")
            continue
        if e["event"] == "not-checked":
            print(f"  {when}  NOT CHECKED  {w.show(str(e.get('path')))}: {w.show(str(e.get('reason')))}"
                  + (f" in {w.show(str(e['project']))}" if e.get("project") else ""))
            continue
        try:
            names = ", ".join(e["agents"]) or "no agent running"
            detail = w._detail(e)
            lines = [f"  {when}  {'ALERT ' if e.get('level') in ('stays', 'fades') else ''}{e['change']} {e['path']}"
                     + (f" in {e['project']}" if e["project"] else "") + f"  [{names}]",
                     f"      {w.KIND_TEXT[e['kind']]}" + (f" ({detail})" if detail else "")]
            if e["agents"] and not e["expected"] and not e.get("why"):
                lines.append("      not explained yet, or the monitor was stopped before it was")
            if e.get("why"):
                lines += ["      " + part for part in [x.headline(e["why"], names), *x.facts(e["why"])]]
                if e["why"].get("session"):
                    at = time.strftime("%H:%M:%S", time.localtime(e["why"]["call_time"]))
                    lines.append(f"      see {at} in {e['why']['session']}")
        except (KeyError, TypeError, AttributeError, ValueError, OverflowError, OSError):
            lines = [f"  {when}  (this line of the log is damaged)"]
        print("\n".join(map(w.show, lines)))
    print("It does not see data that was sent out, actions on remote services, other files, or which program made a change.")
    return 0 if up else 1


def service_text(options: list[str], page: bool = False) -> str:
    """The unit for the monitor with these options, or for its page."""
    exe = os.path.join(os.path.dirname(sys.executable), "agentsec")
    command = [exe] if os.access(exe, os.X_OK) else [sys.executable, "-m", "agentsec.cli"]
    name, what = (("agentsec-monitor-web", "a page with what agentsec monitor found") if page else
                  ("agentsec-monitor", "tells you when something that runs later changes while an AI agent is active"))
    # In a unit file % starts a specifier and $ a variable.
    start = " ".join('"' + a.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$") + '"'
                     for a in [*command, "monitor", *options])
    return f"""# To start it at each login:
#   mkdir -p ~/.config/systemd/user
#   {shlex.join([*command, 'monitor', *options, '--service'])} > ~/.config/systemd/user/{name}.service
#   systemctl --user daemon-reload && systemctl --user enable --now {name}
# It then runs while you are logged in, over SSH too. To keep it running after you log out: loginctl enable-linger
# To remove it:
#   systemctl --user disable --now {name} && rm ~/.config/systemd/user/{name}.service
[Unit]
Description={what}

[Service]
ExecStart={start}
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
"""
