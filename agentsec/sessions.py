"""What the agents on this machine did, from the sessions they save: an index for the page of `agentsec monitor --web`.

Claude Code and Codex keep each session as a file of JSON lines. This reads the ones written to in the last week, newest
first, and goes on reading what is added. For each step it keeps what was run or edited, when, for how long, whether it
worked, whether it ran in a sandbox, who approved it and what was blocked, with the place in the file where the whole
record is. The output of a command is read from that file when somebody opens the step.

The index is in memory only. Nothing is copied to disk and nothing is sent anywhere. What looks like a key or a password
is masked before it leaves this module. That catches the usual forms and cannot catch all of them.

An agent can write to its own session file, so this shows what the file says, which a hostile agent could have changed.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import threading
import time
from typing import Any, Iterator

from . import explain as x
from . import watch as w

DAYS = 7
MAX_TEXT = 400          # characters of a step kept in the index
MAX_EVENTS = 60_000     # steps of one session; the oldest are dropped past this
MAX_LINE = 64 << 20     # a longer line is skipped
MAX_DETAIL = 200_000    # characters of a command or its output that are sent
EVERY = 2.0             # seconds between looks for something new

# --- text that is safe to show ------------------------------------------------

_SECRETS = [re.compile(rx, re.I if low else 0) for rx, low in (
    (r"\b(sk-[A-Za-z0-9_-]{6})[A-Za-z0-9_-]{12,}", False),
    (r"\b((?:gh[pousr]|github_pat|glpat|xox[abprs]|hf|npm|pypi|dop_v1|AIza)[_-]?[A-Za-z0-9]{2})[A-Za-z0-9_-]{16,}", False),
    (r"\b((?:AKIA|ASIA)[A-Z0-9]{4})[A-Z0-9]{12}\b", False),
    (r"\b(eyJ[A-Za-z0-9_-]{6})[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+", False),
    (r"((?:authorization|x-api-key|api-key)\s*[:=]\s*(?:bearer |basic |token )?)[^\s'\"\\]{8,}", True),
    (r"(\bbearer )[A-Za-z0-9._~+/=-]{12,}", True),
    (r"(://[^\s/:@'\"]+:)[^\s/@'\"]{3,}(?=@)", False),
    (r"((?:password|passwd|secret|api_?key|access_?key|auth_?token|access_?token|private_?key)[\"']?\s*[=:]\s*[\"']?)(?![$<{(*])[^\s\"'\\,;&|]{8,}", True),
    (r"(//[\w.-]+(?::\d+)?/#)[A-Za-z0-9_-]{24,}", False),       # the address of this page
    (r"(--(?:password|token|secret|api-key)[= ][\"']?)(?![$<{(*-])[^\s\"']{6,}", True))]
_KEY_BLOCK = re.compile(r"(-----BEGIN [A-Z ]*PRIVATE KEY-----).*?(-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S)


def mask(text: str) -> str:
    """The text with what looks like a key or a password taken out."""
    text = _KEY_BLOCK.sub(r"\1 [masked] \2", text)
    for rx in _SECRETS:
        text = rx.sub(r"\1[masked]", text)
    return text


def clean(text: Any, most: int = MAX_DETAIL) -> str:
    """Safe to show: masked, cut to a length, and without escape sequences or hidden characters."""
    text = str(text or "")
    cut = text[:most]
    out = "\n".join(w.show(line.replace("\t", "    ")) for line in re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", mask(cut)).replace("\r\n", "\n").split("\n"))
    return out + (f"\n[{len(text) - most:,} more characters are not shown]" if len(text) > most else "")


def short(text: Any, most: int = MAX_TEXT) -> str:
    """One line for a list."""
    text = str(text or "")
    line = w.show(" ".join(mask(text[:most * 4]).split()))
    return line[:most] + ("…" if len(line) > most or len(text) > most * 4 else "")


# --- one step and one session -------------------------------------------------

class Event:
    __slots__ = ("n", "time", "kind", "tool", "text", "key", "at", "size", "answer_at", "answer_size", "ok", "sandbox", "unboxed",
                 "approved", "denied", "hosts", "blocked", "secs", "files", "cwd")

    def __init__(self, n: int, when: float, kind: str, tool: str, text: str, at: int, size: int, key: str = ""):
        self.n, self.time, self.kind, self.tool, self.text, self.at, self.size, self.key = n, when, kind, tool, text, at, size, key
        self.answer_at = self.answer_size = 0
        self.ok: bool | None = None             # None while it runs, or when the record does not say
        self.sandbox: bool | None = None        # None when the record does not say
        self.unboxed = False                    # the agent asked to run this one without its sandbox
        self.approved = self.denied = self.cwd = ""
        self.hosts: tuple[str, ...] = ()        # named in the command or address
        self.blocked: tuple[str, ...] = ()      # stopped by the sandbox
        self.secs: float | None = None
        self.files: tuple[str, ...] = ()

    def row(self) -> dict[str, Any]:
        return {k: v for k in ("n", "time", "kind", "tool", "text", "ok", "sandbox", "unboxed", "approved", "denied", "hosts", "blocked", "secs", "files")
                if (v := getattr(self, k)) not in (None, "", (), False) or k == "ok" and v is False or k == "sandbox" and v is False}


class Session:
    def __init__(self, agent: str, path: str):
        self.agent, self.path = agent, path
        self.id = hashlib.sha256(path.encode("utf-8", "surrogatepass")).hexdigest()[:16]
        self.name = os.path.basename(path)[:-6]
        self.parent: str | None = path.split("/subagents/")[0] + ".jsonl" if agent == "Claude Code" and "/subagents/" in path else None
        self.cwd = self.first_cwd = self.title = self.prompt = self.version = ""
        self.named = False
        self.models: dict[str, int] = {}
        self.modes: dict[str, int] = {}             # how the agent asks before it acts, by how often it was so
        self.policy: dict[str, Any] = {}            # Codex's own sandbox settings, the last ones
        self.policies: dict[str, int] = {}
        self.tokens = {"input": 0, "cached": 0, "output": 0}
        self.events: list[Event] = []
        self.dropped = 0
        self.first = self.last = 0.0
        self.offset = 0
        self.inode = 0
        self.done = False                           # read up to its end once
        self.flags: list[tuple[str, str, int]] = []     # rule, subject, step (agentsec/findings.py)
        self.memory: dict[str, Any] = {}            # what the rules remember between steps
        self._open: dict[str, Event] = {}
        self._usage: tuple[str, dict[str, int]] = ("", {})

    def add(self, when: float, kind: str, tool: str, text: str, at: int, size: int, key: str = "") -> Event:
        n = self.events[-1].n + 1 if self.events else self.dropped
        e = Event(n, when, kind, tool, text, at, size, key)
        self.events.append(e)
        if len(self.events) > MAX_EVENTS:
            cut = MAX_EVENTS // 10
            del self.events[:cut]
            self.dropped += cut
        if key:
            self._open[key] = e
            if len(self._open) > 2000:
                self._open.pop(next(iter(self._open)))
        return e

    def event(self, n: int) -> Event | None:
        i = n - (self.events[0].n if self.events else 0)
        return self.events[i] if 0 <= i < len(self.events) else None


# --- reading the two formats --------------------------------------------------

_KINDS = {"Bash": "command", "BashOutput": "command", "KillShell": "command", "Monitor": "command", "Write": "edit", "Edit": "edit", "MultiEdit": "edit", "NotebookEdit": "edit",
          "Read": "read", "Grep": "read", "Glob": "read", "WebFetch": "web", "WebSearch": "web", "web_fetch": "web", "web_search": "web",
          "Agent": "agent", "Task": "agent", "Workflow": "agent", "SendMessage": "agent"}
_WRAPPERS = {"sudo", "env", "time", "timeout", "nohup", "nice", "exec", "command", "stdbuf", "xargs", "setsid"}
_TWO_WORDS = {"git", "gh", "npm", "pnpm", "yarn", "bun", "uv", "pip", "pip3", "cargo", "go", "docker", "podman", "systemctl", "kubectl", "make", "brew", "apt", "tailscale"}


def program(command: str) -> str:
    """The program a command runs, such as "git push", for grouping. The first one that is not only preparation."""
    for part in re.split(r"&&|\|\||[;\n|]", command[:2000]):
        words = part.strip().lstrip("({ ").split()
        while words and (re.match(r"^\w+=", words[0]) or words[0] in _WRAPPERS or words[0].startswith("-") or re.match(r"^\d+[smh]?$", words[0])):
            words = words[1:]
        if not words or words[0] in ("cd", "export", "set", "source", ".", "do", "then", "if", "for", "while", "true", "pushd", "sleep", "umask", "echo", "printf") or words[0].startswith("#"):
            continue
        name = os.path.basename(words[0].strip("'\"`$(){}"))
        if not re.match(r"^[\w.+-]{1,40}$", name) or "=" in words[0]:
            continue
        if name in _TWO_WORDS:
            second = next((x for x in words[1:] if re.match(r"^[a-z][\w-]{1,20}$", x)), "")
            return f"{name} {second}".strip()
        return name
    return "shell"


def _hosts(command: str) -> tuple[str, ...]:
    return tuple(dict.fromkeys(h for h in x._hosts(command[:20_000]) if "." in h or ":" in h or h == "localhost"))[:12]


def _claude(s: Session, d: dict[str, Any], at: int, size: int, done: list[Event]) -> None:
    kind = d.get("type")
    if kind == "ai-title" and not s.named:
        s.title = short(d.get("aiTitle"), 120)
        return
    if kind in ("custom-title", "agent-name"):
        s.title, s.named = short(d.get("customTitle") or d.get("agentName"), 120) or s.title, True
        return
    if kind == "permission-mode":
        s.modes[str(d.get("permissionMode"))[:40]] = s.modes.get(str(d.get("permissionMode"))[:40], 0) + 1
        return
    when = x._when(d.get("timestamp"))
    if not when:
        return
    s.first, s.last = s.first or when, max(s.last, when)
    if isinstance(d.get("cwd"), str) and d["cwd"]:
        s.cwd = d["cwd"]
        s.first_cwd = s.first_cwd or s.cwd
    s.version = str(d.get("version") or s.version)[:40]
    message = d.get("message") if isinstance(d.get("message"), dict) else {}
    content = message.get("content")
    if kind == "assistant":
        model = message.get("model")
        if isinstance(model, str) and not model.startswith("<"):
            s.models[model] = s.models.get(model, 0) + 1
        u = message.get("usage")
        if isinstance(u, dict):         # the same figures are repeated for each part of one answer
            now = {"input": int(u.get("input_tokens") or 0) + int(u.get("cache_creation_input_tokens") or 0),
                   "cached": int(u.get("cache_read_input_tokens") or 0), "output": int(u.get("output_tokens") or 0)}
            before = s._usage[1] if s._usage[0] == str(message.get("id")) else {}
            for k, v in now.items():
                s.tokens[k] += v - before.get(k, 0)
            s._usage = (str(message.get("id")), now)
        for b in content if isinstance(content, list) else []:
            if not isinstance(b, dict):
                continue
            if b.get("type") == "text" and str(b.get("text") or "").strip():
                s.add(when, "said", s.agent, short(b["text"]), at, size)
            elif b.get("type") in ("tool_use", "server_tool_use"):
                name = str(b.get("name") or "")[:80]
                given = b.get("input") if isinstance(b.get("input"), dict) else {}
                what = _KINDS.get(name) or ("connector" if name.startswith("mcp__") else "other")
                if name == "Bash":
                    command = str(given.get("command") or "")
                    e = s.add(when, "command", program(command), short(command), at, size, str(b.get("id")))
                    e.hosts, e.unboxed = _hosts(x._without_heredocs(command)), bool(given.get("dangerouslyDisableSandbox"))
                else:
                    path = given.get("file_path") or given.get("notebook_path")
                    text = path or given.get("url") or given.get("query") or given.get("pattern") or given.get("description") or given.get("message") or json.dumps(given)[:1000]
                    e = s.add(when, what, name.removeprefix("mcp__").replace("__", ": "), short(text), at, size, str(b.get("id")))
                    if isinstance(path, str):
                        e.files = (path,)
                    if what == "web":
                        e.hosts = _hosts(str(given.get("url") or ""))
                e.cwd = s.cwd if s.cwd != s.first_cwd else ""
    elif kind == "user":
        answers = [b for b in content if isinstance(b, dict) and b.get("type") == "tool_result"] if isinstance(content, list) else []
        for b in answers:
            e = s._open.pop(str(b.get("tool_use_id")), None)
            if e is None:
                continue
            e.answer_at, e.answer_size, e.ok, e.secs = at, size, not b.get("is_error"), max(0.0, round(when - e.time, 1))
            if e.kind == "command" and isinstance(d.get("sandboxed"), bool):
                e.sandbox = d["sandboxed"]
            p = d.get("permissionDecision")
            if isinstance(p, dict):
                e.approved = _approved(p)
            if d.get("toolDenialKind") and d["toolDenialKind"] not in ("interrupted", "cancelled"):
                e.denied, e.ok = str(d["toolDenialKind"])[:40], False
            found = d.get("sandboxViolations")
            if isinstance(found, list):
                e.blocked = tuple(dict.fromkeys(short(v.get("host") or v.get("path") or v.get("kind"), 200) for v in found if isinstance(v, dict)))[:30]
            done.append(e)
        if not answers and not d.get("isMeta") and not d.get("isCompactSummary"):
            text = content if isinstance(content, str) else x._text(content)
            origin = d.get("origin") if isinstance(d.get("origin"), dict) else {}
            if text.strip():
                who = {"peer": "Another agent", "task-notification": "Notification"}.get(str(origin.get("kind")), "You" if not s.parent else "Instructions")
                s.add(when, "prompt", who, short(text), at, size)
                if who in ("You", "Instructions") and not text.lstrip().startswith("<"):
                    s.prompt = s.prompt or short(text, 160)


def _approved(p: dict[str, Any]) -> str:
    source, reason = str(p.get("source")), str(p.get("reasonType"))
    if p.get("decision") != "accept":
        return ""
    if source.startswith("user"):
        return "you"
    return {"classifier": "automatic check", "mode": "permission mode", "hook": "a hook", "rule": "a rule in the settings"}.get(reason, "settings")


def _policy(p: dict[str, Any]) -> dict[str, Any]:
    box = p.get("sandbox_policy")
    box = box if isinstance(box, dict) else {"type": box}
    name = str(box.get("type") or box.get("mode") or "")
    roots = box.get("writable_roots")
    return {"sandbox": name[:60], "network": box.get("network_access") if isinstance(box.get("network_access"), bool) else name == "danger-full-access" or None,
            "writable": [short(r, 300) for r in roots[:30]] if isinstance(roots, list) else [],
            "asks": str(p.get("approval_policy"))[:60] if isinstance(p.get("approval_policy"), str) else "granular"}


def _codex(s: Session, d: dict[str, Any], at: int, size: int, done: list[Event]) -> None:
    p = d.get("payload") if isinstance(d.get("payload"), dict) else {}
    when = x._when(d.get("timestamp"))
    if not when:
        return
    s.first, s.last = s.first or when, max(s.last, when)
    if d.get("type") == "session_meta":
        s.parent = str(p.get("parent_thread_id") or "") or s.parent
        if s.parent and p.get("agent_path"):        # the name its starter gave the job
            s.title = s.title or short(os.path.basename(str(p["agent_path"])), 80)
        s.cwd = s.first_cwd = str(p.get("cwd") or "")
        s.version = str(p.get("cli_version") or "")[:40]
        return
    if d.get("type") == "turn_context":
        s.cwd = str(p.get("cwd") or s.cwd)
        s.first_cwd = s.first_cwd or s.cwd
        s.policy = _policy(p)
        s.policies[s.policy["sandbox"]] = s.policies.get(s.policy["sandbox"], 0) + 1
        s.modes[s.policy["asks"]] = s.modes.get(s.policy["asks"], 0) + 1
        if isinstance(p.get("model"), str):
            s.models[p["model"][:60]] = s.models.get(p["model"][:60], 0) + 1
        return
    if p.get("type") == "message":
        # `codex exec` can keep its prompt here only. It names the session, and is not a step of its own.
        c = p.get("content")
        text = "\n".join(str(k.get("text") or "") for k in c if isinstance(k, dict)).strip() if isinstance(c, list) else ""
        if p.get("role") == "user" and not s.prompt and text and not text.startswith(("<", "# AGENTS.md")):
            s.prompt = short(text, 160)
        return
    if p.get("type") == "token_count":
        info = p.get("info") if isinstance(p.get("info"), dict) else {}
        u = info.get("total_token_usage")
        if isinstance(u, dict):
            cached = int(u.get("cached_input_tokens") or 0)
            s.tokens = {"input": max(0, int(u.get("input_tokens") or 0) - cached), "cached": cached, "output": int(u.get("output_tokens") or 0)}
        return
    item = p.get("item") if isinstance(p.get("item"), dict) else {}
    if p.get("type") != "item_completed":
        return
    kind = item.get("type")
    if kind == "CommandExecution":
        c = item.get("command")
        if isinstance(c, list):
            c = str(c[2]) if len(c) == 3 and str(c[1]).startswith("-") else shlex.join(map(str, c))
        c = str(c or "")
        t = item.get("duration") if isinstance(item.get("duration"), dict) else {}
        secs = float(t.get("secs") or 0) + float(t.get("nanos") or 0) / 1e9
        e = s.add(when - secs, "command", program(c), short(c), at, size)
        e.secs, e.hosts = round(secs, 1), _hosts(x._without_heredocs(c))
        e.ok = item.get("exit_code") == 0 if isinstance(item.get("exit_code"), int) else None
        if item.get("status") == "declined":
            e.ok, e.denied = False, "declined"
        box = s.policy.get("sandbox")
        e.sandbox = None if not box or box == "external-sandbox" else box != "danger-full-access"
        e.cwd = str(item.get("cwd") or "") if item.get("cwd") != s.first_cwd else ""
        done.append(e)
    elif kind == "FileChange":
        ch = item.get("changes")
        paths = [str(c.get("path") or "") for c in ch if isinstance(c, dict)] if isinstance(ch, list) else list(map(str, ch)) if isinstance(ch, dict) else []
        e = s.add(when, "edit", "apply_patch", short(", ".join(paths)), at, size)
        e.files, e.ok = tuple(paths[:50]), item.get("status") != "failed"
        done.append(e)
    elif kind == "McpToolCall":
        e = s.add(when, "connector", short(f"{item.get('server')}: {item.get('tool')}", 80), short(json.dumps(item.get("arguments"))[:1000]), at, size)
        e.ok = item.get("status") != "failed"
        done.append(e)
    elif kind in ("AgentMessage", "UserMessage"):
        c = item.get("content")
        text = item.get("text") or (c if isinstance(c, str) else x._text(c))
        if str(text or "").strip():
            who = s.agent if kind == "AgentMessage" else "Instructions" if s.parent else "You"
            s.add(when, "said" if kind == "AgentMessage" else "prompt", who, short(text), at, size)
            if kind == "UserMessage" and not str(text).lstrip().startswith("<"):
                s.prompt = s.prompt or short(text, 160)
    elif "search" in str(kind).lower():
        done.append(s.add(when, "web", "web search", short(item.get("query") or json.dumps(item)[:500]), at, size))


_READERS = {"Claude Code": _claude, "Codex": _codex}
_MARKS = {"Claude Code": (b'"type":"assistant"', b'"type":"user"', b'"type":"ai-title"', b'"type":"custom-title"', b'"type":"agent-name"', b'"type":"permission-mode"'),
          "Codex": (b'"item_completed"', b'"session_meta"', b'"turn_context"', b'"token_count"', b'"role":"user"')}
# Copies of what was sent to the model. They are most of the file, and nothing in them is new.
_SKIP = (b'{"type":"api-request', b'{"type":"data-flow', b'{"type":"file-history')


class Index:
    def __init__(self, environ: dict[str, str] | None = None, days: float = DAYS, rules: Any = None):
        self.environ, self.days = environ, days
        self.sessions: dict[str, Session] = {}      # by path
        self.ids: dict[str, Session] = {}
        self.lock = threading.RLock()
        self.rules = rules                          # called with each finished step
        self.version = 0
        self.total = self.read = 0                  # bytes of the first reading
        self.ready = False
        self.error = ""
        self.skipped = 0                            # records that could not be read
        self._stop = threading.Event()

    # -- keeping up ------------------------------------------------------------
    def look(self) -> None:
        """Read what is new. The first time that is a week of sessions, newest first."""
        oldest, found = time.time() - self.days * 86400, []
        for agent, path in x._session_files(dict(os.environ) if self.environ is None else self.environ):
            try:
                st = os.stat(path)
            except OSError:
                continue
            s = self.sessions.get(path)
            if st.st_mtime >= oldest and (s is None or st.st_size != s.offset or st.st_ino != s.inode):
                found.append((st.st_mtime, agent, path, st.st_size, st.st_ino))
        if not self.ready:
            self.total = sum(f[3] for f in found)
        for _, agent, path, size, inode in sorted(found, reverse=True):
            if self._stop.is_set():
                return
            s = self.sessions.get(path)
            if s is None or size < s.offset or inode != s.inode:
                s = Session(agent, path)
                s.inode = inode
                with self.lock:
                    self.sessions[path] = self.ids[s.id] = s
            try:
                self._follow(s)
            except OSError:
                continue
        with self.lock:
            for path in [p for p, s in self.sessions.items() if s.done and s.last and s.last < oldest]:
                self.ids.pop(self.sessions.pop(path).id, None)
        self.ready = True

    def _follow(self, s: Session) -> None:
        marks, reader, before = _MARKS[s.agent], _READERS[s.agent], s.offset
        with w.open_regular(s.path) as f:
            f.seek(s.offset)
            while not self._stop.is_set():
                line = f.readline(MAX_LINE)
                if not line.endswith(b"\n"):
                    if len(line) < MAX_LINE:
                        break           # half written: read it the next time
                    while line and not line.endswith(b"\n"):
                        s.offset += len(line)
                        line = f.readline(MAX_LINE)
                    s.offset += len(line)
                    self.skipped += 1
                    continue
                at, size = s.offset, len(line)
                if not line.startswith(_SKIP) and any(m in line for m in marks):
                    done: list[Event] = []
                    try:
                        d = json.loads(line)
                        with self.lock:
                            if isinstance(d, dict):
                                reader(s, d, at, size, done)
                            for e in done:
                                if self.rules:
                                    self.rules(s, e, d)
                    except (ValueError, TypeError, AttributeError, KeyError, IndexError, RecursionError, OverflowError):
                        self.skipped += 1
                s.offset = at + size
                if not self.ready:
                    self.read += size
        s.done = True
        if s.offset != before:
            self.version += 1

    def run(self) -> None:
        while not self._stop.is_set():
            try:
                self.look()
                self.error = ""
            except Exception as e:      # the page goes on with what there is, and says so
                self.error = f"{type(e).__name__}: {e}"
            self._stop.wait(EVERY)

    def start(self) -> None:
        threading.Thread(target=self.run, daemon=True, name="sessions").start()

    def stop(self) -> None:
        self._stop.set()

    # -- asking ----------------------------------------------------------------
    def parent(self, s: Session) -> Session | None:
        if not s.parent:
            return None
        return self.sessions.get(s.parent) or next((p for p in self.sessions.values() if p.agent == "Codex" and p.path.endswith(f"-{s.parent}.jsonl")), None)

    def detail(self, s: Session, e: Event) -> dict[str, Any]:
        """The whole step, read from the session file."""
        out: dict[str, Any] = {**e.row(), "session": s.id, "cwd": e.cwd or s.first_cwd, "input": "", "output": "", "why": ""}
        d = self._record(s, e.at, e.size)
        if s.agent == "Codex":
            item = d.get("payload", {}).get("item", {}) if d else {}
            c = item.get("command")
            if item.get("type") == "CommandExecution":
                c = str(c[2]) if isinstance(c, list) and len(c) == 3 else shlex.join(map(str, c)) if isinstance(c, list) else str(c or "")
                out.update(input=clean(c), output=clean(item.get("aggregated_output")), exit=item.get("exit_code"))
            elif item.get("type") == "FileChange":
                ch = item.get("changes")
                ch = {str(c.get("path")): c for c in ch if isinstance(c, dict)} if isinstance(ch, list) else ch if isinstance(ch, dict) else {}
                out["input"] = clean("\n\n".join(f"{p}\n" + str((c or {}).get("unified_diff") or (c or {}).get("diff") or (c or {}).get("content") or "") for p, c in ch.items()))
            elif item:
                c = item.get("content")
                out["input"] = clean(item.get("text") or (c if isinstance(c, str) else x._text(c)) or json.dumps(item.get("arguments") or item, indent=1))
                out["output"] = clean(json.dumps(item["result"], indent=1)) if item.get("result") else ""
            return out
        content = (d or {}).get("message", {}).get("content")
        if not e.key:
            texts = content if isinstance(content, str) else x._text(content)
            out["input"] = clean(texts)
            return out
        for b in content if isinstance(content, list) else []:
            if isinstance(b, dict) and str(b.get("id")) == e.key and isinstance(b.get("input"), dict):
                given = dict(b["input"])
                out["why"] = clean(given.pop("description", ""), 1000) if e.kind == "command" else ""
                if e.kind == "command" and "command" in given:
                    out["input"] = clean(given["command"])
                elif "old_string" in given and "new_string" in given:
                    out["input"] = clean("\n".join(["- " + line for line in str(given["old_string"]).split("\n")] + ["+ " + line for line in str(given["new_string"]).split("\n")]))
                else:
                    out["input"] = clean("\n\n".join(f"{k}: {v if isinstance(v, str) else json.dumps(v, indent=1)}" for k, v in given.items()))
        d = self._record(s, e.answer_at, e.answer_size) if e.answer_size else None
        for b in ((d or {}).get("message", {}).get("content") or []):
            if isinstance(b, dict) and str(b.get("tool_use_id")) == e.key:
                said = b.get("content")
                out["output"] = clean(said if isinstance(said, str) else x._text(said))
        return out

    @staticmethod
    def _record(s: Session, at: int, size: int) -> dict[str, Any] | None:
        try:
            with w.open_regular(s.path) as f:
                f.seek(at)
                d = json.loads(f.read(size))
            return d if isinstance(d, dict) else None
        except (OSError, ValueError, RecursionError):
            return None

    def events(self) -> Iterator[tuple[Session, Event]]:
        for s in list(self.sessions.values()):
            for e in list(s.events):
                yield s, e
