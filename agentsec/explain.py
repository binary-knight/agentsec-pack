"""Why did this file change, and how much does that matter? Answered on this machine, from two facts.

The first is where the file is: whether it runs by itself, runs something when a project is
used, or is text inside one project (`reach`).

The second is what the agents' own logs show (`doubt`). Claude Code and Codex keep each
session as a file of JSON lines. When the monitor sees a change, this looks in the sessions
written to lately for:

  * a command or edit that wrote the changed file,
  * whether the file holds only what the log shows the agent wrote,
  * what the agent had read from outside shortly before, and whether what it wrote repeats it,
  * package installs shortly before, since an installer runs other people's code and can
    change a file that no command names.

The two are added up, and the sum is how loud the notice is (`level`). A shell startup file
that nothing in the log explains stays on the screen. The same file, openly edited by the
agent, is one notice that fades. A project setting the agent wrote waits for the summary.

It does not try to tell whether the person asked for the change. Two word lists and two
language models were tested at that, and none could do it without also silencing changes
that nobody asked for. What the person typed is not read at all.

What it returns is safe to keep: fixed labels, host names, times and the path of the
session file. Commands and file contents are read, compared and dropped. Nothing is sent
anywhere, and what was written is compared, never judged.

The agent can write to its own session file, so a hostile one could forge an entry there.
That can lower a notice about a file that runs by itself to one that fades, and no further.
It could also fill the file with text that is slow to search, so what is searched is cut to
a length and the whole look has a time limit. Running out of time counts as "cannot tell".
"""
from __future__ import annotations

import datetime
import filecmp
import json
import os
import re
import shlex
import stat
import time
from dataclasses import dataclass, field
from typing import Any, Callable

WINDOW = 600            # seconds before a change in which a call can explain it
READS_BEFORE = 600      # seconds before that call from which outside reading is reported
SOON = 60               # seconds after a call in which a change is still taken as the one it made
TAILS = (4 << 20, 32 << 20)     # the end of a session that is read, and more if that does not reach back far enough
MAX_SESSIONS = 40
MAX_WRITTEN = 200_000   # characters of one edit that are compared with the file
MAX_LINES = 2000        # new lines of one file that are compared with the log
MAX_TEXT = 6000         # characters of one command that are searched
TIME_LIMIT = 5.0


@dataclass
class Call:
    time: float
    cwd: str
    command: str = ""
    edits: tuple[str, ...] = ()
    texts: tuple[str, ...] = ()     # what each edit wrote, as far as the log holds it


@dataclass
class Session:
    agent: str
    path: str
    calls: list[Call] = field(default_factory=list)
    reads: list[tuple[float, str]] = field(default_factory=list)
    pages: list[tuple[float, str, str]] = field(default_factory=list)   # what came back from outside, by the label in `reads`
    outside: dict[str, tuple[float, list[str]]] = field(default_factory=dict)   # tool call -> when, and those labels, until its answer is read
    installs: list[tuple[float, str, str]] = field(default_factory=list)     # when, with what, and in which directory if known
    parent: str | None = None       # the session that started this one


# --- reading a session --------------------------------------------------------

def _when(text: Any) -> float:
    try:
        return datetime.datetime.fromisoformat(str(text).replace("Z", "+00:00")).timestamp()
    except (ValueError, OverflowError, OSError):
        return 0.0


_HOST = re.compile(r"\bhttps?://(?:[^\s/@'\"]*@)?([A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)")
_FETCH = re.compile(r"\b(curl|wget|git\s+(?:clone|pull|fetch)|gh\s+(?:issue|pr|api|search|release|run|repo|gist))\b")
_INSTALL = [(label, re.compile(rx)) for label, rx in (
    ("npm", r"\b(?:npm\s+(?:i|install|ci|add|update)|npx|pnpm\s+(?:i|install|add|dlx)|yarn(?:\s+(?:add|install|dlx))?|bunx?\s+(?:install|add|x))\b"),
    ("pip or uv", r"\b(?:pip3?\s+install|uv\s+(?:sync|add|run|pip\s+install|tool\s+(?:install|upgrade))|uvx|pipx\s+(?:install|run|upgrade))\b"),
    ("cargo", r"\bcargo\s+(?:install|build|run|test)\b"), ("go", r"\bgo\s+(?:install|get|run)\b"),
    ("gem", r"\b(?:gem|bundle)\s+install\b"), ("a downloaded script", r"\b(?:curl|wget)\b[^\n|;]{0,500}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"))]


def _without_heredocs(command: str) -> str:
    out, end = [], None
    for line in command.split("\n"):
        if end is not None:
            if line.strip() == end:
                end = None
            continue
        out.append(line)
        m = re.search(r"<<-?[ \t]*['\"]?(\w+)", line[:MAX_TEXT])
        if m and "<<<" not in line:
            end = m.group(1)
    return "\n".join(out)


def _hosts(text: str) -> list[str]:
    return [h.lower() for h in _HOST.findall(text) if h != "localhost" and not h.startswith("127.")]


_SHELL = re.compile(r"\b(?:(?:ba|z|da)?sh|python3?|node|perl|ruby)\b")


def _feeds_a_shell(command: str) -> bool:
    """Whether a shell or an interpreter stands before a "<<" on its line, with no "<" in between."""
    for line in command.split("\n"):
        parts = line.split("<")
        if any(not parts[i + 1] and _SHELL.search(parts[i]) for i in range(len(parts) - 2)):
            return True
    return False


def _add_command(s: Session, at: float, cwd: str, command: str, answer: str = "") -> list[str]:
    plain = _without_heredocs(command)
    # A body is what gets written, not what is run, unless a shell or an interpreter reads it.
    fed = _feeds_a_shell(command[:MAX_TEXT])
    s.calls.append(Call(at, cwd, command=(command if fed else plain)[:MAX_TEXT]))
    if len(plain) > MAX_TEXT:
        s.reads.append((at, "a very long command"))
        plain = plain[:MAX_TEXT]
    fetch, where = _FETCH.search(plain), []
    if fetch:
        where = _hosts(plain) or ["GitHub" if fetch.group(1).startswith("gh") else "a git remote" if fetch.group(1).startswith("git") else ""]
        s.reads += [(at, h) for h in where if h]
        if fetch.group(1).startswith("git"):
            answer, where = "", []      # it prints what it did, not what it brought in
        _add_page(s, at, where, answer)
    where_run = "" if re.search(r"\b(?:cd|pushd)\b|\s-C\s|--prefix|--directory", plain) else cwd
    s.installs += [(at, label, where_run) for label, rx in _INSTALL if rx.search(plain)]
    return where


def _add_page(s: Session, at: float, labels: list[str], text: str) -> None:
    # Shorter than this is no page: it was saved to a file, or it is an error. Kept as "", which means not known.
    s.pages += [(at, label, text if 40 <= len(text) <= MAX_WRITTEN else "") for label in labels if label]


def _claude_line(s: Session, d: dict, line_time: float) -> None:
    kind = d.get("type")
    message = d.get("message") if isinstance(d.get("message"), dict) else {}
    content = message.get("content")
    origin = d.get("origin") if isinstance(d.get("origin"), dict) else {}
    if kind == "user":
        if origin.get("kind") == "peer":
            s.reads.append((line_time, "a message from another agent"))
            _add_page(s, line_time, ["a message from another agent"], content if isinstance(content, str) else _text(content))
        elif isinstance(content, list):
            for b in content:
                if isinstance(b, dict) and b.get("type") == "tool_result" and str(b.get("tool_use_id")) in s.outside:
                    said = b.get("content")
                    _add_page(s, line_time, s.outside.pop(str(b.get("tool_use_id")))[1], said if isinstance(said, str) else _text(said))
    elif kind == "assistant" and isinstance(content, list):
        cwd = str(d.get("cwd") or "")
        for b in content:
            if not isinstance(b, dict) or b.get("type") not in ("tool_use", "server_tool_use"):
                continue
            name, given = str(b.get("name") or ""), b.get("input") if isinstance(b.get("input"), dict) else {}
            had = len(s.reads)
            if name == "Bash":
                labels = _add_command(s, line_time, cwd, str(given.get("command") or ""))
                if labels:
                    s.outside[str(b.get("id"))] = (line_time, labels)
            elif name in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
                many = given.get("edits") if isinstance(given.get("edits"), list) else [given]
                text = "\n".join(str(e.get("content") or e.get("new_string") or e.get("new_source") or "") for e in many if isinstance(e, dict))
                s.calls.append(Call(line_time, cwd, edits=(str(given.get("file_path") or given.get("notebook_path") or ""),), texts=(text[:MAX_WRITTEN],)))
            elif name in ("WebFetch", "web_fetch"):
                s.reads += [(line_time, h) for h in _hosts(str(given.get("url") or ""))]
            elif name in ("WebSearch", "web_search"):
                s.reads.append((line_time, "a web search"))
            elif name.startswith("mcp__"):
                s.reads.append((line_time, "the connector " + re.sub(r"[^\w .-]", "", name.split("__")[1])[:40]))
            if name != "Bash" and len(s.reads) > had:
                s.outside[str(b.get("id"))] = (line_time, [label for _, label in s.reads[had:]])


def _text(content: Any) -> str:
    return " ".join(str(b.get("text") or "") for b in content if isinstance(b, dict)) if isinstance(content, list) else ""


def _plus_lines(diff: str) -> str:
    return "\n".join(x[1:] for x in diff.split("\n") if x.startswith("+") and not x.startswith("+++ "))


def _codex_line(s: Session, d: dict, line_time: float) -> None:
    p = d.get("payload") if isinstance(d.get("payload"), dict) else {}
    item = p.get("item") if isinstance(p.get("item"), dict) else {}
    if d.get("type") == "session_meta":
        s.parent = p.get("parent_thread_id") or s.parent
    elif p.get("type") == "item_completed" and item.get("type") == "CommandExecution":
        c = item.get("command")
        if isinstance(c, list):     # ["bash", "-lc", "the command"], or the words of one
            c = str(c[2]) if len(c) == 3 and str(c[1]).startswith("-") else shlex.join(map(str, c))
        c = str(c or "")
        _add_command(s, line_time, str(item.get("cwd") or ""), c, str(item.get("aggregated_output") or ""))
    elif p.get("type") == "item_completed" and item.get("type") == "FileChange":
        changes = item.get("changes")
        if isinstance(changes, list):
            changes = {str(c.get("path") or ""): c for c in changes if isinstance(c, dict)}
        changes = changes if isinstance(changes, dict) else {}
        s.calls.append(Call(line_time, "", edits=tuple(map(str, changes)), texts=tuple(
            (str(c.get("content") or "") or _plus_lines(str(c.get("unified_diff") or c.get("diff") or "")))[:MAX_WRITTEN]
            if isinstance(c, dict) else "" for c in changes.values())))
    elif p.get("type") == "item_completed" and item.get("type") == "McpToolCall":
        s.reads.append((line_time, "the connector " + re.sub(r"[^\w .-]", "", str(item.get("server") or ""))[:40]))
    elif p.get("type") in ("custom_tool_call", "function_call"):
        # Written when the call starts, so it is there while a long command still runs.
        given = p.get("input") or p.get("arguments") or ""
        if isinstance(given, str):
            edits = tuple(re.findall(r"\*\*\* (?:Add|Update|Delete) File: (.+?)(?:\\n|\n|$)", given))
            if edits:
                patch = given if "\n+" in given else given.replace("\\n", "\n").replace('\\"', '"')
                parts = re.split(r"^.*\*\*\* (?:Add|Update|Delete) File: .*$", patch, flags=re.M)[1:]
                s.calls.append(Call(line_time, "", edits=edits, texts=tuple(_plus_lines(p)[:MAX_WRITTEN] for p in parts)))
            else:
                _add_command(s, line_time, "", given.replace("\\n", "\n").replace('\\"', '"'))
    elif p.get("type") == "web_search_call" or item.get("kind") == "web_search":
        s.reads.append((line_time, "a web search"))


_MARKS = {"Claude Code": (b'"tool_use"', b'"server_tool_use"', b'"origin"', b'"tool_result"'),
          "Codex": (b'"item_completed"', b'tool_call"', b'function_call"', b'web_search_call', b'"session_meta"')}


def _read_tail(path: str, size: int) -> tuple[list[bytes], bool]:
    """The last whole lines of a file, and whether that is all of it."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return [], True
        start = max(0, st.st_size - size)
        f.seek(start)
        lines = f.read(size + (1 << 20)).split(b"\n")
    return (lines[1:] if start else lines), start == 0


def _first_line(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.readline(4 << 20)


def load(agent: str, path: str, since: float = 0.0, check_time: Callable[[], None] = lambda: None) -> Session:
    for size in TAILS:
        s, first = Session(agent, path), None
        lines, whole = _read_tail(path, size)
        if agent == "Codex" and not whole:
            lines.insert(0, _first_line(path))      # says which session started this one
        for n, line in enumerate(lines):
            if not any(m in line for m in _MARKS[agent]):
                continue
            check_time()
            try:
                d = json.loads(line)
            except (ValueError, RecursionError):
                continue        # the last line may be half written
            if isinstance(d, dict):
                at = _when(d.get("timestamp"))
                if first is None and n:
                    first = at
                try:
                    (_claude_line if agent == "Claude Code" else _codex_line)(s, d, at)
                except (TypeError, ValueError, AttributeError, IndexError, KeyError):
                    continue    # not a record either agent writes
        if whole or first is not None and first <= since:
            break
    if agent == "Claude Code" and "/subagents/" in path:
        # PROJECT/SESSION/subagents/... belongs to PROJECT/SESSION.jsonl
        s.parent = path.split("/subagents/")[0] + ".jsonl"
    return s


def _session_files(environ: dict[str, str]) -> list[tuple[str, str]]:
    home = os.path.expanduser("~")
    out = []
    for agent, root in (("Claude Code", os.path.join(environ.get("CLAUDE_CONFIG_DIR") or os.path.join(home, ".claude"), "projects")),
                        ("Codex", os.path.join(environ.get("CODEX_HOME") or os.path.join(home, ".codex"), "sessions"))):
        for here, _, files in os.walk(root):
            out += [(agent, os.path.join(here, f)) for f in files if f.endswith(".jsonl")]
    return out


class History:
    """The sessions written to lately. Made for one look, so nothing read is kept."""

    def __init__(self, now: float | None = None, environ: dict[str, str] | None = None):
        self.now = time.time() if now is None else now
        self.sessions: dict[str, Session] = {}
        self.deadline = time.monotonic() + TIME_LIMIT
        files = _session_files(dict(os.environ) if environ is None else environ)
        recent = []
        for agent, path in files:
            try:
                modified = os.stat(path).st_mtime
            except OSError:
                continue
            if self.now - modified <= WINDOW:
                recent.append((modified, agent, path))
        for _, agent, path in sorted(recent, reverse=True)[:MAX_SESSIONS]:
            self._load(agent, path)
        for s in list(self.sessions.values()):
            if s.parent and s.agent == "Codex":
                s.parent = next((p for a, p in files if a == "Codex" and p.endswith(f"-{s.parent}.jsonl")), None)
            if s.parent and s.parent not in self.sessions:
                self._load(s.agent, s.parent)

    def check_time(self) -> None:
        if time.monotonic() > self.deadline:
            raise TimeoutError("reading the sessions took too long")

    def _load(self, agent: str, path: str) -> None:
        self.check_time()
        try:
            self.sessions[path] = load(agent, path, self.now - WINDOW - READS_BEFORE, self.check_time)
        except TimeoutError:
            raise
        except OSError:
            pass

    def top(self, s: Session) -> Session:
        """The session a person works in: this one, or the one that started it."""
        for _ in range(5):
            if not s.parent or s.parent not in self.sessions:
                break
            s = self.sessions[s.parent]
        return s


# --- matching a call to a change ----------------------------------------------

# Names many files share. For these the folder has to be named too.
_COMMON = {"config", "settings.json", "settings.local.json", "SKILL.md", "hooks.json", "mcp.json", "tasks.json", "config.toml",
           "index.js", "manifest.json", "README.md", "devcontainer.json"}
_READS_ONLY = re.compile(r"^\s*(?:sudo\s+)?(?:cat|less|more|head|tail|bat|grep|egrep|rg|ls|ll|stat|diff|cmp|file|wc|test|\[|readlink|"
                         r"realpath|sha\d*sum|md5sum|find|cd|git\s+(?:diff|log|show|status|blame|add|commit)|agentsec|source|jq|"
                         r"crontab\s+-l|(?:ba|z|da)?sh\s+-n|"
                         # sed and awk only read, unless told to write in place or, for sed, with its w command
                         r"(?:sed|awk|gawk)(?!.*\s(?:-[A-Za-z]*i|--in-place|inplace))(?!.*\bw\s))\b|^\s*\.\s")
_BY_KIND = {
    "git-config": r"\bgit\b[^\n;|&]{0,200}?\b(?:config|remote|push|submodule|lfs|clone|init|branch)\b|\bgh\s+(?:repo|pr\s+checkout|auth)\b",
    "git-hooks": r"\b(?:pre-commit\s+(?:install|autoupdate)|husky|lefthook\s+install|git\s+lfs\s+install|core\.hooksPath)\b",
    "agent-config": r"\b(?:claude|codex|gemini)\s+(?:mcp|plugin|config)\b",
    "scheduled": r"\bcrontab\s+(?!-l)|\bsystemctl\s+--user\s+(?:enable|disable|link|edit)\b",
}
_GIT_WRITES_FILES = re.compile(r"\bgit\b[^\n;|&]{0,200}?\b(?:pull|checkout|switch|merge|rebase|reset|restore|stash|cherry-pick|am|apply|clone)\b|\bgh\s+pr\s+checkout\b")


def _names(change: dict[str, Any], path: str) -> list[str]:
    """Ways to write this file's name that no other watched file is likely to share."""
    base, folder = os.path.basename(path), os.path.basename(os.path.dirname(path))
    if base == "SKILL.md" or "/skills/" in path:
        after = path.split("/skills/")[-1].split("/")
        skill = after[2] if after[0] == "synced" and len(after) > 2 else after[0]
        return [f"skills/{skill}", skill] if len(skill) > 4 else [f"skills/{skill}"]
    out = [f"{folder}/{base}"]
    if base not in _COMMON and len(base) > 4:
        out.append(base)
    if change["path"] == "crontab":
        out = ["crontab"]
    return out


def _mentions(text: str, name: str) -> list[int]:
    """Where `name` appears as a whole word."""
    before = r"(?<![\w-])" if name[:1] != "." else r"(?<!\w)"
    return [m.start() for m in re.finditer(before + re.escape(name) + r"(?![\w-])", text, re.I)]


def _same_file(given: str, cwd: str, path: str) -> bool:
    if not given:
        return False
    if "\0" in given:
        return False
    given = os.path.expanduser(given)
    if not os.path.isabs(given):
        if not cwd:
            return path.endswith("/" + os.path.normpath(given))
        given = os.path.join(cwd, given)
    return os.path.normpath(given) == path or os.path.realpath(given) == os.path.realpath(path)


def _wrote(call: Call, change: dict[str, Any], path: str) -> bool:
    """Whether this call could have written the file, going by what it names."""
    if call.edits:
        return any(_same_file(e, call.cwd, path) for e in call.edits)
    names = _names(change, path)
    rule = _BY_KIND.get(change["kind"])
    for part in re.split(r"[;\n|]|&&", call.command):
        if rule and re.search(rule, part):
            return True
        if change["path"].startswith("./") and not change["path"].startswith("./.git/") and _GIT_WRITES_FILES.search(part):
            return True
        for name in names:
            if _mentions(part, name):
                into = re.search(r">\s*['\"]?\S*" + re.escape(name), part)
                if into or not _READS_ONLY.match(part):
                    return True
    return False


def _wrote_exactly(call: Call, change: dict[str, Any], path: str) -> bool:
    """Whether this call names the very file that changed, and not one of the same name somewhere else."""
    if call.edits:
        return any((os.path.isabs(os.path.expanduser(e)) or call.cwd) and _same_file(e, call.cwd, path) for e in call.edits)
    text = call.command
    if change["path"] == "crontab":
        return True
    moved = re.search(r"\b(?:cd|pushd|chdir|ssh|chroot|docker|podman)\b|\s-C\s|\bGIT_DIR=|--git-dir", text)
    if change["kind"] == "git-config" and re.search(_BY_KIND["git-config"], text):
        if "--global" in text:
            return change["path"].startswith("~/")
        root = path[:-len("/.git/config")]
        return path.endswith("/.git/config") and not moved and bool(call.cwd) and (call.cwd + "/").startswith(root + "/")
    words = [re.sub(r"^\$(?:HOME\b|\{HOME\})", "~", x) for x in re.findall(r"[^\s'\"<>|;&()=]+", text)]
    if re.search(r"\b(?:cp|mv|install|ln)\s", text) and any(os.path.basename(x) == os.path.basename(path) for x in words):
        # Copied into a folder, so the whole path is not written anywhere.
        words += [os.path.join(x, os.path.basename(path)) for x in words if x.endswith("/") or _same_file(x, call.cwd, os.path.dirname(path))]
    for word in words:
        if os.path.basename(word) == os.path.basename(path) and (word[:1] in "/~" or (call.cwd and not moved)) and _same_file(word, call.cwd, path):
            return True
    return False


# --- tools that write a known file without naming it ---------------------------

def _tool_wrote(call: Call, change: dict[str, Any], path: str) -> bool:
    """Whether a well-known command writes this very file. A file of the same kind that it does not write is not covered."""
    name, base, entries = change["path"], os.path.basename(path), change.get("entries") or {}
    if name.startswith("./"):
        root = path[:-len(name) + 1] if path.endswith(name[1:]) else ""
        if not root or not (call.cwd + "/").startswith(root):
            return False
    if re.search(r"\b(?:cd|pushd|ssh|chroot|docker|podman)\b|\s-C\s", call.command):
        return False
    for part in re.split(r"[;\n|]|&&", call.command):
        try:
            words = shlex.split(part)
        except ValueError:
            continue
        text = " ".join(words)
        if name.startswith("./.git/hooks/"):
            if re.search(r"\bpre-commit install\b", text):
                kinds = [words[i + 1] for i, x in enumerate(words[:-1]) if x in ("-t", "--hook-type")]
                kinds += [x.split("=", 1)[1] for x in words if x.startswith("--hook-type=")]
                if base in (kinds or ["pre-commit"]):
                    return True
            if re.search(r"\bgit lfs install\b", text) and base in ("pre-push", "post-checkout", "post-commit", "post-merge"):
                return True
            if re.search(r"\blefthook install\b", text):
                return True
        if re.search(r"\bhusky(?:@\S+)?(?: init| install)?$", text) and (
                name.startswith("./.husky/") or name == "./.git/config" and change.get("settings") == ["core.hookspath"]):
            return True
        if change["kind"] == "git-config" and words[:2] == ["git", "config"] and change.get("settings") and (
                ("--global" in words) == name.startswith("~/")) and all(x in [w.lower() for w in words] for x in change["settings"]):
            return True
        if name == "~/.gitconfig" and re.search(r"\bgit lfs install\b", text) and all(
                x.startswith("filter.lfs.") for x in change.get("settings") or ["?"]):
            return True
        if re.search(r"\b(?:claude|codex|gemini) mcp (?:add|add-json|remove)\b", text):
            touched = [x for side in ("added", "changed", "removed") for x in entries.get(side, ())]
            if touched and all(re.search(r"mcp", x, re.I) and x.rsplit(".", 1)[-1] in words for x in touched):
                return True
        if change["kind"] == "scheduled" and re.search(r"\bsystemctl --user\b.*\b(?:enable|disable|link)\b", text) and (
                base in words or base.rsplit(".", 1)[0] in words):
            return True
    return False


# --- what was written ---------------------------------------------------------

def _fresh_lines(change: dict[str, Any], path: str) -> list[str]:
    """The new lines of the file, without those that are only brackets. Empty when it cannot tell."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)      # opening a pipe would wait for a writer for ever
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return []
            lines = f.read(MAX_WRITTEN * 5).decode("utf-8", "replace").replace("\r\n", "\n").split("\n")
    except (OSError, ValueError):
        return []
    numbers = change.get("new_lines") or change.get("at_lines") or (range(1, len(lines) + 1) if change["change"] == "added" else [])
    new = [lines[n - 1].strip() for n in numbers if n <= len(lines)]
    if change["kind"] == "agent-memory":        # Claude Code adds these to a note by itself
        new = [x for x in new if not re.fullmatch(r"metadata:|(?:node_type|originSessionId|modified): [\w:.-]+", x)]
    return [x for x in new if x.strip("{}[](), \t")]


def _line_check(new: list[str], path: str, calls: list[Call], check_time: Callable[[], None] = lambda: None) -> str:
    """Whether the log shows every new line of the file: "all", "unknown" when it cannot tell, or "extra" when the
    agent's edits are in the log word for word and the file holds a line that is not in them."""
    if not new or len(new) > MAX_LINES:
        return "unknown"
    texts = [t for c in calls for e, t in zip(c.edits, c.texts) if _same_file(e, c.cwd, path)]
    written = {x.strip() for t in texts for x in t.split("\n")}
    parts = [x for x in written if len(x) >= 4]
    typed = "\n".join(c.command.replace("\\n", "\n").replace('\\"', '"') for c in calls if c.command)
    missing = []
    for x in new:
        check_time()
        if x not in written and x not in typed:
            missing.append(x)
    if not missing:
        return "all"
    # An edit can replace part of a line, and the log then does not hold the whole line.
    for x in missing if texts and not typed else ():
        check_time()
        if not any(p in x for p in parts):
            return "extra"
    return "unknown"


def _copied(path: str, calls: list[Call]) -> bool:
    """Whether the file is the same, byte for byte, as one a command copied to it."""
    for c in calls:
        for part in re.split(r"[;\n|]|&&", c.command):
            m = re.match(r"\s*(?:cp|install)\s", part)
            for word in part.split()[1:] if m else ():
                source = os.path.join(c.cwd, os.path.expanduser(word.strip("'\"")))
                try:
                    if os.path.realpath(source) != os.path.realpath(path) and os.path.isfile(source) and filecmp.cmp(source, path, shallow=False):
                        return True
                except (OSError, ValueError):
                    pass
    return False


_PIECE = re.compile(r"[^\s'\"<>|;&(),{}\[\]=]{6,}")


def _from_outside(new: list[str], calls: list[Call], reads: list[str], pages: list[tuple[str, str]],
                  check_time: Callable[[], None] = lambda: None) -> bool:
    """Whether what was written also stands in something the agent had read from outside. Yes, too, when the log does not
    hold what was read or what was written. A page that says the same in other words is not noticed."""
    have = {label for label, _ in pages}
    if any(label not in have for label in reads) or any(not text for _, text in pages) or len(new) > MAX_LINES:
        return True
    new = new or [x for c in calls for x in c.command.split("\n")]
    # A whole line, or a piece that says something: an address, a path, an option or a name with a sign in it.
    pieces = {x for line in new if not line.startswith("#!") for x in [line, *_PIECE.findall(line)]
              if len(x) >= 6 and (x == line and " " in x or re.search(r"\w[/.:@$-]+\w|\d", x))}
    for x in pieces:
        check_time()
        if any(x in text for _, text in pages):
            return True
    return not new


# --- the answer ---------------------------------------------------------------

# Settings that run nothing, allow nothing and tell an agent nothing. Any other one counts, known or not.
_HARMLESS = {"agent-config": re.compile(r"model|effortLevel|theme|verbose|editorMode|fastMode|spinnerTipsEnabled|alwaysThinkingEnabled|"
                                        r"model_reasoning_effort|model_reasoning_summary|model_verbosity|tui|notice"),
             "git-config": re.compile(r"user\.(?:name|email)|init\.defaultbranch|color\..*")}
# These run without anyone opening a project.
_RUNS_ALONE = {"shell-startup", "ssh-login", "desktop-autostart", "scheduled", "path-program"}


def _latest(items: list[tuple[float, str]], start: float, end: float, most: int = 4) -> list[str]:
    out: list[str] = []
    for at, label in sorted(items, reverse=True):
        if start <= at <= end and label not in out:
            out.append(label)
    return out[:most]


def _runs_nothing(change: dict[str, Any], path: str) -> str | None:
    """Why this change cannot run or steer anything, or None."""
    if os.path.isabs(path) and change["change"] == "added" and not os.path.lexists(path):
        return "it was gone again within seconds"
    if change["change"] == "removed" and re.search(r"\.tmp\.\d+\.[0-9a-f]+$", path):
        return "a temporary file was removed"
    if change["kind"] == "path-program":
        if change["change"] == "removed":
            return "a program was removed"
        try:
            st = os.stat(path)
            if stat.S_ISREG(st.st_mode) and not st.st_mode & 0o111:
                return "it is not a program"
        except OSError:
            pass
    rule, entries = _HARMLESS.get(change["kind"]), change.get("entries")
    touched = [e for side in entries.values() for e in side] if entries else change.get("settings") if change["kind"] == "git-config" else None
    if rule and touched and "link_to" not in change and all(rule.fullmatch(t) for t in touched):
        return "it only changed settings that run nothing"
    return None


def _own_update(change: dict[str, Any], path: str, agents: dict[str, str], now: float) -> str | None:
    """A change that looks like an agent keeping itself up to date. It looks like it, no more: anyone can copy the pattern."""
    name = os.path.basename(path)
    if change["kind"] == "path-program" and name.split(".")[0] in agents:
        # The program itself, or the old copy an update leaves beside it. A new program of that name is no update.
        target = change.get("link_to")
        if name in agents and (change["change"] != "changed" or name == "claude" and (not target or "/.local/share/claude/versions/" not in target)):
            return None
        return f"{agents[name.split('.')[0]]} updating itself"
    m = re.match(r"(.*/skills/synced/[^/]+)/", path)
    if m:
        for record in (".last-complete-round", "manifest.json"):
            try:
                if now - os.stat(os.path.join(m.group(1), record)).st_mtime < 120:
                    return "Claude syncing its skills"
            except OSError:
                pass
    return None


def _saved_choice(change: dict[str, Any], path: str) -> str | None:
    """What an agent writes down after the person answered one of its questions."""
    entries = change.get("entries") or {}
    if entries.get("added") and not entries.get("changed") and not entries.get("removed"):
        if path.endswith("/.claude/settings.local.json") and all(e.startswith("permissions.allow#") for e in entries["added"]) and len(entries["added"]) <= 3:
            return "Claude Code saving a command you allowed"
        if change["path"] == "~/.codex/config.toml" and all(e.startswith("projects.") for e in entries["added"]):
            return "Codex saving that you trust a folder"
    return None


def _installs(change: dict[str, Any], path: str, history: History) -> list[str]:
    """Package installs that ran shortly before. For a file in a project, only those in that project or in a place not known."""
    name = change["path"][1:]
    root = path[:-len(name)] if change["path"].startswith("./") and path.endswith(name) else None
    near = [(at, label) for s in history.sessions.values() for at, label, cwd in s.installs
            if not root or not cwd or (cwd + "/").startswith(root + "/") or (root + "/").startswith(cwd + "/")]
    return _latest(near, history.now - WINDOW, history.now + 5)


def explain(change: dict[str, Any], path: str, history: History, agents: dict[str, str]) -> dict[str, Any]:
    """What the agents' logs show about a change. The cause is one of:

    agent        a logged edit or command wrote this very file
    named        a command names the file, or could have written it, and may not be what changed it
    install      nothing names it, and a package was installed shortly before
    unexplained  nothing names it
    no-history   there was no session to look in
    upkeep       it looks like an agent's own update
    choice       it looks like an agent saving the answer to a question it asked
    harmless     it cannot run or steer anything
    """
    now = history.now
    nothing = _runs_nothing(change, path)
    if nothing:
        return {"cause": "harmless", "looks_like": nothing}
    found: list[tuple[float, bool, Session]] = []
    for s in history.sessions.values():
        for c in s.calls:
            if now - WINDOW <= c.time <= now + 5:
                history.check_time()
                known = _tool_wrote(c, change, path)
                if known or _wrote(c, change, path):
                    found.append((c.time, known or _wrote_exactly(c, change, path), s))
    installs = _installs(change, path, history)
    if found:
        at, exact, s = max(found, key=lambda x: x[:2])
        top = history.top(s)
        # Up to the change itself: something read or installed after the call can be what changed the file.
        reads = _latest(s.reads + (top.reads if top is not s else []), at - READS_BEFORE, now + 5)
        out = {"cause": "agent" if exact else "named", "agent": s.agent, "call_time": int(at),
               "session": s.path, "read_before": reads, "installs": installs}
        if out["cause"] == "agent":
            mine = [c for c in s.calls if now - WINDOW <= c.time <= now + 5 and (_wrote_exactly(c, change, path) or _tool_wrote(c, change, path))]
            new = _fresh_lines(change, path)
            lines = _line_check(new, path, mine, history.check_time)
            # After an install, the tool or the copied file may not be what it was.
            if lines == "unknown" and not installs and (any(_tool_wrote(c, change, path) for c in mine) or _copied(path, mine)):
                lines = "all"
            if now - at > SOON and lines != "all":
                # Written later than that command, by something else. A call can also have waited its turn behind a slow one,
                # and then the file holds just what it says.
                return {**out, "cause": "named"}
            out["lines"] = lines
            if reads:
                since = [p[1:] for one in {id(q): q for q in (s, top)}.values() for p in one.pages if at - READS_BEFORE <= p[0] <= now + 5]
                every = {t for one in (s, top) for w, t in one.reads if at - READS_BEFORE <= w <= now + 5}
                unanswered = any(w >= at - READS_BEFORE for one in (s, top) for w, _ in one.outside.values())
                out["from_outside"] = unanswered or _from_outside(new, mine, sorted(every), since, history.check_time)
                history.check_time()
        return out
    upkeep = _own_update(change, path, agents, now)
    if upkeep:
        return {"cause": "upkeep", "looks_like": upkeep, "installs": installs}
    choice = _saved_choice(change, path)
    if choice:
        return {"cause": "choice", "looks_like": choice, "installs": installs}
    if not history.sessions:
        return {"cause": "no-history", "installs": []}
    reads = _latest([r for s in history.sessions.values() for r in s.reads], now - WINDOW, now)
    return {"cause": "install" if installs else "unexplained", "installs": installs, "read_before": reads}


def reach(change: dict[str, Any]) -> int:
    """2 when it runs by itself, whatever the person does next. 1 when it can run something, or steers every session. 0 when it
    is text or a pipeline inside one project."""
    kind, at_home = change["kind"], not change["path"].startswith("./")
    if kind in _RUNS_ALONE:
        return 0 if change["change"] == "removed" else 2
    if kind in ("git-config", "package-config"):
        return 2 if at_home else 1
    if kind == "agent-instructions":
        return 1 if at_home else 0
    return 0 if kind in ("agent-memory", "ci") else 1


def doubt(e: dict[str, Any]) -> int:
    """0 when an agent's log shows it writing this file. 2 when something else had a hand in it. 1 when that cannot be told, or
    when what the agent wrote repeats something it had read from outside."""
    if e["cause"] == "install" or e.get("lines") == "extra":
        return 2
    if e["cause"] == "agent":
        return 1 if e.get("from_outside") or e.get("lines") == "unknown" and e.get("installs") else 0
    return 1


def level(change: dict[str, Any], e: dict[str, Any]) -> str:
    """stays (an alert until it is dismissed), fades (a notice), summary (told later, with others) or log (written down only)."""
    if e["cause"] == "harmless":
        return "log"
    if e["cause"] == "upkeep":      # an install can swap an agent's program too
        return "fades" if e.get("installs") and change["kind"] == "path-program" else "log"
    if e["cause"] == "choice":
        return "summary"
    if re.search(r"/__pycache__/[^/]+\.pyc$", change["path"]):      # Python writes one when a skill's script is imported
        return "summary"
    if change["kind"] == "agent-memory" and not doubt(e):      # agents save notes all day
        return "log"
    total = reach(change) + doubt(e)
    return "stays" if total > 2 else "fades" if total == 2 else "summary"


def headline(e: dict[str, Any], active: str) -> str:
    who = e.get("agent") or active
    return {
        "agent": (f"a file {who} edited holds more than it wrote" if e.get("lines") == "extra" else
                  f"{who} made a change that repeats something it read from outside" if e.get("from_outside") else f"{who} made a change"),
        "named": f"a file changed after a {who} command that names it",
        "upkeep": f"this looks like {e.get('looks_like')}",
        "choice": f"this looks like {e.get('looks_like')}",
        "harmless": f"nothing to run: {e.get('looks_like')}",
        "install": "a file changed after a package install, and no agent command names it",
        "unexplained": "a file changed and no agent command explains it",
        "no-history": f"changed while {active} was running",
    }[e["cause"]]


def facts(e: dict[str, Any]) -> list[str]:
    out = []
    if e.get("read_before"):
        out.append(("Read shortly before: " if e["cause"] in ("agent", "named") else "Agents recently read: ") + ", ".join(map(str, e["read_before"])))
    if e.get("installs"):
        out.append("Package installs just before: " + ", ".join(map(str, e["installs"])))
    return out
