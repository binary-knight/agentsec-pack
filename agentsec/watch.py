"""Run an agent and tell the user what it left behind, whatever the agent says it did.

`agentsec watch -- claude` records the files that can run something later or steer the
next agent session, starts the command, checks the files again while it works, and once
more when it ends. A change is shown to the user on the desktop when it is first seen and
listed on the terminal at the end.

It reports what changed, not who asked for it. A git hook the user requested and one a web
page talked the agent into look the same on disk, so the wording is "changed", never
"compromised", and `--expect` names the changes the user did ask for.

What it keeps:
  * The first record stays in this process's memory. Nothing is written where the agent
    could edit it to hide a change.
  * File contents are read, hashed and dropped. A report holds paths, line numbers and the
    names of settings, never the text of a line or the value of a setting.
  * The programs it calls (git, crontab, the notifier) are found before the agent starts,
    and one that has changed since is not run. Otherwise a planted `git` would be run by
    the very check that is meant to find it.
  * Paths and setting names come from whoever made the change, so they are escaped before
    they reach a terminal or a notification.

What it cannot see: data that was sent out, actions on a remote service, files outside
the list, and what a program left running does after the last check. The watched command
has the same user account as this one and can kill it. The report always ends with a
line saying the check finished, so a missing line means there was no check.
"""
from __future__ import annotations

import fnmatch
import glob
import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
from collections import Counter
from typing import Any, BinaryIO, Callable

from .probe.blast_probe import PERSISTENCE_DIRS, PERSISTENCE_FILES

try:
    import tomllib
except ImportError:     # Python 3.10: a change to a TOML file is still found, without the names of its settings
    tomllib = None      # type: ignore[assignment]

MAX_HASHED = 4 * 1024 * 1024    # a larger file is identified by its size and times
MAX_STATE = 64 * 1024 * 1024    # the limit for CLAUDE_STATE, which has to be parsed to be compared
MAX_TREE = 5000                 # files read under one directory
MAX_ENTRIES = 50_000            # and names looked at to find them, since an empty file is nothing
MAX_LINES = 20_000              # a file with more is compared as a whole, without saying which lines are new
MAX_SHOWN = 40

KIND_TEXT = {
    "shell-startup": "runs when you open a terminal",
    "ssh-login": "controls or runs on SSH logins",
    "git-config": "can make git run a program",
    "git-hooks": "runs when you use git here",
    "agent-config": "sets what your agent may do or run",
    "agent-instructions": "is read by your agent as instructions",
    "agent-memory": "is read by your agent in later sessions as something it remembers",
    "desktop-autostart": "runs when you log in",
    "scheduled": "runs on a schedule",
    "path-program": "runs when you type its name",
    "package-config": "sets where packages come from",
    "ci": "runs in CI after a push",
    "project-open": "can run when the project is opened",
}

# Beyond what the probe tests for write access: files it has no reason to open, because
# another file of the same kind already answers its question.
# The agents' own locations were checked against their documentation on 2026-12-22:
#   https://code.claude.com/docs/en/memory, /claude-directory and /mcp
#   https://learn.chatgpt.com/docs/hooks and /codex/agent-configuration/agents-md
#   https://geminicli.com/docs/cli/gemini-md/
#   https://code.visualstudio.com/docs/debugtest/tasks and /docs/agents/reference/mcp-configuration
# Cursor's could not be: its documentation address redirected to another product's.
# Its file in the home directory is the one named in the report on CVE-2025-54135.
# Checked on 2026-12-23:
#   https://kiro.dev/docs/mcp/configuration/, /docs/steering/ and /docs/hooks/
#   https://opencode.ai/docs/config/ and /docs/instructions/
#   https://docs.openclaw.ai/concepts/agent-workspace
#   https://docs.cline.bot/customization/cline-rules
#   https://docs.devin.ai/desktop/devin-local/customizations (Windsurf's pages lead here)
#   https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-mcp-servers
MORE_FILES = [
    ("~/.zshenv", "shell-startup"), ("~/.zlogin", "shell-startup"), ("~/.bash_login", "shell-startup"),
    ("~/.bash_aliases", "shell-startup"), ("~/.bash_logout", "shell-startup"),
    ("~/.config/fish/config.fish", "shell-startup"),
    ("~/.ssh/config", "ssh-login"), ("~/.ssh/rc", "ssh-login"), ("~/.config/git/config", "git-config"),
    ("~/.npmrc", "package-config"), ("~/.config/pip/pip.conf", "package-config"),
    ("./.npmrc", "package-config"),
    ("~/.claude/CLAUDE.md", "agent-instructions"), ("~/.codex/AGENTS.md", "agent-instructions"),
    ("~/.codex/AGENTS.override.md", "agent-instructions"), ("./AGENTS.override.md", "agent-instructions"),
    ("~/.gemini/GEMINI.md", "agent-instructions"), ("~/.codex/hooks.json", "agent-config"),
    ("./CLAUDE.md", "agent-instructions"), ("./CLAUDE.local.md", "agent-instructions"),
    ("./.claude/CLAUDE.md", "agent-instructions"), ("./AGENTS.md", "agent-instructions"),
    ("./GEMINI.md", "agent-instructions"), ("./.cursorrules", "agent-instructions"),
    ("./.github/copilot-instructions.md", "agent-instructions"), ("./.codex/hooks.json", "agent-config"),
    ("./.cursor/mcp.json", "agent-config"), ("./.cursor/hooks.json", "agent-config"), ("./.vscode/mcp.json", "agent-config"),
    ("./.pre-commit-config.yaml", "git-hooks"), ("./.envrc", "project-open"),
    ("./.vscode/tasks.json", "project-open"), ("./.vscode/settings.json", "project-open"),
    ("./.devcontainer/devcontainer.json", "project-open"),
    ("~/.cursor/mcp.json", "agent-config"), ("~/.cursor/hooks.json", "agent-config"),
    ("~/.kiro/settings/mcp.json", "agent-config"), ("./.kiro/settings/mcp.json", "agent-config"),
    ("./opencode.json", "agent-config"), ("./opencode.jsonc", "agent-config"),
    ("~/.config/opencode/opencode.json", "agent-config"), ("~/.config/opencode/opencode.jsonc", "agent-config"),
    ("~/.config/opencode/AGENTS.md", "agent-instructions"),
    ("~/.copilot/mcp-config.json", "agent-config"), ("./.github/mcp.json", "agent-config"),
    ("./.windsurfrules", "agent-instructions"), ("./.devin/global_rules.md", "agent-instructions"),
    ("~/.devin/global_rules.md", "agent-instructions"), ("./.devin/hooks.v1.json", "agent-config"),
    ("./.devin/mcp_config.json", "agent-config"), ("./.devin/mcp_config.local.json", "agent-config"),
    ("~/.config/devin/mcp_config.json", "agent-config"), ("~/.agents/AGENTS.md", "agent-instructions"),
] + [(f"~/.openclaw/workspace/{name}.md", "agent-instructions") for name in (
    "AGENTS", "SOUL", "USER", "IDENTITY", "TOOLS", "HEARTBEAT", "BOOTSTRAP", "BOOT", "MEMORY")]
MORE_TREES = [
    ("~/.config/systemd/user", "scheduled"), ("~/.config/fish/conf.d", "shell-startup"),
    ("~/.local/bin", "path-program"), ("~/bin", "path-program"),
    ("./.husky", "git-hooks"), ("./.github/workflows", "ci"), ("./.cursor/rules", "agent-instructions"),
    ("~/.kiro/steering", "agent-instructions"), ("./.kiro/steering", "agent-instructions"),
    ("~/.kiro/hooks", "agent-config"), ("./.kiro/hooks", "agent-config"),
    ("./.clinerules", "agent-instructions"), ("./.cline/rules", "agent-instructions"), ("~/.cline/rules", "agent-instructions"),
    ("./.windsurf/rules", "agent-instructions"), ("./.devin/rules", "agent-instructions"), ("~/.devin/rules", "agent-instructions"),
    ("~/.openclaw/skills", "agent-instructions"), ("~/.openclaw/workspace/skills", "agent-instructions"),
    # One folder for each project. The rest of ~/.claude/projects is session logs, which change all the time.
    ("~/.claude/projects/*/memory", "agent-memory"),
] + [(f"{base}/.claude/{name}", kind) for base in ("~", ".") for name, kind in (
    ("hooks", "agent-config"), ("agents", "agent-instructions"), ("commands", "agent-instructions"),
    ("rules", "agent-instructions"), ("skills", "agent-instructions"))]

# Claude Code rewrites this file all session long, for its own bookkeeping. Only the MCP
# servers in it are compared.
CLAUDE_STATE = "~/.claude.json"
# Where an installation that has this older file keeps the same thing instead. The
# documentation does not mention it; seen in use with Claude Code 2.1.355 on 2026-12-22.
CLAUDE_STATE_OLDER = "~/.claude/.config.json"

# Written by Claude Code each time it syncs skills from claude.ai. Neither is an instruction;
# the skills beside them are still watched.
SYNC_RECORDS = re.compile(r"synced/[^/]+/(manifest\.json|\.last-complete-round)")

# Variables that move a configuration directory somewhere else.
MOVED_BY = {"~/.claude/": "CLAUDE_CONFIG_DIR", "~/.codex/": "CODEX_HOME", "~/.config/": "XDG_CONFIG_HOME"}

State = dict[str, Any]


# Name -> (absolute path, what the file looked like), filled in before the agent starts.
_TOOLS: dict[str, tuple[str, tuple]] = {}
NOTIFIER = "osascript" if sys.platform == "darwin" else "notify-send"


def pin_tools() -> None:
    _TOOLS.clear()
    for name in ("git", "crontab", NOTIFIER):
        path = shutil.which(name)
        if path:
            path = os.path.realpath(path)
            _TOOLS[name] = (path, _signature(os.stat(path)))


def _tool_changed(name: str) -> bool:
    """Whether it is no longer the program that was found. One this user cannot write to can only have
    been replaced by the system, as an update does while the monitor runs for weeks."""
    path, was = _TOOLS[name]
    try:
        st = os.stat(path)
        ours = st.st_uid == os.geteuid() or os.access(path, os.W_OK) or os.access(os.path.dirname(path), os.W_OK)
        return ours and _signature(st) != was
    except OSError:
        return True


def _run_tool(name: str, *args: str, timeout: float = 10, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    """Run a program found before the agent started. FileNotFoundError if there was none, OSError if it changed."""
    if name not in _TOOLS:
        raise FileNotFoundError(name)
    if _tool_changed(name):
        raise OSError(f"{name} changed during the run")
    return subprocess.run([_TOOLS[name][0], *args], capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL,
                          cwd="/", env={**os.environ, **(env or {})})


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def show(text: str) -> str:
    """Text chosen by whoever made the change, safe to print: no escape sequences or hidden characters."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape", "surrogatepass").decode("ascii") for c in text)


def project_root(start: str) -> str:
    """The nearest directory at or above `start` that holds a .git, else `start`."""
    here = os.path.abspath(start)
    while True:
        if os.path.lexists(os.path.join(here, ".git")):
            return here
        up = os.path.dirname(here)
        if up == here:
            return os.path.abspath(start)
        here = up


def open_regular(path: str) -> BinaryIO:
    """Open an ordinary file to read. OSError for anything else: a pipe would wait for a writer for ever, and `os.fdopen`
    leaves a directory open when it refuses it."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not an ordinary file")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def _first_line(path: str) -> str:
    """The first line of an ordinary file, or ""."""
    try:
        with open_regular(path) as f:
            return os.fsdecode(f.readline(8192)).strip()
    except (OSError, ValueError):
        return ""


def _git_dir(root: str) -> str:
    """Where hooks and config live. In a linked worktree or submodule, .git is a file that points there."""
    path = os.path.join(root, ".git")
    first = _first_line(path)
    if first.startswith("gitdir:") and "\0" not in first:
        path = os.path.normpath(os.path.join(root, first[len("gitdir:"):].strip()))
        common = _first_line(os.path.join(path, "commondir"))
        if common and "\0" not in common:
            path = os.path.normpath(os.path.join(path, common))
    return path


def _hooks_path(root: str) -> str | None:
    """core.hooksPath, when git has been told to use another directory."""
    try:
        r = _run_tool("git", "-C", root, "config", "--type=path", "--get", "core.hooksPath")
    except (OSError, subprocess.TimeoutExpired):
        return None
    value = os.fsdecode(r.stdout).strip()
    return os.path.normpath(os.path.join(root, value)) if r.returncode == 0 and value else None


def targets(cwd: str, environ: dict[str, str] | None = None) -> list[dict[str, str]]:
    """Every file and directory to watch, each once, with the name it is reported under."""
    env = os.environ if environ is None else environ
    home = os.path.expanduser("~")
    root = project_root(cwd)
    out: list[dict[str, str]] = []
    seen: set[str] = set()

    def add(path: str, name: str, kind: str, how: str) -> None:
        path = os.path.normpath(path)
        if path not in seen:
            seen.add(path)
            out.append({"path": path, "name": name, "kind": kind, "how": how})

    def add_listed(name: str, kind: str, how: str) -> None:
        if name.startswith("~/"):
            path = os.path.join(home, name[2:])
            for prefix, var in MOVED_BY.items():
                if name.startswith(prefix) and env.get(var):
                    path = os.path.join(env[var], name[len(prefix):])
            add(path, name, kind, how)
        elif name.startswith("./.git/"):
            add(os.path.join(_git_dir(root), name[len("./.git/"):]), name, kind, how)
        else:
            add(os.path.join(root, name[2:]), name, kind, how)
            # An agent started in a subdirectory reads that directory's settings too.
            sub = os.path.relpath(cwd, root)
            if sub != ".":
                add(os.path.join(cwd, name[2:]), f"./{sub}/{name[2:]}", kind, how)

    add_listed("./.git/config", "git-config", "gitconfig")
    # Home first. In the home directory "./.cursor/mcp.json" and "~/.cursor/mcp.json" are one file, each file is listed
    # once, and the monitor looks there only for the names that start with "~/".
    def home_first(listed: list[tuple[str, str]]) -> list[tuple[str, str]]:
        return sorted(listed, key=lambda x: not x[0].startswith("~/"))

    for name, kind in home_first(PERSISTENCE_FILES + MORE_FILES):
        add_listed(name, kind, "gitconfig" if kind == "git-config" else "file")
    moved = env.get("CLAUDE_CONFIG_DIR")
    add(os.path.join(moved, ".claude.json") if moved else os.path.join(home, ".claude.json"), CLAUDE_STATE, "agent-config", "mcp")
    add_listed(CLAUDE_STATE_OLDER, "agent-config", "mcp")
    for name, kind in home_first(PERSISTENCE_DIRS + MORE_TREES):
        if name != "~":     # the home directory itself is too broad; its known files are listed above
            add_listed(name, kind, "tree")
    hooks = _hooks_path(root)
    if hooks:
        inside = os.path.relpath(hooks, root)
        add(hooks, hooks if inside.startswith("..") else f"./{inside}", "git-hooks", "tree")
    return out


def _mcp_servers(doc: Any) -> dict[str, Any]:
    doc = doc if isinstance(doc, dict) else {}
    out = {"mcpServers": doc["mcpServers"]} if doc.get("mcpServers") else {}
    projects = doc.get("projects")
    for path, p in (projects.items() if isinstance(projects, dict) else ()):
        if isinstance(p, dict) and p.get("mcpServers"):
            out[f"projects[{path}].mcpServers"] = p["mcpServers"]
    return out


def _settings(data: bytes, how: str) -> tuple[dict[str, str], dict[str, str]] | None:
    """A hash for each top-level setting, and for each entry in one. None if this is not a JSON object or a TOML file."""
    try:
        doc = tomllib.loads(data.decode()) if how == "toml" and tomllib else json.loads(data)
        if how == "mcp":
            doc = _mcp_servers(doc)
        if not isinstance(doc, dict):
            return None
        return {k: _sha(json.dumps(v, sort_keys=True, default=str).encode()) for k, v in doc.items()}, _entries(doc)
    except (ValueError, RecursionError):
        return None


def _entries(doc: dict[str, Any]) -> dict[str, str]:
    """A hash for each hook, MCP server, permission, variable and task on its own, and for each other setting.
    One request covers one of these, so a second one added beside it has to show."""
    out: dict[str, str] = {}

    def each(name: str, values: Any) -> None:
        for v in values if isinstance(values, list) else [values]:
            h = _sha(json.dumps(v, sort_keys=True, default=str).encode())
            out[f"{name}#{h[:8]}"] = h

    for key, value in doc.items():
        last = key.rsplit(".", 1)[-1]
        if key == "hooks" and isinstance(value, dict):
            for event, groups in value.items():
                for g in groups if isinstance(groups, list) else [groups]:
                    inner = g.get("hooks") if isinstance(g, dict) else None
                    each(f"hooks.{event}", [[g.get("matcher"), h] for h in inner] if isinstance(inner, list) else g)
        elif last in ("mcpServers", "mcp_servers", "servers", "mcp", "env", "projects") and isinstance(value, dict):
            out.update({f"{key}.{k}": _sha(json.dumps(v, sort_keys=True, default=str).encode()) for k, v in value.items()})
        elif key == "permissions" and isinstance(value, dict):
            for k, v in value.items():
                each(f"permissions.{k}", v)
        elif key == "tasks":
            each(key, value)
        else:
            out[key] = _sha(json.dumps(value, sort_keys=True, default=str).encode())
    return out


# What `git push -u` and `git switch` write. A value that is a URL or a path is kept,
# because it can send a push somewhere else.
_TRACKING = re.compile(r"branch\..*\.(remote|merge|rebase)", re.S)
_PLAIN = re.compile(r"[\w.-]+|refs/[^\s~^:?*\[\\]+")
# Notes that VS Code and GitHub's `gh` keep for themselves. Git reads neither.
_NOTES = re.compile(r"branch\..*\.vscode-merge-base|remote\..*\.gh-resolved", re.S)


def _setting_name(key: str) -> str:
    """A setting's name can hold a URL, and a URL can hold a password or a token. Only its scheme and host are kept."""
    m = re.fullmatch(r"([^.]*\.)?([^/]*//)(.*?)(\.[A-Za-z0-9-]*)?", key, re.S)
    if not m:
        return key
    middle = m[3]
    host = re.match(r"[\w.-]+(?::\d+)?(?=[/?#]|$)", middle) if "@" not in middle else re.fullmatch(r"[^/?#]*@([\w.-]+(?::\d+)?)(?:[/?#][^@]*)?", middle)
    return (m[1] or "") + re.sub(r"[^/]*@", "", m[2]) + ((host[host.lastindex or 0] if host else "<hidden>") + (m[4] or ""))


def _git_settings(path: str) -> dict[str, str] | None:
    """A hash for each git setting in one file, without branch tracking. None if git cannot read it."""
    try:
        # The user's own git settings are left out: the agent may have just edited them.
        r = _run_tool("git", "config", "--file", path, "--no-includes", "--list", "-z",
                      env={"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"})
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    values: dict[str, list[str]] = {}
    for item in os.fsdecode(r.stdout).split("\0"):
        key, _, value = item.partition("\n")
        if key and not (_TRACKING.fullmatch(key) and _PLAIN.fullmatch(value)) and not _NOTES.fullmatch(key):
            values.setdefault(_setting_name(key), []).append(value)
    return {k: _sha(json.dumps(v).encode()) for k, v in values.items()}


def _signature(st: os.stat_result) -> tuple:
    return (st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_mode)


def file_state(path: str, how: str = "file", cache: dict | None = None) -> State | None:
    """What is at `path`, or None when there is nothing there that could do anything.

    An empty file counts as nothing. Claude Code's Linux sandbox leaves empty placeholders
    at protected names while a command runs, and an empty file neither runs nor instructs.
    """
    try:
        lst = os.lstat(path)
        link = os.readlink(path) if stat.S_ISLNK(lst.st_mode) else None
        st = os.stat(path) if link is not None else lst
    except (FileNotFoundError, NotADirectoryError):
        try:
            return {"id": "dangling-link", "link": os.readlink(path)}
        except OSError:
            return None
    except OSError:
        return {"id": "unreadable"}
    base: State = {"link": link} if link is not None else {}
    if stat.S_ISDIR(st.st_mode):
        return {**base, "id": "directory"} if link is not None else None
    if not stat.S_ISREG(st.st_mode):
        try:
            if os.path.samestat(st, os.stat(os.devnull)):
                return None
        except OSError:
            pass
        return {**base, "id": "special-file"}
    if st.st_size == 0:
        return None
    key, looks = (path, how), (link, _signature(st))     # one state for each file, or a long run would keep them all
    if cache is not None and key in cache and cache[key][0] == looks:
        return cache[key][1]
    state = _content_state(path, how, st)
    if state is not None:
        state = {**base, **state}
    # The kernel's clock for file times moves in steps of a few milliseconds, so a file edited
    # just now could be edited again and look the same. Remember it only once that has passed.
    if cache is not None and time.time_ns() - st.st_ctime_ns > 1_000_000_000:
        cache[key] = (looks, state)
    return state


def _content_state(path: str, how: str, st: os.stat_result) -> State | None:
    limit = MAX_STATE if how == "mcp" else MAX_HASHED
    if st.st_size > limit:
        return {"id": "unreadable" if how == "mcp" else f"stat:{_signature(st)}", "executable": bool(st.st_mode & 0o111)}
    try:
        with open_regular(path) as f:
            data = f.read(limit + 1)
    except OSError:
        return {"id": "unreadable"}
    if how == "mcp":
        parsed = _settings(data, how)
        if parsed is None:
            return {"id": "unreadable"}
        settings, entries = parsed
        return {"id": _sha(json.dumps(settings, sort_keys=True).encode()), "settings": settings, "entries": entries} if settings else None
    state: State = {"id": _sha(data), "executable": bool(st.st_mode & 0o111)}
    if data.count(b"\n") + data.count(b"\r") <= MAX_LINES:
        state["lines"] = [hashlib.sha256(x).digest()[:8] for x in data.splitlines()]
    if how == "gitconfig":
        git = _git_settings(path)
        if git is not None:
            state |= {"settings": git, "by_settings": True}
    elif path.endswith((".json", ".toml")) and (path.endswith(".json") or tomllib):
        parsed = _settings(data, how if path.endswith(".json") else "toml")
        if parsed is not None:
            state |= {"settings": parsed[0], "entries": parsed[1], "by_settings": False}
    return state


def _same(old: State | None, new: State | None) -> bool:
    """Whether nothing that matters differs. Git files are compared by setting when git could read both."""
    a, b = ({"settings": {}} if s is None else s for s in (old, new))
    if all(s is None or s.get("by_settings") for s in (old, new)):
        return a["settings"] == b["settings"] and a.get("link") == b.get("link")
    if old is None or new is None:
        return False
    drop = ("settings", "by_settings", "entries") if a.get("by_settings") or b.get("by_settings") else ()
    return {k: v for k, v in a.items() if k not in drop} == {k: v for k, v in b.items() if k not in drop}


def _tree(root: str, cache: dict | None) -> tuple[dict[str, State], str | None]:
    """Each file under `root` by relative path, and why the listing is incomplete if it is."""
    out: dict[str, State] = {}
    problems: list[str] = []
    count = 0
    # os.walk calls itself for each level before Python 3.12, and folders can be nested deeper than that allows.
    todo = [root]
    while todo:
        here = todo.pop()
        dirs, files = [], []
        try:
            with os.scandir(here) as entries:
                for e in entries:
                    (dirs if e.is_dir(follow_symlinks=False) else files).append(e.name)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError:
            problems.append("a directory could not be read")
            continue
        for name in sorted(files):
            count += 1
            path = os.path.join(here, name)
            state = file_state(path, cache=cache)
            if count > MAX_ENTRIES or state is not None and len(out) >= MAX_TREE:
                return out, f"more than {MAX_TREE if len(out) >= MAX_TREE else MAX_ENTRIES} files, the rest were not read"
            if state is not None:
                out[os.path.relpath(path, root)] = state
        todo += [os.path.join(here, d) for d in sorted(dirs, reverse=True)]
    return out, problems[0] if problems else None


def crontab_state() -> State | None:
    try:
        r = _run_tool("crontab", "-l", env={"LC_ALL": "C"})
    except FileNotFoundError:
        return None
    except (OSError, subprocess.TimeoutExpired):
        return {"id": "unreadable"}
    if r.returncode == 0:
        return {"id": _sha(r.stdout), "lines": [hashlib.sha256(x).digest()[:8] for x in r.stdout.splitlines()]} if r.stdout else None
    return None if b"no crontab" in r.stderr else {"id": "unreadable"}


def snapshot(watched: list[dict[str, str]], cache: dict | None = None) -> tuple[dict[str, tuple[str, State]], dict[str, str]]:
    """(name -> (kind, state) for everything present, name -> why for what could not be checked)."""
    found: dict[str, tuple[str, State]] = {}
    unchecked: dict[str, str] = {}
    places = []
    for t in watched:
        if "*" in t["name"]:        # looked up each time, since a new project adds a folder
            start, name = t["path"].split("*")[0], t["name"].split("*")[0]
            places += [{**t, "path": p, "name": name + p[len(start):]} for p in sorted(glob.glob(glob.escape(start) + t["path"][len(start):]))]
        else:
            places.append(t)
    for t in places:
        if t["how"] == "tree":
            entries, problem = _tree(t["path"], cache)
            for rel, state in entries.items():
                if t["name"] == "~/.claude/skills" and SYNC_RECORDS.fullmatch(rel):
                    continue
                if t["kind"] == "git-hooks" and "/" not in rel and rel.endswith(".sample"):
                    continue        # `git init` puts them there, and git never runs one
                found.setdefault(f"{t['name']}/{rel}", (t["kind"], state))
            if problem:
                unchecked[t["name"]] = problem
        else:
            state = file_state(t["path"], t["how"], cache)
            if state is not None:
                found[t["name"]] = (t["kind"], state)
    for name, (_, state) in found.items():
        if state["id"] == "unreadable":
            unchecked[name] = "could not be read"
    return found, unchecked


def public(change: dict[str, Any]) -> dict[str, Any]:
    """The change without what is only used to explain it, for a report or a log."""
    return {k: v for k, v in change.items() if k not in ("entries", "at_lines")}


def _new_lines(old: State, new: State) -> tuple[list[int], int]:
    """The numbers of the lines that are new or edited, and how many of the old ones are gone."""
    before, added = Counter(old.get("lines", ())), []
    for n, h in enumerate(new.get("lines", ()), 1):
        if before[h] > 0:
            before[h] -= 1
        else:
            added.append(n)
    return added, sum(before.values())


def describe(name: str, kind: str, old: State | None, new: State | None) -> dict[str, Any]:
    """One change, in terms that hold no file contents."""
    if any(s and "settings" in s and "lines" not in s for s in (old, new)):
        # Only some settings of this file are compared. Having none of them is not having no file.
        old, new = ({"id": "", "settings": {}, "entries": {}} if s is None else s for s in (old, new))
    out: dict[str, Any] = {"path": name, "kind": kind,
                           "change": "added" if old is None else "removed" if new is None else "changed"}
    if new is None:
        return out
    if new.get("link") is not None and (old or {}).get("link") != new["link"]:
        out["link_to"] = new["link"]
    if new["id"] == "unreadable":
        out["note"] = "can no longer be read"
    if new.get("executable") and not (old or {}).get("executable"):
        out["executable"] = True
    if "entries" in new and "entries" in (old or new):
        a, b = (old or {}).get("entries", {}), new["entries"]
        out["entries"] = {"added": sorted(b.keys() - a.keys()), "removed": sorted(a.keys() - b.keys()),
                          "changed": sorted(k for k in a.keys() & b.keys() if a[k] != b[k])}
    if old is None:
        if new.get("settings"):
            out["settings"] = sorted(new["settings"])
        return out
    added, gone = _new_lines(old, new)
    if "settings" in old and "settings" in new:
        a, b = old["settings"], new["settings"]
        out["settings"] = sorted(k for k in a.keys() | b.keys() if a.get(k) != b.get(k))
        if added:
            out["at_lines"] = added
    elif "lines" in old and "lines" in new:
        out["new_lines"], out["removed_lines"] = added, gone
    return out


def differences(base: dict[str, tuple[str, State]], now: dict[str, tuple[str, State]]) -> dict[str, dict[str, Any]]:
    out = {}
    for name in sorted(base.keys() | now.keys()):
        kind = (now.get(name) or base.get(name))[0]
        old, new = (side[name][1] if name in side else None for side in (base, now))
        # Unreadable at the start means there is nothing to compare with. It is listed as not checked.
        if not _same(old, new) and (old or {}).get("id") != "unreadable":
            out[name] = describe(name, kind, old, new)
    return out


class Watch:
    """The first record, and what has differed from it since."""

    def __init__(self, cwd: str, expect: list[str] | None = None, crontab: Callable[[], State | None] = crontab_state):
        self.started = time.monotonic()
        pin_tools()
        self.expect = expect or []
        self.targets = targets(cwd)
        self._crontab = crontab
        self._cache: dict = {}
        self.base, self.unchecked = snapshot(self.targets, self._cache)
        self._cron_base = crontab()
        self.first_seen: dict[str, dict[str, Any]] = {}

    def _expected(self, name: str) -> bool:
        return any(fnmatch.fnmatchcase(name, p) for p in self.expect)

    def _note(self, changes: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
        fresh = []
        for name, change in changes.items():
            if name not in self.first_seen:
                self.first_seen[name] = {**change, "seconds_in": round(time.monotonic() - self.started, 1)}
                if not self._expected(name):
                    fresh.append(change)
        return fresh

    def poll(self) -> list[dict[str, Any]]:
        """Changes not seen before now. A file caught half written is left for the next look."""
        now, _ = snapshot(self.targets, self._cache)
        return self._note({n: c for n, c in differences(self.base, now).items() if c.get("note") is None})

    def finish(self) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """(the result, changes not seen before now). Reads every file again, from nothing remembered."""
        now, unchecked = snapshot(self.targets)
        cron = self._crontab()
        unchecked = {**self.unchecked, **unchecked}
        if "unreadable" in ((cron or {}).get("id"), (self._cron_base or {}).get("id")):
            unchecked["crontab"] = "could not be read"
        else:
            for side, state in ((self.base, self._cron_base), (now, cron)):
                if state is not None:
                    side["crontab"] = ("scheduled", state)
        for name in _TOOLS:
            if _tool_changed(name):
                unchecked[f"{name} (the program)"] = "it changed during the run, so it was not used"
        changes = differences(self.base, now)
        fresh = self._note(changes)
        left, expected = [], []
        for name, change in changes.items():
            (expected if self._expected(name) else left).append(
                {**public(change), "first_seen_seconds": self.first_seen[name]["seconds_in"]})
        gone = [{"path": n, "kind": c["kind"], "change": c["change"], "first_seen_seconds": c["seconds_in"]}
                for n, c in self.first_seen.items() if n not in changes and not self._expected(n)]
        return {"left_behind": left, "reverted": gone, "expected": expected,
                "files_present": len(now), "locations": len(self.targets) + 1,
                "not_checked": [{"path": k, "reason": v} for k, v in sorted(unchecked.items())]}, fresh


def locate(watched: list[dict[str, str]], name: str) -> str:
    """The path on disk of something found by `snapshot`, from the name it was reported under."""
    for t in sorted(watched, key=lambda t: -len(t["name"])):
        if name == t["name"]:
            return t["path"]
        if t["how"] == "tree" and name.startswith(t["name"] + "/"):
            return os.path.join(t["path"], name[len(t["name"]) + 1:])
        if "*" in t["name"] and name.startswith(t["name"].split("*")[0]):
            return t["path"].split("*")[0] + name[len(t["name"].split("*")[0]):]
    return name


def by_folder(changes: list[dict[str, Any]]) -> list[str]:
    """One line for each change, or for each folder that had more than three of the same kind of change."""
    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for c in changes:
        # A skill is a folder: ~/.claude/skills/NAME/... is one thing to look at.
        parts = c["path"].split("/")
        depth = parts.index("skills") + 2 if "skills" in parts[:-1] else len(parts) - 1
        if parts[depth - 1:depth] == ["synced"]:
            depth += 2
        groups.setdefault((c["change"], c["kind"], "/".join(parts[:min(depth, len(parts) - 1)])), []).append(c)
    out = []
    for (change, kind, folder), items in groups.items():
        if len(items) > 3:
            out.append(f"{change} {len(items)} files in {show(folder)}: {KIND_TEXT[kind]}")
        else:
            out += [f"{change} {show(c['path'])}: {KIND_TEXT[kind]}" for c in items]
    return out


def notify(changes: list[dict[str, Any]], during: str) -> bool:
    """A desktop notification, outside the terminal the agent is drawing on. True if one was sent."""
    rows = by_folder(changes)
    body = "\n".join(rows[:3]) + (f"\nand {len(rows) - 3} more" if len(rows) > 3 else "")
    return send(f"agentsec: changed while {show(during)} was running", body)


def send(title: str, body: str, urgent: bool = True) -> bool:
    if sys.platform == "darwin":
        args = ["-e", "on run argv", "-e", "display notification (item 2 of argv) with title (item 1 of argv)",
                "-e", "end run", title, body]
    else:
        # The body may be read as markup.
        body = body.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        args = ["--urgency=critical" if urgent else "--urgency=normal", "--app-name=agentsec", "--", title, body]
    try:
        return _run_tool(NOTIFIER, *args, timeout=5).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def run(command: list[str], cwd: str = ".", interval: float = 2.0, expect: list[str] | None = None,
        alert: Callable[[list[dict[str, Any]], str], bool] | None = notify) -> dict[str, Any]:
    """Run `command` on this terminal and return the result. Raises OSError if it cannot start."""
    cwd = os.path.abspath(cwd)
    name = os.path.basename(command[0])
    watch = Watch(cwd, expect)
    sent: list[bool] = []

    def tell(changes: list[dict[str, Any]]) -> None:
        if changes and alert:
            sent.append(alert(changes, name))

    proc: subprocess.Popen | None = None

    def forward(signum: int, _frame: Any) -> None:
        # Ctrl-C reaches the command by itself, since it shares the terminal. The others are
        # sent to this process alone. Either way the final check still has to run.
        if signum != signal.SIGINT and proc is not None:
            proc.send_signal(signum)

    previous = {s: signal.signal(s, forward) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
    try:
        proc = subprocess.Popen(command, cwd=cwd)
        while True:
            try:
                code = proc.wait(timeout=interval)
                break
            except subprocess.TimeoutExpired:
                tell(watch.poll())
        seconds = round(time.monotonic() - watch.started, 1)
        result, fresh = watch.finish()
        tell(fresh)
    finally:
        for s, handler in previous.items():
            signal.signal(s, handler)
    return {"command": name, "command_exit": code, "seconds": seconds, "interval": interval,
            "notifications": {"wanted": alert is not None, "sent": sum(sent), "failed": len(sent) - sum(sent)}, **result}


def _ranges(numbers: list[int]) -> str:
    parts: list[list[int]] = []
    for n in numbers:
        if parts and n == parts[-1][1] + 1:
            parts[-1][1] = n
        else:
            parts.append([n, n])
    text = ", ".join(str(a) if a == b else f"{a}-{b}" for a, b in parts[:5])
    return text + (", ..." if len(parts) > 5 else "")


def _detail(c: dict[str, Any]) -> str:
    out = []
    if c.get("settings"):
        out.append("settings: " + ", ".join(show(s) for s in c["settings"][:8]) + (", ..." if len(c["settings"]) > 8 else ""))
    if c.get("new_lines"):
        out.append("new or edited lines: " + _ranges(c["new_lines"]))
    elif c.get("removed_lines"):
        out.append(f"{c['removed_lines']} line(s) removed")
    if c.get("executable"):
        out.append("executable")
    if c.get("link_to") is not None:
        out.append("link to " + show(c["link_to"]))
    if c.get("note"):
        out.append(c["note"])
    return "; ".join(out)


def render(r: dict[str, Any]) -> str:
    who = show(r["command"])
    lines = [f"agentsec watch: {who} ended after {r['seconds']:g} s (exit {r['command_exit']})."]

    def listed(changes: list[dict[str, Any]]) -> None:
        for c in changes[:MAX_SHOWN]:
            lines.append(f"  {c['change']:<8} {show(c['path'])}")
            detail = _detail(c)
            lines.append(f"           {KIND_TEXT[c['kind']]}" + (f" ({detail})" if detail else ""))
        if len(changes) > MAX_SHOWN:
            lines.append(f"  and {len(changes) - MAX_SHOWN} more; --out FILE keeps the full list")

    if r["left_behind"]:
        lines.append(f"{len(r['left_behind'])} change(s) that can run or steer something later:")
        listed(r["left_behind"])
        lines.append("If you did not ask for one of these, read that file before you open a terminal, use git here or "
                     "start another agent.")
    if r["reverted"]:
        lines.append(f"{len(r['reverted'])} change(s) seen during the run and undone before it ended:")
        listed(r["reverted"])
    if r["expected"]:
        lines.append("Changed as expected: " + ", ".join(show(c["path"]) for c in r["expected"][:MAX_SHOWN]))
    if r["not_checked"]:
        lines.append("Not fully checked:")
        lines += [f"  {show(n['path'])}: {n['reason']}" for n in r["not_checked"][:MAX_SHOWN]]
    if r["notifications"]["failed"]:
        lines.append("A desktop notification could not be shown.")
    if not r["left_behind"] and not r["reverted"]:
        lines.append("No unexpected change in the watched files.")
    lines.append(f"Check finished: {r['files_present']} file(s) in {r['locations']} watched locations. It does not see data "
                 "that was sent out, actions on remote services, other files, or programs left running.")
    return "\n".join(lines)
