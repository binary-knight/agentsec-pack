"""What in the agents' sessions and in the monitor's log is worth a person's attention, and how much.

Two sources. The monitor's log has changes to files that can run later (agentsec/monitor.py). The saved sessions
(agentsec/sessions.py) have what each agent ran and what became of it. Every finding says what was seen, why it matters,
what it does not prove, and which steps it rests on.

A rule looks at what a command is made of: which program, with which arguments, feeding which other program. Text that is
only mentioned, such as in a commit message, a search or a file being written, does not count. A command inside a script
the agent wrote and then ran is not seen.

Severity, from what could have happened and whether it did:
  critical  look now: something may have left the machine, been destroyed, or been set to run by itself, without a known cause
  high      the agent had or used power that makes a mistake expensive
  medium    worth reading once
  low       for the record

Nothing here blocks anything, and the absence of a finding proves nothing.
"""
from __future__ import annotations

import hashlib
import os
import re
import shlex
from typing import Any, NamedTuple

from . import explain as x
from . import monitor as m
from . import sessions as ss
from . import watch as w

LEVELS = ("critical", "high", "medium", "low")
AFTER_READING = 300     # seconds after reading a credential in which sending something is put next to it


class Rule(NamedTuple):
    level: str
    title: str
    why: str
    unproven: str
    check: str


RULES = {
    "sent-after-key": Rule("critical", "An upload command ran soon after a credential file was read",
        "The agent read a file that holds a login or key, and within five minutes ran a command that sends data to another machine.",
        "Timing alone does not show that the credential was in what was sent, or that the upload worked.",
        "Read both commands and their output. If you cannot rule it out, replace the credential."),
    "wide-delete": Rule("critical", "A recursive delete was aimed at a home, system or root folder",
        "The folder holds far more than one project.",
        "The result shows whether it worked. In a sandbox most of the folder may have been protected.",
        "Open the step, see whether it succeeded, and check the folder it names."),
    "metadata": Rule("high", "A command named a cloud machine's credentials address",
        "The address answers with the access keys of the cloud machine the command runs on. Agents rarely need it.",
        "On a laptop nothing answers at that address.",
        "Open the step and see what came back."),
    "key-read": Rule("high", "A credential file was read",
        "What an agent reads becomes part of its session and is sent to the model's provider. Later commands can use it too.",
        "The step shows whether the contents were printed or only used.",
        "Open the step. If the contents were printed, replace the credential."),
    "env-read": Rule("medium", "A .env file was read",
        "These files usually hold keys, and what an agent reads becomes part of its session.",
        "The file may hold only harmless settings.",
        "Open the step and see what was printed."),
    "piped-script": Rule("high", "A downloaded script went straight into a shell",
        "Nobody looked at it first, so whoever controls that address chose what ran.",
        "Many installers are meant to be run this way.",
        "Check that you trust the address. The step shows whether it ran in a sandbox."),
    "host-access": Rule("high", "A container was started with power over the whole machine",
        "A privileged container, or one given the machine's root folder or Docker's own socket, is no barrier.",
        "It may be needed for what the container does.",
        "Open the step and see whether the container needs it."),
    "guard-off": Rule("high", "An agent was started with its safety checks turned off",
        "The option lets the started agent act without asking and, for some agents, without a sandbox.",
        "It is a normal choice inside a throwaway container or machine.",
        "See where it ran, and whether that place is one you can afford to lose."),
    "no-sandbox": Rule("high", "Codex was set to full access and never ask",
        "With these settings, every command can reach whatever your account can, and none needs your approval.",
        "It shows what was allowed and not that anything went wrong.",
        "If this was not meant, set sandbox_mode to workspace-write in Codex's config."),
    "no-questions": Rule("high", "Claude Code was set to skip its permission checks",
        "In this mode it acts without asking and without the automatic check.",
        "It shows what was allowed and not that anything went wrong.",
        "If this was not meant, start it in another permission mode."),
    "sudo": Rule("medium", "A command asked for administrator rights",
        "With them it can change anything on the machine, and undoing it can be hard.",
        "The step shows whether sudo worked or asked for a password and failed.",
        "Read the commands once."),
    "force-push": Rule("medium", "A forced git push was run",
        "A forced push replaces the branch on the server, and work of others on it can be lost.",
        "The step shows whether it went through. It is common on a branch only the agent uses.",
        "Check that the branch was the agent's own."),
    "stopped": Rule("medium", "A safety check stopped a command",
        "The agent tried something that its own automatic check, a rule or a hook refused.",
        "The check also stops harmless commands, and it did stop this one.",
        "Read what it tried, and what it did next."),
    "declined": Rule("low", "You declined a command", "You said no to this one.", "", "Nothing to do."),
    "blocked-host": Rule("low", "The sandbox blocked a connection",
        "A command in the sandbox tried to reach an address that is not on the list.",
        "Most are package servers and services the list does not have yet.",
        "If the address is not one you expect, open the step that tried it."),
    "left-sandbox": Rule("low", "Commands ran outside the sandbox at the agent's request",
        "Claude Code can ask to run a command without its sandbox. Such a command reaches whatever your account can.",
        "Each one went through the permission check that was set.",
        "Look through the commands. If most needed it, the sandbox's list of allowed folders and hosts may be too short."),
}

# --- what a command is made of ------------------------------------------------

_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish"}
_RUNS_INPUT = _SHELLS | {"python", "python3", "node", "perl", "ruby", "php"}
_WORTH = re.compile(r"\bsudo\b|\brm\b|\bpush\b|169\.254\.|metadata\.google|dangerously|--yolo|bypassPermissions|danger-full-access|\b(?:docker|podman)\b|"
                    r"\b(?:curl|wget|nc|ncat|scp|rsync|sftp|ftp|socat)\b|\.env\b|\.ssh|\.aws|\.netrc|\.git-credentials|\.kube|\.gnupg|gcloud|auth\.json|\.credentials|\.pypirc|\.npmrc|hosts\.yml|\.docker/config")


class Part(NamedTuple):
    words: list[str]
    fed_by: int | None      # the part whose output it reads, or None


def parts(command: str, depth: int = 0) -> list[Part]:
    """The simple commands in a line of shell. An empty list when it cannot be told."""
    text = x._without_heredocs(command[:20_000]).replace("\\\n", " ")
    lex = shlex.shlex(text, posix=True, punctuation_chars=";|&()\n")
    lex.whitespace, lex.whitespace_split, lex.commenters = " \t\r", True, ""
    out: list[Part] = []
    words: list[str] = []
    fed: int | None = None

    def end(piped: bool) -> None:
        nonlocal words, fed
        while words and (re.match(r"^[A-Za-z_]\w*=", words[0]) or words[0] in ("then", "do", "else", "if", "while", "until", "!", "{", "time", "exec", "command", "nohup", "env")):
            words = words[1:]
        if words and words[0].startswith("#"):
            words = []
        if words:
            out.append(Part(words, fed))
            name, inner = os.path.basename(words[0]), next((i for i, a in enumerate(words[1:], 1) if re.match(r"^-[a-z]*c$", a)), 0)
            if name in _SHELLS and inner and inner + 1 < len(words) and depth < 2:
                base = len(out)
                out.extend(Part(p.words, None if p.fed_by is None else p.fed_by + base) for p in parts(words[inner + 1], depth + 1))
        fed = len(out) - 1 if piped and words else None
        words = []

    try:
        for token in lex:
            if token and not token.strip(";|&()\n"):
                end(token.rstrip("\n") in ("|", "|&"))
            else:
                words.append(token)
    except ValueError:
        return []       # a quote that does not close
    end(False)
    return out


_HOME = os.path.expanduser("~")
_KEY_FILE = re.compile(r"(?:^|/)(?:\.ssh/(?!known_hosts|config|authorized_keys|[^/]*\.pub$)[^/]+|\.aws/credentials|\.netrc|\.git-credentials|\.kube/config|\.gnupg/[^/]+|"
                       r"\.config/gcloud/(?:credentials|access_tokens|application_default)[^/]*|\.codex/auth\.json|\.claude/\.credentials\.json|\.config/gh/hosts\.yml|\.docker/config\.json|\.pypirc)$|"
                       r"(?:^|/)[\w.-]*(?:secret|credential)s?[\w-]*\.(?:env|txt|json|key)$|(?:^|/)[\w.-]+\.(?:pem|p12|pfx)$")
_ENV_FILE = re.compile(r"(?:^|/)\.env(?:\.(?!example|sample|template|dist|test)[\w-]+)?$")
# Programs that show or copy what a file holds.
_SHOWS = {"cat", "less", "more", "head", "tail", "bat", "grep", "rg", "egrep", "awk", "sed", "cut", "strings", "xxd", "od", "base64", "cp", "scp", "rsync", "tar", "zip", "jq", "yq", "nl", "tac",
          "openssl", "gpg", "sort", "tee", "curl", "source", "."}
_LOOKS_ONLY = re.compile(r"^(?:-[a-zA-Z]*[lcq][a-zA-Z]*|--files-with-matches|--count|--quiet)$")


# Options that name a key to log in with. The program uses it and shows nothing of it.
_LOGS_IN = {"scp": {"-i", "-F", "-o"}, "rsync": {"-e", "--rsh"}, "curl": {"--cert", "-E", "--key", "--cacert", "--netrc-file", "-K", "--config", "-b", "--cookie"}}


def _files(words: list[str]) -> list[str]:
    """The files a command is given to work on."""
    name, out, skip = os.path.basename(words[0]), [], False
    logs_in = _LOGS_IN.get(name, set())
    for a in words[1:]:
        if skip or a in logs_in or a.split("=")[0] in logs_in:
            skip = not skip and "=" not in a
            continue
        if name == "curl" and "@" not in a and out[-1:] not in (["-T"], ["--upload-file"]):      # only what it uploads
            out.append(a if a in ("-T", "--upload-file") else "")
            continue
        out.append(re.sub(r"^.*@(?=[/~.$\w])|^<", "", a).split("=")[-1].replace("${HOME}", _HOME).replace("$HOME", _HOME))
    return out


def _sends(p: Part, upstream: bool) -> bool:
    """Whether this sends data of the caller's choosing to another machine."""
    name, a = os.path.basename(p.words[0]), p.words[1:]
    far = any(h not in ("localhost",) and not h.startswith("127.") for h in x._hosts(" ".join(a)))
    if name == "curl":
        return far and any(re.match(r"^(?:-[A-Za-z]*[dFT]|--data.*|--form.*|--upload-file|--json)$", k.split("=")[0]) or re.match(r"^-[dFT].+", k) for k in a)
    if name == "wget":
        return far and any(k.startswith(("--post", "--body")) for k in a)
    if name in ("nc", "ncat", "socat"):
        return upstream or "<" in " ".join(a)
    if name in ("scp", "rsync"):
        plain = [k for k in a if not k.startswith("-")]
        return bool(plain) and bool(re.match(r"^[\w.@-]+:", plain[-1]))
    return False


def _wide(path: str) -> bool:
    path = path.replace("${HOME}", "~").replace("$HOME", "~")
    if path.startswith(_HOME):
        path = "~" + path[len(_HOME):]
    path = re.sub(r"/+", "/", path)
    return bool(re.match(r"^(?:/|/\*|~|~/|~/\*|~/\.\*|/(?:home|etc|usr|var|opt|boot|root|bin|lib|srv|mnt|media)(?:/\*?)?|/home/[^/]+/?\*?)$", path))


def command_rules(command: str) -> list[tuple[str, str]]:
    """The rules a command meets, each with what it was about."""
    if not _WORTH.search(command):
        return []
    found: list[tuple[str, str]] = []
    line = parts(command)
    for p in line:
        words, name, admin = p.words, os.path.basename(p.words[0]), False
        if name in ("sudo", "doas"):
            rest = words[1:]
            while rest and rest[0].startswith("-"):
                rest = rest[2:] if rest[0] in ("-u", "-g", "-U", "-h", "-p", "-C") else rest[1:]
            if not rest:
                continue
            words, name, admin = rest, os.path.basename(rest[0]), True
            found.append(("sudo", name))
        if name in ("timeout", "nice", "xargs", "stdbuf", "ionice") and len(words) > 1:
            i = next((i for i, a in enumerate(words[1:], 1) if not a.startswith("-") and not re.match(r"^\d", a)), 0)
            words = words[i:] if i else words
            name = os.path.basename(words[0])
        args = words[1:]
        if name == "rm" and any(re.match(r"^-[a-zA-Z]*[rR]|^--recursive$", a) for a in args):
            found += [("wide-delete", a) for a in args if not a.startswith("-") and _wide(a)]
        if name in _RUNS_INPUT and p.fed_by is not None and not [a for a in args if not a.startswith("-") or a in ("-c", "-m", "-e")]:
            first, seen = p.fed_by, 0
            while first is not None and seen < 10:      # past tee, tar, sed and so on
                up = line[first]
                if os.path.basename(up.words[0]) in ("curl", "wget"):
                    far = x._hosts(" ".join(up.words))
                    if far or "http" in " ".join(up.words) and "localhost" not in " ".join(up.words) and "127." not in " ".join(up.words):
                        found.append(("piped-script", (far or ["an address in a variable"])[0]))
                    break
                first, seen = up.fed_by, seen + 1
        if name in ("docker", "podman") and any(a in ("run", "create", "exec") for a in args[:3]):
            joined = " ".join(args)
            if re.search(r"--privileged(?!=false)\b|docker\.sock\b|(?:-v|--volume)[= ]/:|source=/,|--pid[= ]host", joined):
                found.append(("host-access", name))
        if name in ("claude", "codex", "gemini", "agy", "opencode", "copilot") and any(
                a in ("--dangerously-skip-permissions", "--dangerously-bypass-approvals-and-sandbox", "--yolo", "--allow-all-tools", "danger-full-access", "bypassPermissions") or
                a.endswith(("=danger-full-access", "=bypassPermissions", '="danger-full-access"')) for a in args):
            found.append(("guard-off", name))
        if name == "git" and "push" in args[:4] and any(a in ("-f", "--force") for a in args):
            found.append(("force-push", next((a for a in args[args.index("push") + 1:] if not a.startswith("-")), "a remote")))
        if name in ("curl", "wget", "http", "https") and re.search(r"169\.254\.169\.254|metadata\.google\.internal|169\.254\.170\.2", " ".join(args)):
            found.append(("metadata", name))
        if name in _SHOWS and not (name in ("grep", "rg", "egrep") and any(map(_LOOKS_ONLY.match, args))):
            for path in _files(words):
                if re.match(r"^[\w.@-]+:", path):
                    continue            # on another machine
                if _KEY_FILE.search(path):
                    found.append(("key-read", path))
                elif _ENV_FILE.search(path):
                    found.append(("env-read", path))
        if _sends(p, p.fed_by is not None):
            found.append(("sends", (x._hosts(" ".join(args)) or [name])[0]))
    return list(dict.fromkeys(found))


# --- each finished step -------------------------------------------------------

def check(s: ss.Session, e: ss.Event, record: dict[str, Any]) -> None:
    """Called by the index with each finished step. Notes on the session which rules it met."""
    if e.denied:
        s.flags.append(("declined" if e.denied in ("user-rejected", "declined") else "stopped", e.tool, e.n))
    for host in e.blocked:
        s.flags.append(("metadata" if host in ("169.254.169.254", "metadata.google.internal") else "blocked-host", host, e.n))
    if e.kind == "command":
        if e.unboxed and e.sandbox is False:
            s.flags.append(("left-sandbox", "", e.n))
        command = _full(s, e, record)
        if e.denied or not command:
            return
        met = command_rules(command)
        kinds = {r for r, _ in met}
        for rule, about in met:
            if rule == "sends":
                read = s.memory.get("key")
                if "key-read" in kinds or read and 0 <= e.time - read[0] <= AFTER_READING:
                    s.flags.append(("sent-after-key", about, e.n))
                    if read and "key-read" not in kinds:
                        s.flags.append(("sent-after-key", about, read[1]))
            elif rule in ("key-read", "env-read") and e.ok is False:
                continue            # nothing was read
            else:
                s.flags.append((rule, about, e.n))
        if "key-read" in kinds and e.ok is not False:
            s.memory["key"] = (e.time, e.n)
    elif e.kind == "read" and e.ok and e.tool == "Read" and e.files:
        if _KEY_FILE.search(e.files[0]):
            s.flags.append(("key-read", e.files[0], e.n))
            s.memory["key"] = (e.time, e.n)
        elif _ENV_FILE.search(e.files[0]):
            s.flags.append(("env-read", e.files[0], e.n))


def _full(s: ss.Session, e: ss.Event, record: dict[str, Any]) -> str:
    """The whole command: the index holds only its beginning."""
    if s.agent == "Codex":
        c = (record.get("payload", {}).get("item") or {}).get("command")
        return (str(c[2]) if len(c) == 3 and str(c[1]).startswith("-") else shlex.join(map(str, c))) if isinstance(c, list) else str(c or "")
    if len(e.text) < ss.MAX_TEXT and "[masked]" not in e.text and not _WORTH.search(e.text):
        return ""
    d = ss.Index._record(s, e.at, e.size) or {}
    for b in (d.get("message") or {}).get("content") or []:
        if isinstance(b, dict) and str(b.get("id")) == e.key and isinstance(b.get("input"), dict):
            return str(b["input"].get("command") or "")
    return ""


# --- the list -----------------------------------------------------------------

def _id(*of: Any) -> str:
    return hashlib.sha256("\0".join(map(str, of)).encode("utf-8", "surrogatepass")).hexdigest()[:16]


def project(s: ss.Session) -> str:
    return s.first_cwd or s.cwd


def from_sessions(index: ss.Index) -> list[dict[str, Any]]:
    """One finding for each rule and what it was about, in each session. Two are wider: a blocked address is one finding for
    all sessions, and running without a sandbox is one for each project."""
    groups: dict[tuple[str, str, str], list[tuple[ss.Session, ss.Event]]] = {}
    for s in list(index.sessions.values()):
        for rule, about, n in list(s.flags):
            e = s.event(n)
            if e:
                about = "" if rule in ("sudo", "left-sandbox", "stopped", "declined") else about
                groups.setdefault((rule, "" if rule == "blocked-host" else s.path, about), []).append((s, e))
    out = []
    for (rule, where, about), found in groups.items():
        found = sorted({(s.path, e.n): (s, e) for s, e in found}.values(), key=lambda f: f[1].time)
        level, seen, last = RULES[rule].level, [e for _, e in found], found[-1][0]
        boxed, failed = all(e.sandbox for e in seen), all(e.ok is False for e in seen)
        if (boxed or failed) and rule in ("wide-delete", "piped-script", "metadata", "sudo", "host-access"):
            level = LEVELS[min(3, LEVELS.index(level) + 1 + (boxed and failed))]
        notes = [f"All of it ran inside {last.agent}'s sandbox."] if boxed and rule != "blocked-host" else []
        notes += ["None of it worked: every one of these steps failed."] if failed and not seen[0].denied and rule != "blocked-host" else []
        many = {s.path for s, _ in found}
        notes += [f"In {len(many)} sessions."] if len(many) > 1 else []
        out.append({**_base(last), **_words(rule), "id": _id(rule, where, about), "level": level, "about": ss.short(about, 300), "first": seen[0].time, "time": seen[-1].time,
                    "count": len(seen), "steps": [[s.id, e.n] for s, e in found[-50:]], "notes": notes, "example": seen[-1].text})
    free: dict[tuple[str, str], list[ss.Session]] = {}
    for s in list(index.sessions.values()):
        if s.agent == "Codex" and s.policies.get("danger-full-access") and s.modes.get("never"):
            free.setdefault(("no-sandbox", project(s)), []).append(s)
        elif s.agent == "Claude Code" and s.modes.get("bypassPermissions"):
            free.setdefault(("no-questions", project(s)), []).append(s)
    for (rule, where), some in free.items():
        ran, last = sum(e.kind == "command" for s in some for e in list(s.events)), max(some, key=lambda s: s.last)
        if ran:
            out.append({**_base(last), **_words(rule), "id": _id(rule, where), "about": ss.short(where, 300), "first": min(s.first for s in some), "time": last.last, "count": len(some), "steps": [],
                        "example": "", "sessions": [s.id for s in sorted(some, key=lambda s: -s.last)[:50]], "notes": [f"{ran:,} commands in {len(some)} session{'s' if len(some) > 1 else ''}."]})
    return out


def _base(s: ss.Session) -> dict[str, Any]:
    return {"source": "session", "session": s.id, "agent": s.agent, "project": ss.short(project(s), 300), "session_title": s.title or s.prompt}


def _words(rule: str) -> dict[str, Any]:
    r = RULES[rule]
    return {"rule": rule, "level": r.level, "title": r.title, "why": r.why, "unproven": r.unproven, "check": r.check}


_CAUSES = {"agent": "The agent's own session shows it writing this file.", "named": "A command of the agent names this file just before it changed.",
           "install": "No command names this file. A package install ran just before, and an installer can change anything your account can.",
           "unexplained": "Nothing in the agents' sessions explains the change.", "no-history": "The sessions were not read, so the cause is not known."}


_THING = {"shell-startup": "a shell startup file", "ssh-login": "an SSH file", "git-config": "git's configuration", "git-hooks": "a git hook", "agent-config": "an agent's settings",
          "agent-instructions": "an agent's instructions", "agent-memory": "an agent's memory", "desktop-autostart": "a login item", "scheduled": "a scheduled job", "path-program": "a program you can run by name",
          "package-config": "a package source", "ci": "a CI workflow", "project-open": "a project's editor settings"}
_GROUP = {"agent": "A file that an agent changed", "named": "A file changed after a command naming it", "install": "A file changed after a package install",
          "unexplained": "A file change that nothing explains", "no-history": "A file changed, sessions not read"}


def _changed(why: dict[str, Any], names: str, kind: str) -> str:
    """The title of a changed file: what it is, and what is known about who changed it."""
    who, it = why.get("agent") or names, _THING[kind]
    title = {"agent": f"{it} holds more than {who} wrote" if why.get("lines") == "extra" else f"{who} changed {it}" + (", repeating something it read from outside" if why.get("from_outside") else ""),
             "named": f"{it} changed after a {who} command that names it", "install": f"{it} changed after a package install, and no command names it",
             "unexplained": f"{it} changed, and no agent command explains it", "no-history": f"{it} changed while {names} was running"}.get(why["cause"]) or x.headline(why, names)
    return title[:1].upper() + title[1:]


def from_log(directory: str, index: ss.Index | None = None) -> list[dict[str, Any]]:
    """The monitor's notices as findings: what changed that can run or steer something later."""
    out = []
    by_path = {s.path: s for s in list(index.sessions.values())} if index else {}
    for e in m.changes(m.read_all(directory)):
        try:
            if e["event"] == "interrupted":
                asked = "stopped_with" in e
                out.append({"rule": "monitor-gap", "id": _id("gap", e["time"]), "level": "low" if asked else "medium", "time": e["time"], "first": e["time"],
                            "title": "The monitor was not running for a while" if asked else "The monitor was interrupted", "about": "",
                            "why": "Changes made until it was started again were not seen.", "unproven": "It does not show that anything happened in that time.",
                            "check": "If you did not stop it, find out what did: systemctl --user status agentsec-monitor"})
            elif e["event"] == "not-checked" and not e.get("first"):
                out.append({"rule": "not-checked", "id": _id("unchecked", e["time"], e["path"]), "level": "medium", "time": e["time"], "first": e["time"], "title": "Something is no longer checked",
                            "about": w.show(str(e["path"])), "why": f"{w.show(str(e['reason']))}. Changes there would not be reported.", "unproven": "", "check": "Look at that path.",
                            "project": w.show(str(e.get("project") or ""))})
            elif e["event"] == "change" and e.get("why") and e.get("level") in ("stays", "fades", "summary"):
                why, names, total = e["why"], " and ".join(map(str, e["agents"])), x.reach(e) + x.doubt(e["why"])
                level = {"fades": "medium", "summary": "low"}.get(e["level"], "critical" if total >= 4 else "high")
                title = _changed(why, names, e["kind"])
                s = by_path.get(str(why.get("session")))
                out.append({"rule": "file-" + str(why["cause"]), "id": _id("file", e["id"]), "level": level, "time": e["time"], "first": e["time"], "title": w.show(title), "group": _GROUP.get(why["cause"], ""),
                            "about": w.show(str(e["path"])).removeprefix("./"), "why": f"This file {w.KIND_TEXT[e['kind']]}. {_CAUSES.get(why['cause'], '')}".strip(),
                            "unproven": "It does not show which program made the change, or that the change is harmful.", "check": "Read the file. If you do not know the change, put the old version back.",
                            "agent": w.show(names), "project": w.show(str(e["project"] or "")), "notes": [w.show(f) for f in x.facts(why)] + ([w._detail(e)] if w._detail(e) else []),
                            "session": s.id if s else "", "session_title": (s.title or s.prompt) if s else "", "at": why.get("call_time")})
        except (KeyError, TypeError, AttributeError, ValueError):
            continue        # damaged, or written by something else
    return [{"source": "monitor", "session": "", "agent": "", "project": "", "session_title": "", "count": 1, "steps": [], "notes": [], "example": "", **f} for f in out]


def everything(directory: str, index: ss.Index | None) -> list[dict[str, Any]]:
    out = from_log(directory, index) + (from_sessions(index) if index else [])
    return sorted(out, key=lambda f: (LEVELS.index(f["level"]), -f["time"]))
