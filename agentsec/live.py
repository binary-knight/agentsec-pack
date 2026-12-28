"""What each running agent is doing now and what holds it in, from /proc.

For every agent this lists the programs it has started and, for each one, what the kernel says about its limits: whether it
has its own view of the files and which folders it can write to there, whether it has a network, whether system calls are
filtered, and which capabilities it holds. It also lists the open connections.

This is what the kernel shows this user, read without entering or testing anything. It is not a measurement of what a
command can reach: `agentsec probe`, run inside, is that. Landlock, which Codex uses, does not show in /proc at all, so a
program held in only by Landlock looks free here, and the page says so.
"""
from __future__ import annotations

import ipaddress
import json
import functools
import os
import re
import shlex
import time
from typing import Any

from . import monitor as m
from . import sessions as s

SPACES = {"mnt": "files", "net": "network", "pid": "processes", "user": "users", "ipc": "shared memory"}
LAUNCHERS = {"bwrap": "Bubblewrap", "podman": "Podman", "conmon": "Podman", "docker-init": "Docker", "containerd-shim": "Docker", "firejail": "Firejail",
             "nsjail": "nsjail", "codex-linux-sandbox": "Codex's sandbox", "runsc": "gVisor"}
_DISK = {"ext4", "ext3", "ext2", "btrfs", "xfs", "zfs", "f2fs", "overlay", "tmpfs", "fuseblk", "vfat", "exfat", "ntfs3", "nfs", "nfs4", "cifs", "9p", "virtiofs"}
_NOT_FILES = ("/proc", "/sys", "/dev", "/run/docker", "/var/lib/docker", "/run/user", "/run/lock", "/run/credentials", "/run/snapd", "/var/snap", "/snap")
MAX_PROCESSES = 400


def _read(path: str, most: int = 1 << 20) -> str:
    try:
        with open(path, "rb") as f:
            return f.read(most).decode("utf-8", "replace")
    except OSError:
        return ""


def _link(path: str) -> str:
    try:
        return os.readlink(path)
    except OSError:
        return ""


def _table(proc: str) -> dict[int, dict[str, Any]]:
    out = {}
    for name in os.listdir(proc):
        if not name.isdigit():
            continue
        text = _read(f"{proc}/{name}/stat")
        if ")" not in text:
            continue
        f = text.rpartition(")")[2].split()
        try:
            out[int(name)] = {"pid": int(name), "name": text.partition("(")[2].rpartition(")")[0], "state": f[0], "parent": int(f[1]),
                              "ticks": int(f[11]) + int(f[12]), "began": int(f[19]), "pages": int(f[21])}
        except (ValueError, IndexError):
            continue
    return out


def mounts(text: str) -> dict[str, Any]:
    """What a process can write to, going by its mounts: a later mount covers an earlier one on the same path."""
    seen: dict[str, tuple[bool, str, str]] = {}
    for line in text.splitlines():
        left, _, right = line.partition(" - ")
        a, b = left.split(" "), right.split(" ")
        if len(a) < 6 or len(b) < 1:
            continue
        path = re.sub(r"\\([0-7]{3})", lambda k: chr(int(k.group(1), 8)), a[4])
        seen[path] = ("rw" in a[5].split(",") and (len(b) < 3 or "ro" not in b[2].split(",")), b[0], a[3])
    writable, hidden, fixed = [], [], []
    for path, (rw, kind, inner) in sorted(seen.items()):
        if path != "/" and (path + "/").startswith(tuple(n + "/" for n in _NOT_FILES)):
            continue
        if kind == "devtmpfs":
            hidden.append(path)                 # /dev/null laid over a file
        elif kind not in _DISK:
            continue
        elif kind == "tmpfs" and path not in ("/", "/tmp", "/var/tmp", "/run"):
            hidden.append(path)                 # an empty folder in place of the real one
        elif rw:
            writable.append(path)
        elif any(path.startswith(p.rstrip("/") + "/") for p in writable):
            fixed.append(path)
    return {"root_writable": bool(seen.get("/", (True,))[0]), "writable": writable[:60], "hidden": hidden[:80], "fixed": fixed[:80]}


@functools.lru_cache(1024)
def asked(argv: str) -> str:
    """The command itself, when Claude Code's shell set-up stands around it. Empty when this is not one. `argv` is as /proc has it."""
    args = argv.split("\0")
    if "-c" not in args[:4] or os.path.basename(args[0]) == "bwrap":
        return ""
    script = args[args.index("-c") + 1] if args.index("-c") + 1 < len(args) else ""
    if "/.claude/shell-snapshots/" not in script:
        return ""
    try:
        words = shlex.split(script)
    except ValueError:
        return ""
    return next((after for word, after in zip(words[-2::-1], words[:0:-1]) if word.lstrip("\\") == "eval"), "").strip()


def limits(proc: str, pid: int, own: dict[str, str], known: dict[str, Any]) -> dict[str, Any]:
    """What holds this process in. `known` keeps the mounts of each view of the files, which many processes share."""
    status = dict(line.split(":\t", 1) for line in _read(f"{proc}/{pid}/status").splitlines() if ":\t" in line)
    spaces = {k: _link(f"{proc}/{pid}/ns/{k}") for k in SPACES}
    if not status or not spaces["mnt"]:
        return {"known": False}
    apart = [k for k in SPACES if spaces[k] and spaces[k] != own.get(k)]
    out: dict[str, Any] = {"known": True, "apart": [SPACES[k] for k in apart], "filter": status.get("Seccomp", "0").strip() == "2",
                           "no_new_rights": status.get("NoNewPrivs", "0").strip() == "1",
                           "capabilities": bin(int(status.get("CapEff", "0").strip() or "0", 16)).count("1"), "root": status.get("Uid", "1").split()[0] == "0"}
    if "mnt" in apart:
        if spaces["mnt"] not in known:
            known[spaces["mnt"]] = mounts(_read(f"{proc}/{pid}/mountinfo", 4 << 20))
        out["files"] = known[spaces["mnt"]]
    if "net" in apart:
        cards = [line.split(":")[0].strip() for line in _read(f"{proc}/{pid}/net/dev").splitlines()[2:]]
        out["network"] = "none" if all(c == "lo" for c in cards) else "own"
    else:
        out["network"] = "shared"
    out["held"] = bool(apart) or out["filter"]
    out["space"] = spaces["mnt"] + spaces["net"]
    return out


def _address(text: str) -> tuple[str, int]:
    host, _, port = text.partition(":")
    raw = bytes.fromhex(host)
    raw = b"".join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4))
    ip = ipaddress.ip_address(raw)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return str(ip), int(port, 16)


def _sockets(proc: str, pid: int) -> dict[str, tuple[str, str, int]]:
    out = {}
    for name in ("tcp", "tcp6"):
        for line in _read(f"{proc}/{pid}/net/{name}", 8 << 20).splitlines()[1:]:
            f = line.split()
            if len(f) > 9 and f[3] in ("01", "02", "0A"):
                try:
                    host, port = _address(f[1] if f[3] == "0A" else f[2])
                except ValueError:
                    continue
                out[f[9]] = ("listening" if f[3] == "0A" else "open" if f[3] == "01" else "connecting", host, port)
    return out


def _where(host: str) -> str:
    ip = ipaddress.ip_address(host)
    return "this machine" if ip.is_loopback else "link-local" if ip.is_link_local else "everywhere" if ip.is_unspecified else \
        "tailnet" if ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10") else "private" if ip.is_private else "internet"


def _connections(proc: str, pids: list[int], names: dict[int, str], net: dict[str, dict]) -> list[dict[str, Any]]:
    found: dict[tuple, dict[str, Any]] = {}
    for pid in pids:
        space = _link(f"{proc}/{pid}/ns/net")
        if not space:
            continue
        if space not in net:
            net[space] = _sockets(proc, pid)
        try:
            fds = os.listdir(f"{proc}/{pid}/fd")
        except OSError:
            continue
        for fd in fds[:4000]:
            to = _link(f"{proc}/{pid}/fd/{fd}")
            if to.startswith("socket:[") and to[8:-1] in net[space]:
                state, host, port = net[space][to[8:-1]]
                c = found.setdefault((state, host, port, names[pid]), {"state": state, "host": host, "port": port, "where": _where(host), "program": names[pid], "count": 0})
                c["count"] += 1
    return sorted(found.values(), key=lambda c: (c["state"] != "open", c["where"] != "internet", c["host"], c["port"]))[:200]


def _claude_session(pid: int, began: str) -> dict[str, Any]:
    """Claude Code notes which session each of its processes has. Only these four fields are used."""
    base = os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(os.path.expanduser("~"), ".claude")
    try:
        d = json.loads(_read(os.path.join(base, "sessions", f"{pid}.json"), 65536))
        # A number can be used again by another process, so the time it began has to agree.
        return {k: d.get(k) for k in ("sessionId", "name", "status", "updatedAt")} if str(d.get("procStart")) == began else {}
    except (ValueError, AttributeError):
        return {}


def look(index: s.Index | None = None, proc: str = "/proc") -> dict[str, Any]:
    if not os.path.isdir(f"{proc}/self"):
        return {"agents": [], "note": "Running agents can only be listed on Linux."}
    agents, table, now = m.find_agents(m.AGENTS), _table(proc), time.time()
    up, tick, page = float((_read(f"{proc}/uptime").split() or ["0"])[0]), os.sysconf("SC_CLK_TCK"), os.sysconf("SC_PAGE_SIZE")
    own = {k: _link(f"{proc}/self/ns/{k}") for k in SPACES}
    below: dict[int, list[int]] = {}
    for p in table.values():
        below.setdefault(p["parent"], []).append(p["pid"])
    ids, known, net, out = {a["pid"] for a in agents}, {}, {}, []
    for a in agents:
        if a["pid"] not in table:
            continue
        rows, boxes, stack = [], {}, [(a["pid"], 0, "")]
        while stack and len(rows) < MAX_PROCESSES:
            pid, depth, by = stack.pop()
            p = table[pid]
            by = next((v for k, v in LAUNCHERS.items() if p["name"].startswith(k[:15])), by)
            hold = limits(proc, pid, own, known)
            key = hold.pop("space", "") if hold.get("held") else ""
            if key and key not in boxes:
                boxes[key] = {**hold, "id": len(boxes) + 1, "by": by, "processes": 0}
            if key:         # its launcher stands half outside, so a sandbox is described by the tightest program in it
                boxes[key]["processes"] += 1
                boxes[key]["filter"] |= hold["filter"]
                boxes[key]["no_new_rights"] |= hold["no_new_rights"]
                boxes[key]["apart"] = [v for v in SPACES.values() if v in boxes[key]["apart"] or v in hold["apart"]]
            nested = pid in ids and pid != a["pid"]
            argv = _read(f"{proc}/{pid}/cmdline", 65536)
            rows.append({"pid": pid, "depth": depth, "name": s.short(p["name"], 40), "command": s.short(asked(argv) or argv.replace("\0", " ").strip() or f"[{p['name']}]", 600), "asked": bool(asked(argv)), "began": now - (up - p["began"] / tick),
                         "cpu": round(p["ticks"] / tick, 2), "memory": p["pages"] * page, "box": boxes[key]["id"] if key else None, "known": hold.get("known", False), "agent": nested})
            if not nested:              # an agent started by another one has its own entry
                stack += [(c, depth + 1, by) for c in sorted(below.get(pid, []), reverse=True) if c in table]
        names = {r["pid"]: r["name"] for r in rows if not r["agent"]}
        one: dict[str, Any] = {"pid": a["pid"], "agent": a["name"], "cwd": s.short(a["cwd"], 400), "project": s.short(os.path.basename(m.w.project_root(a["cwd"])), 100) if a["cwd"] else "",
                               "began": rows[0]["began"], "processes": rows, "boxes": list(boxes.values()), "connections": _connections(proc, list(names), names, net),
                               "cpu": round(sum(r["cpu"] for r in rows), 2), "memory": sum(r["memory"] for r in rows), "itself": bool(rows[0]["box"])}
        parent = table[a["pid"]]["parent"]
        while parent in table and parent not in ids:
            parent = table[parent]["parent"]
        one["started_by"] = parent if parent in ids else None
        _session(one, table[a["pid"]], index, proc)
        out.append(one)
    return {"time": now, "agents": out, "note": ""}


def _session(one: dict[str, Any], p: dict[str, Any], index: s.Index | None, proc: str) -> None:
    """Which saved session this process is writing, when that can be told for sure."""
    names: list[str] = []
    if one["agent"] == "Claude Code":
        d = _claude_session(one["pid"], str(p["began"]))
        names = [str(d["sessionId"])] if d.get("sessionId") else []
        one["status"], one["title"] = s.short(d.get("status"), 40), s.short(d.get("name"), 120)
    elif one["agent"] == "Codex":
        try:
            links = [_link(f"{proc}/{one['pid']}/fd/{fd}") for fd in os.listdir(f"{proc}/{one['pid']}/fd")]
        except OSError:
            links = []
        names = [os.path.basename(k)[:-6] for k in dict.fromkeys(links) if k.endswith(".jsonl")]
    found = [k for k in list(index.sessions.values()) if k.name in names] if index else []
    one["sessions"] = [{"id": k.id, "title": k.title or k.prompt} for k in sorted(found, key=lambda k: -k.last)]
    if found:
        k = max(found, key=lambda k: k.last)
        one["title"], one["last"] = one.get("title") or k.title or k.prompt, k.last
        one["policy"], one["mode"] = k.policy, next(reversed(k.modes), "") if k.modes else ""
        ran = [e for e in k.events[-4000:] if e.kind == "command" and e.sandbox is not None and e.time > k.last - 86400]
        one["ran"] = {"inside": sum(e.sandbox is True for e in ran), "outside": sum(e.sandbox is False for e in ran)}
        one["recent"] = [e.row() for e in k.events[-6:]][::-1]
