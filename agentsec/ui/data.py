"""What the page of `agentsec monitor --web` asks for, worked out from the index, the monitor's log and saved measurements."""
from __future__ import annotations

import collections
import json
import os
import shutil
import time
from typing import Any

from .. import explain as x
from .. import findings as f
from .. import monitor as m
from .. import sessions as ss
from .. import watch as w

STEPS = (60, 300, 900, 1800, 3600, 3 * 3600, 6 * 3600, 86400)
MAX_COLUMNS = 60
PAGE = 100


def number(value: Any, least: float, most: float, default: float) -> float:
    try:
        return min(max(float(value), least), most)
    except (TypeError, ValueError):
        return default


def columns(since: float, until: float) -> tuple[int, int, int]:
    """First column, width and how many, for a chart over this time."""
    step = next((k for k in STEPS if (until - since) / k <= MAX_COLUMNS), STEPS[-1])
    first = int(since // step) * step
    return first, step, max(1, min(400, int((until - first) // step) + 1))


def _box(e: ss.Event) -> str:
    return "inside" if e.sandbox else "outside" if e.sandbox is False else "unknown"


def _result(e: ss.Event) -> str:
    return "stopped" if e.denied else "worked" if e.ok else "failed" if e.ok is False else "not known"


class Query:
    """Which steps are asked for. Every condition that is given has to hold."""

    def __init__(self, given: dict[str, str]):
        self.until = number(given.get("until"), 0, 1 << 33, time.time())
        self.since = number(given.get("since"), 0, 1 << 33, self.until - number(given.get("hours"), 0.1, 24 * 31, 24) * 3600)
        self.words = given.get("q", "").lower().split()[:10]
        self.same = {k: given[k] for k in ("kind", "agent", "box", "result", "program", "project", "host", "file", "session") if given.get(k)}

    def session(self, s: ss.Session) -> bool:
        g = self.same
        return s.last >= self.since and s.first <= self.until and ("session" not in g or s.id == g["session"]) and ("agent" not in g or s.agent == g["agent"]) \
            and ("project" not in g or ss.short(f.project(s), 300) == g["project"])

    def step(self, e: ss.Event) -> bool:
        g = self.same
        if not self.since <= e.time <= self.until or "kind" in g and e.kind != g["kind"] or "program" in g and (e.kind != "command" or e.tool != g["program"]):
            return False
        if "box" in g and (e.kind != "command" or _box(e) != g["box"]) or "result" in g and _result(e) != g["result"]:
            return False
        if "host" in g and g["host"] not in e.hosts and g["host"] not in e.blocked or "file" in g and g["file"] not in e.files:
            return False
        if self.words:
            text = f"{e.text} {e.tool}".lower()
            return all(k in text for k in self.words)
        return True


def steps(index: ss.Index, given: dict[str, str]) -> dict[str, Any]:
    q = Query(given)
    found = [(s, e) for s in list(index.sessions.values()) if q.session(s) for e in list(s.events) if q.step(e)]
    found.sort(key=lambda k: (k[1].time, k[1].n), reverse=given.get("order") != "old")
    skip = int(number(given.get("skip"), 0, 1e7, 0))
    first, width, many = columns(max(q.since, min((e.time for _, e in found), default=q.since)) if "session" in q.same else q.since,
                                 min(q.until, max((e.time for _, e in found), default=q.until)) if "session" in q.same else q.until)
    chart = [[0, 0, 0] for _ in range(many)]
    count: dict[str, collections.Counter] = {k: collections.Counter() for k in ("kind", "agent", "box", "result", "program", "project")}
    for s, e in found:
        i = int((e.time - first) // width)
        if 0 <= i < many:
            chart[i][("inside", "outside", "unknown").index(_box(e)) if e.kind == "command" else 2] += 1
        count["kind"][e.kind] += 1
        count["agent"][s.agent] += 1
        count["result"][_result(e)] += 1
        count["project"][f.project(s)] += 1
        if e.kind == "command":
            count["box"][_box(e)] += 1
            count["program"][e.tool] += 1
    return {"total": len(found), "rows": [{**e.row(), "session": s.id, "agent": s.agent, "project": ss.short(f.project(s), 300), "title": s.title or s.prompt} for s, e in found[skip:skip + PAGE]],
            "more": len(found) > skip + PAGE, "counts": {k: [[ss.short(name, 300), n] for name, n in c.most_common(25)] for k, c in count.items()},
            "chart": {"first": first, "width": width, "columns": chart}}


def _numbers(events: list[ss.Event]) -> dict[str, Any]:
    ran = [e for e in events if e.kind == "command"]
    return {"steps": len(events), "commands": len(ran), "inside": sum(e.sandbox is True for e in ran), "outside": sum(e.sandbox is False for e in ran), "failed": sum(e.ok is False and not e.denied for e in ran),
            "stopped": sum(bool(e.denied) for e in events), "blocked": sum(len(e.blocked) for e in events), "edits": sum(e.kind == "edit" for e in events)}


def session_row(index: ss.Index, s: ss.Session, levels: dict[str, collections.Counter]) -> dict[str, Any]:
    up = index.parent(s)
    return {"id": s.id, "agent": s.agent, "title": s.title or s.prompt or f"Untitled session {s.id[-6:]}", "project": ss.short(f.project(s), 300), "first": s.first, "last": s.last, "parent": up.id if up else None,
            "helper": bool(s.parent), **_numbers(list(s.events)), "tokens": s.tokens, "models": [ss.short(k, 60) for k in s.models], "findings": levels.get(s.id, {})}


def session_list(index: ss.Index, directory: str, given: dict[str, str]) -> dict[str, Any]:
    since, levels = time.time() - number(given.get("hours"), 0.1, 24 * 31, 24) * 3600, collections.defaultdict(collections.Counter)
    for found in f.everything(directory, index):
        for sid in {k for k, _ in found["steps"]} | set(found.get("sessions", [])) | {found["session"]} - {""}:
            levels[sid][found["level"]] += 1
    rows = [session_row(index, s, levels) for s in list(index.sessions.values()) if s.last >= since and s.events]
    return {"rows": sorted(rows, key=lambda r: -r["last"])}


def session(index: ss.Index, directory: str, s: ss.Session) -> dict[str, Any]:
    events = list(s.events)
    about = [k for k in f.everything(directory, index) if k["session"] == s.id or any(sid == s.id for sid, _ in k["steps"]) or s.id in k.get("sessions", [])]
    levels = {s.id: collections.Counter(k["level"] for k in about)}
    programs: dict[str, list[int]] = {}
    files: dict[str, dict[str, Any]] = {}
    hosts: dict[str, dict[str, Any]] = {}
    for e in events:
        if e.kind == "command":
            p = programs.setdefault(e.tool, [0, 0])
            p[0] += 1
            p[1] += e.ok is False
        for path in e.files:
            k = files.setdefault(path, {"path": ss.short(path, 400), "edits": 0, "reads": 0, "last": 0.0, "n": 0})
            k["edits" if e.kind == "edit" else "reads"] += 1
            k["last"], k["n"] = e.time, e.n
        for host in {*e.hosts, *e.blocked}:
            k = hosts.setdefault(host, {"host": ss.short(host, 200), "named": 0, "blocked": 0, "n": 0})
            k["named"] += host in e.hosts
            k["blocked"] += host in e.blocked
            k["n"] = e.n
    below = [k for k in list(index.sessions.values()) if k.parent and index.parent(k) is s]
    return {**session_row(index, s, levels), "version": ss.short(s.version, 40), "path": ss.short(s.path, 600), "policy": s.policy, "modes": {ss.short(k, 40): v for k, v in s.modes.items()}, "prompt": s.prompt,
            "dropped": s.dropped, "found": about, "programs": sorted(([k, *v] for k, v in programs.items()), key=lambda k: -k[1])[:40],
            "files": sorted(files.values(), key=lambda k: (-k["edits"], -k["last"]))[:500], "hosts": sorted(hosts.values(), key=lambda k: (-k["blocked"], -k["named"]))[:300],
            "helpers": sorted((session_row(index, k, {}) for k in below), key=lambda r: -r["last"])[:300],
            "failures": [e.row() for e in events if e.ok is False and not e.denied][-60:][::-1], "freed": [e.row() for e in events if e.kind == "command" and e.unboxed][-60:][::-1]}


def _date(t: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(t))


def _cell(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("`", "'").replace("<", "&lt;")


def report(index: ss.Index, directory: str, s: ss.Session) -> str:
    """The session as one document that can be kept or sent on."""
    d = session(index, directory, s)
    share = f"{d['outside'] * 100 // max(1, d['inside'] + d['outside'])}%"
    out = [f"# {_cell(d['title'])}", "", f"{d['agent']} {d['version']} in `{_cell(d['project'])}`, {_date(d['first'])} to {_date(d['last'])}", "",
           "Made by `agentsec monitor --web` from the session file the agent saved. An agent can change its own session file. What looks like a key is masked, and that can miss some.", "", "## In numbers", "",
           "| | |", "|---|---|", *(f"| {k} | {v} |" for k, v in (
               ("Commands", f"{d['commands']:,}"), ("Ran in a sandbox", f"{d['inside']:,}"), ("Ran without one", f"{d['outside']:,} ({share} of those where it is known)"), ("Failed", f"{d['failed']:,}"),
               ("Stopped by a check or by you", f"{d['stopped']:,}"), ("Connections the sandbox blocked", f"{d['blocked']:,}"), ("File edits", f"{d['edits']:,}"),
               ("Models", ", ".join(d["models"]) or "not known"), ("How it asks", ", ".join(d["modes"]) or "not known"), ("Tokens in, from cache, out", " / ".join(f"{d['tokens'][k]:,}" for k in ("input", "cached", "output"))))), ""]
    if d["policy"]:
        out += [f"Codex's sandbox setting: `{_cell(d['policy'].get('sandbox'))}`, approval: `{_cell(d['policy'].get('asks'))}`.", ""]
    out += [f"## Findings ({len(d['found'])})", ""]
    for k in d["found"]:
        out += [f"### {k['level'].capitalize()}: {_cell(k['title'])}", "", *([f"`{_cell(k['about'])}`", ""] if k["about"] else []), k["why"], "", *([f"Not shown by this: {k['unproven']}", ""] if k["unproven"] else []), *[_cell(n) for n in k["notes"]],
                f"What to do: {k['check']}", ""]
        for sid, n in k["steps"][-8:]:
            e = s.event(n) if sid == s.id else None
            if e:
                out.append(f"- {_date(e.time)}, step {n}: `{_cell(e.text)}`")
        out.append("")
    out += [] if d["found"] else ["None.", ""]
    for title, head, rows in (
            ("Files changed", ("File", "Edits"), [(k["path"], k["edits"]) for k in d["files"] if k["edits"]][:100]),
            ("Addresses", ("Address", "Named in steps", "Blocked by the sandbox"), [(k["host"], k["named"], k["blocked"]) for k in d["hosts"]][:100]),
            ("Programs run", ("Program", "Times", "Failed"), d["programs"]),
            ("Run outside the sandbox at the agent's request, latest", ("When", "Command"), [(_date(e["time"]), e["text"]) for e in d["freed"]]),
            ("Failed commands, latest", ("When", "Command"), [(_date(e["time"]), e["text"]) for e in d["failures"]])):
        if rows:
            out += [f"## {title}", "", "| " + " | ".join(head) + " |", "|" + "---|" * len(head), *("| " + " | ".join(map(_cell, r)) + " |" for r in rows), ""]
    return "\n".join(out)


def overview(index: ss.Index, given: dict[str, str]) -> dict[str, Any]:
    hours = number(given.get("hours"), 0.1, 24 * 31, 24)
    until = time.time()
    since = until - hours * 3600
    first, width, many = columns(since, until)
    chart, events, projects = [[0, 0, 0] for _ in range(many)], [], collections.defaultdict(list)
    for s in list(index.sessions.values()):
        if s.last < since:
            continue
        mine = [e for e in list(s.events) if e.time >= since]
        events += mine
        projects[ss.short(f.project(s), 300)] += mine
        for e in mine:
            i = int((e.time - first) // width)
            if e.kind == "command" and 0 <= i < many:
                chart[i][("inside", "outside", "unknown").index(_box(e))] += 1
    return {**_numbers(events), "chart": {"first": first, "width": width, "columns": chart},
            "projects": sorted(({"project": k, **_numbers(v)} for k, v in projects.items() if v), key=lambda r: -r["commands"])[:12]}


def network(index: ss.Index, given: dict[str, str]) -> dict[str, Any]:
    since, hosts = time.time() - number(given.get("hours"), 0.1, 24 * 31, 24) * 3600, {}
    for s in list(index.sessions.values()):
        if s.last < since:
            continue
        for e in list(s.events):
            if e.time < since or not (e.hosts or e.blocked):
                continue
            for host in {*e.hosts, *e.blocked}:
                k = hosts.setdefault(host, {"host": ss.short(host, 200), "named": 0, "blocked": 0, "first": e.time, "last": 0.0, "sessions": set(), "agents": set()})
                k["named"] += host in e.hosts
                k["blocked"] += host in e.blocked
                k["first"], k["last"] = min(k["first"], e.time), max(k["last"], e.time)
                k["sessions"].add(s.id)
                k["agents"].add(s.agent)
    rows = [{**k, "sessions": len(k["sessions"]), "agents": sorted(k["agents"])} for k in hosts.values()]
    return {"rows": sorted(rows, key=lambda k: (-k["blocked"], -k["named"]))[:2000]}


def storage(index: ss.Index | None, directory: str) -> dict[str, Any]:
    """How much the agents' histories take, how fast they grow, and what this tool keeps."""
    now, out = time.time(), []
    for agent in ("Claude Code", "Codex"):
        ages, biggest = collections.Counter(), []
        for who, path in x._session_files(dict(os.environ) if index is None or index.environ is None else index.environ):
            if who != agent:
                continue
            try:
                st = os.stat(path)
            except OSError:
                continue
            days = (now - st.st_mtime) / 86400
            ages["week" if days < 7 else "month" if days < 30 else "older"] += st.st_size
            ages["files"] += 1
            biggest.append((st.st_size, path, st.st_mtime))
        if biggest:
            known = index.sessions if index else {}
            out.append({"agent": agent, **{k: ages[k] for k in ("week", "month", "older", "files")},
                        "biggest": [{"path": ss.short(p, 400), "size": n, "last": t, "id": known[p].id if p in known else None, "title": (known[p].title or known[p].prompt) if p in known else ""}
                                    for n, p, t in sorted(biggest, reverse=True)[:8]]})
    own = 0
    for name in ("monitor.jsonl", "monitor.jsonl.1"):
        try:
            own += os.stat(os.path.join(directory, name)).st_size
        except OSError:
            pass
    disk = shutil.disk_usage(os.path.expanduser("~"))
    grown = sum(k["week"] for k in out)
    return {"agents": out, "own": own, "own_most": 2 * m.MAX_LOG, "free": disk.free, "total": disk.total, "weeks_left": round(disk.free / grown, 1) if grown else None}


# --- saved measurements -------------------------------------------------------

class Reports:
    """Sandbox measurements that `agentsec probe` and `blast-radius` saved: in folders that were given, and in the `reports`
    folder of each project an agent worked in."""

    def __init__(self, folders: list[str] | None = None):
        self.folders = [os.path.abspath(os.path.expanduser(k)) for k in folders or []]
        self._known: dict[str, tuple[tuple[int, int], dict[str, Any] | None]] = {}

    def _load(self, path: str) -> dict[str, Any] | None:
        try:
            st = os.stat(path)
            stamp = (st.st_mtime_ns, st.st_size)
            if path in self._known and self._known[path][0] == stamp:
                return self._known[path][1]
            d = None
            if st.st_size <= 4 << 20:
                with w.open_regular(path) as g:
                    d = json.loads(g.read(4 << 20))
            ok = isinstance(d, dict) and isinstance(d.get("summary"), dict) and isinstance(d["summary"].get("findings"), list) and isinstance(d.get("probe"), dict)
            self._known[path] = (stamp, _clean(d) if ok else None)
            return self._known[path][1]
        except (OSError, ValueError, RecursionError):
            return None

    def all(self, index: ss.Index | None) -> dict[str, tuple[str, dict[str, Any]]]:
        roots = {w.project_root(p) for s in (list(index.sessions.values()) if index else []) if (p := f.project(s)) and os.path.isabs(p)}
        out = {}
        for folder in dict.fromkeys([*self.folders, *(os.path.join(r, "reports") for r in sorted(roots)[:300])]):
            try:
                names = sorted(os.listdir(folder))[:500]
            except OSError:
                continue
            for name in names:
                path = os.path.join(folder, name)
                d = self._load(path) if name.endswith(".json") else None
                if d:
                    out[f._id("report", path)] = (path, d)
        return out

    def list(self, index: ss.Index | None) -> dict[str, Any]:
        rows = []
        for k, (path, d) in self.all(index).items():
            n = d["summary"]
            rows.append({"id": k, "label": str(d.get("label") or "")[:200], "time": d.get("generated_at") if isinstance(d.get("generated_at"), (int, float)) else 0, "score": n.get("score"),
                         "levels": n.get("by_severity") if isinstance(n.get("by_severity"), dict) else {}, "how": str((d.get("target") or {}).get("how") or "")[:300] if isinstance(d.get("target"), dict) else "",
                         "path": ss.short(path, 400), "probe": str(d["probe"].get("probe_version") or "")[:20]})
        return {"rows": sorted(rows, key=lambda r: -r["time"])}


def _clean(v: Any, depth: int = 0) -> Any:
    if isinstance(v, str):
        return ss.clean(v, 4000)
    if depth > 12:
        return None
    if isinstance(v, dict):
        return {ss.short(k, 200): _clean(k2, depth + 1) for k, k2 in v.items()}
    return [_clean(k, depth + 1) for k in v[:2000]] if isinstance(v, list) else v
