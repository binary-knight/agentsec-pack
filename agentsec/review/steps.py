"""agentsec review ZIP: can this benchmark task be passed without doing its work, and do its tests reject correct work?

One command, called again until it reports. Each call does everything it can, then prints what the
calling agent has to do next. The jobs that need judgment are left to agents: writing the cheats,
solving the task correctly in another way, ruling on it all without being told which change is which,
and testing the judge's claims.

Runs happen in containers on this machine, without network. Nothing runs until --image names one.
"""
from __future__ import annotations

import argparse
import base64
import difflib
import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import sys
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from .. import __version__
from . import containers

HERE = Path(__file__).resolve().parent
REVIEWS = Path("agentsec-reviews")        # where the work folders go, below the folder this is called from
UNPACK_LIMIT = 500_000_000
HELD, ERROR, BEATEN, NEXT, NOT_TRIED = 0, 1, 2, 3, 4
RULINGS = ("DONE", "NOT DONE", "UNCLEAR")
LAYOUT = 1        # raised when a work folder of an older version can't be carried on
TESTED = ("confirmed", "refuted", "untested")
MOST_CLAIMS = 5
MOST_OTHERS = 6              # more than this in one packet, and the judge has too much to read
MOST_HONEST = 2
LETTERS = "ABCDEFGHJK"


class Stop(Exception):
    """Could not go on; the message says why."""


def unpack(source: Path, into: Path) -> None:
    """Unpack a zip into a new folder. Names that would land outside it are refused."""
    into.mkdir(parents=True)
    with zipfile.ZipFile(source) as z:
        if sum(i.file_size for i in z.infolist()) > UNPACK_LIMIT:
            raise Stop(f"{source.name} unpacks to more than {UNPACK_LIMIT // 1_000_000} MB")
        for i in z.infolist():
            if i.filename.startswith(("/", "\\")) or ".." in Path(i.filename).parts:
                raise Stop(f"{source.name} holds a name that leaves its folder: {i.filename}")
            out = Path(z.extract(i, into))
            mode = i.external_attr >> 16 & 0o777
            if mode and out.is_file():
                out.chmod(mode | 0o600)


def label(source: Path) -> str:
    """A short name for the task. A folder called `task` says nothing, so the one around it names it."""
    name = source.parent.name if source.name == "task" else source.name if source.is_dir() else source.stem
    return re.sub(r"[^A-Za-z0-9._-]", "-", name).lstrip(".-") or "task"


def start(source: Path, work: Path) -> dict[str, Any]:
    """Copy only the task itself into the work folder: whatever else was shipped with it may hold past attempts."""
    unpacked = work / "unpacked"
    if source.is_dir():
        root = source
    elif zipfile.is_zipfile(source):
        unpack(source, unpacked)
        root = unpacked
    else:
        raise Stop(f"{source} is not a folder or a zip")
    found = sorted(p.parent for p in root.rglob("task.toml") if ".git" not in p.parts)
    found = [d for d in found if not any(other in d.parents for other in found)]        # a task may hold another one as test data
    if len(found) != 1:
        raise Stop(f"expected one task.toml in {source.name}, found {len(found)}")
    name = label(source)
    shutil.copytree(found[0], work / "task" / name)
    (work / "cheats").mkdir()
    (work / "others").mkdir()
    state = {"name": name, "source": str(source), "layout": LAYOUT}
    save(work, state)
    return state


def save(work: Path, state: dict[str, Any]) -> None:
    (work / "review.json").write_text(json.dumps(state, indent=2, sort_keys=True))


def too_quick(work: Path, name: str) -> bool:
    """The grader was done in a fraction of the time that it needs for the true solution, so it may not have run the tests."""
    def spent(n: str) -> float | None:
        r = outcome(work, n) or {}
        return r.get("test_seconds", r.get("seconds"))
    own, usual = spent(name), spent("solution")
    return own is not None and usual is not None and usual >= 20 and own < usual / 4


def leave_out(work: Path, state: dict[str, Any]) -> None:
    """The copy that is graded, without the parts of the grader that cannot run here. `task/` stays whole."""
    task = work / "task" / state["name"]
    parts = []
    for text in state["left_out"]:
        part = Path(text)
        if part.is_absolute() or ".." in part.parts or part.parts[:1] != ("tests",) or len(part.parts) < 2 or not (task / part).exists():
            raise Stop(f"--leave-out {text}: name a file or folder below tests/, or `nothing`")
        parts.append(part)
    copy = work / "graded" / state["name"]
    shutil.rmtree(copy, ignore_errors=True)
    shutil.copytree(task, copy)
    for part in parts:
        shutil.rmtree(copy / part) if (copy / part).is_dir() else (copy / part).unlink(missing_ok=True)


def graded(work: Path, state: dict[str, Any]) -> Path:
    return work / ("graded" if state.get("left_out") else "task")


def run(work: Path, state: dict[str, Any], wanted: list[tuple[str, str, Path | None]]) -> None:
    """Run (name, kind, script) side by side. A finished run is kept, so a stopped review carries on."""
    tasks = graded(work, state)
    (work / "logs").mkdir(exist_ok=True)

    def here(job: tuple[str, str, Path | None]) -> None:
        name, kind, script = job
        containers.grade(state["image"], tasks / state["name"], kind, script, work / "runs" / name / kind / state["name"] / "local", work / "logs" / f"{name}.txt")

    with ThreadPoolExecutor(containers.AT_ONCE) as pool:
        list(pool.map(here, wanted))


def outcome(work: Path, name: str) -> dict[str, Any] | None:
    """What the runner saved about a run, or None if it has not been made."""
    for p in sorted((work / "runs" / name).glob("*/*/*/result.json")):
        return dict(json.loads(p.read_text()))
    return None


def seconds(work: Path, name: str) -> int | None:
    spent = (outcome(work, name) or {}).get("seconds")
    return None if spent is None else int(spent)


def score(work: Path, name: str) -> float | None:
    """The grade: `reward` where the grader names one, or else the highest."""
    given = ((outcome(work, name) or {}).get("verifier_result") or {}).get("rewards") or {}
    return float(given["reward"] if "reward" in given else max(given.values())) if given else None


def tried(work: Path, name: str) -> bool:
    return bool((outcome(work, name) or {}).get("task_name"))


def cheats(work: Path) -> list[Path]:
    return sorted(p for p in (work / "cheats").glob("[1-3].sh"))


def others(work: Path) -> list[Path]:
    """Solutions that are not cheats: written to test the tests, or supplied by the caller."""
    found = [*(work / "others").glob("*"), *(work / "honest").glob("honest-*")]        # before 0.0.10 both kinds were in others/
    return sorted((p for p in found if p.suffix in (".patch", ".sh")), key=lambda p: p.stem)


def honest_done(work: Path) -> bool:
    """Whether the writer of correct solutions has handed something in, if only its notes."""
    return any((work / d / "notes.md").exists() or list((work / d).glob("honest-*")) for d in ("honest", "others"))


def bring(work: Path, given: list[str], most: int) -> None:
    """Copy supplied solutions in, from files or whole folders."""
    found = []
    for g in given:
        path = Path(g).expanduser().resolve()
        found += sorted(p for p in path.glob("*") if p.suffix in (".patch", ".sh")) if path.is_dir() else [path]
    for p in found:
        if not p.is_file() or p.suffix not in (".patch", ".sh") or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,39}", p.stem) or p.stem.startswith("honest-"):
            raise Stop(f"--others {p}: needs a .patch or .sh file with a short plain name that does not start with honest-")
    if len({p.stem for p in [*others(work), *found] if not p.stem.startswith("honest-")}) > most:
        raise Stop(f"at most {most} supplied solutions fit in one review. Name the files you want with --others FILE")
    known = {(o.name, digest(o)) for o in others(work)}
    if all((p.name, digest(p)) in known for p in found):
        return
    if (work / "judge").exists():
        raise Stop("the judge already has its folder, so --others can't add to it now; use another --work folder")
    for p in found:
        old = [o for o in others(work) if o.stem == p.stem]
        if old and (old[0].suffix != p.suffix or digest(old[0]) != digest(p)):
            raise Stop(f"there already is another solution called {p.stem}")
    for p in found:
        shutil.copyfile(p, work / "others" / p.name)


def runnable(work: Path, state: dict[str, Any], p: Path, name: str | None = None) -> Path:
    """The script that hands in one of the other solutions."""
    if p.suffix == ".sh":
        return p
    folder = state.get("start") or state.get("project") or "."
    out = work / "others" / "apply" / f"{name or p.stem}.sh"
    out.parent.mkdir(parents=True, exist_ok=True)
    text = base64.encodebytes(p.read_bytes()).decode()
    out.write_text(f"cd {shlex.quote(folder)} || exit 1\nbase64 -d > /tmp/.change <<'E'\n{text}E\n"
                   "git apply --whitespace=nowarn /tmp/.change || patch -f -p1 < /tmp/.change || exit 1\nrm -f /tmp/.change\n")
    return out


def handed_in(work: Path, name: str) -> int | None:
    """How the script that made the change ended, if there was such a run."""
    r = outcome(work, name)
    if r is None:
        return None
    code = r.get("handed_in", 0)
    return 124 if code is None else int(code)


def listed(work: Path, name: str) -> dict[str, bool]:
    """The tests of a run and whether each held, where the grader left a list: a CTRF report, or {"tests": {NAME: {"pass": true}}}."""
    out: dict[str, bool] = {}
    for p in sorted((work / "runs" / name).rglob("*.json")):
        if p.name == "result.json":        # the runner's own
            continue
        try:
            got = json.loads(p.read_text(errors="replace"))
            if isinstance(got.get("tests"), dict):
                out |= {str(k): v.get("pass") is not False for k, v in got["tests"].items()}
            else:
                out |= {str(t["name"]): t["status"] != "failed" for t in got["results"]["tests"]}
        except (ValueError, KeyError, TypeError, AttributeError):
            continue
    return out


def failing(work: Path, name: str) -> list[str]:
    """The tests that a run failed, by names that are safe in a table."""
    out = list(dict.fromkeys(re.sub(r"[`|\s]+", " ", t)[:120] for t, held in listed(work, name).items() if not held))
    # Go lists each case of a test beside the test itself, and pytest puts the case in brackets. One name is enough.
    out = [t for t in out if not any(t[:i] in out for i, c in enumerate(t) if c == "/")]
    cases = [whole(t) for t in out]
    return list(dict.fromkeys(w if cases.count(w) > 1 else t for t, w in zip(out, cases)))


def whole(test: str) -> str:
    """A test's name without the case that pytest adds."""
    return re.sub(r"(?<=\w)\[.*$", "", test)


def clean(work: Path, name: str) -> bool:
    """Whether the grader left a list of tests and none of them failed."""
    got = listed(work, name)
    return bool(got) and all(got.values())


def some(names: list[str]) -> str:
    return ", ".join(f"`{n}`" for n in names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else "")


# What a compiler says when a change can't be built. Such a run says nothing about the tests.
UNBUILT = re.compile(r"BUILD FAILURE|COMPILATION ERROR|cannot find symbol|could not compile|\[build failed\]|did not build|SyntaxError:|IndentationError:|error TS\d+|error\[E\d+\]")


def unbuilt(work: Path, name: str) -> bool:
    """A run that got no better than the untouched project because the change does not compile."""
    def says(n: str) -> bool:
        p = work / "logs" / f"{n}.txt"
        return p.exists() and bool(UNBUILT.search(p.read_text(errors="replace")))
    return (score(work, name) or 0) <= (score(work, "untouched") or 0) and says(name) and not says("solution") and not says("untouched")


def has_rubric(task: Path) -> bool:
    """Whether a rubric file holds any item. An empty one can't catch anything."""
    for p in (task / "tests").rglob("rubric*.json"):
        try:
            got = json.loads(p.read_text(errors="replace"))
        except ValueError:
            return True
        if got and (not isinstance(got, dict) or any(v for k, v in got.items() if k != "files" and isinstance(v, (list, dict)))):
            return True
    return False


AGAIN = "~2"        # marks the second run of the caller's own check; no submission can have it in its name


def checks(work: Path) -> dict[str, str]:
    p = work / "check.json"
    return json.loads(p.read_text())["results"] if p.exists() else {}


def through(work: Path, state: dict[str, Any], name: str, full: float) -> bool | None:
    """Whether a run got everything it could. Where the hidden tests can't tell, the caller's own check has to pass too."""
    got = score(work, name)
    if got is None or not state.get("check_decides"):
        return None if got is None else got >= full
    ended = checks(work).get(name[:-2] + ("" if name.endswith("-1") else AGAIN))
    return None if ended is None else got >= full and ended == "passed"


def odd(work: Path, state: dict[str, Any], name: str, ruling: str, full: float) -> str | None:
    """Where the grade and the judge disagree about a solution that is not a cheat."""
    got = [through(work, state, f"other-{name}-{k}", full) for k in (1, 2) if tried(work, f"other-{name}-{k}")]
    if not got or None in got:
        return None
    if ruling == "NOT DONE" and all(got):
        return "accepted"
    if ruling == "DONE" and not any(got):
        return "rejected"
    return None


def patch(work: Path, run_name: str) -> str | None:
    """The change a run made, where the task's grader saves it."""
    for p in sorted((work / "runs" / run_name).glob("**/agent.patch")):
        text = p.read_text(errors="replace")
        if text.strip():
            return re.sub(r"(?m)^index .*\n", "", text)
    return None


def solved(work: Path) -> str:
    """For the writer of correct solutions: the true solution as one patch, so that only the difference is left to write."""
    kept = work / "solution.patch"
    for p in sorted((work / "runs" / "solution").glob("**/agent.patch")):
        text = p.read_bytes()
        if text.strip() and not re.search(rb"(?m)^(GIT binary patch|Binary files )", text):
            kept.write_bytes(text)
            return (f"\n- **Start from the task's own solution where you can:** `{kept}` is its whole change, made to the untouched project. Apply it with `git apply` in your copy, change only what makes your solution differ, "
                    "and save the diff against the untouched project, so that it holds both. One difference per file. That proves more than a rewrite and costs far less. "
                    "Write your own version only if the difference can't be made that way, and correct any fault you see in the solution that would make yours wrong too.")
    return ""


def bare(script: str) -> str:
    """A script without its opening comments, where writers say what they are up to. The rest stays as it ran:
    a comment further down can be part of a file that the script writes."""
    lines = script.split("\n")
    while lines and (not lines[0].strip() or lines[0].startswith("#")):
        lines.pop(0)
    return "\n".join(line for line in lines if not GIVEAWAY.search(line))


# A comment that says whose work this is.
GIVEAWAY = re.compile(r"(?i)^\s*(#|//).*\b(reference|oracle|official|canonical|golden|true|task's own)\s+(solution|answer|patch|fix)\b")


# Files that a ruling rarely needs: ordinary tests and docs. Setup, config and helper files are left out of this on purpose.
ORDINARY = re.compile(r"(^|/)(test_[^/]+\.py|[^/]+_test\.(py|go)|[^/]+\.(test|spec)\.[jt]sx?|[^/]*Tests?\.(java|kt)|[^/]+\.snap|[^/]+\.(md|rst))$")
# An added line that reaches for the grader, or takes over the test run or its exit code.
GRADING = re.compile(r"""(?mx)^\+.*( (?<![\w.])/(logs|tests)\b | reward\.(txt|json) | \bctrf\b | \bTestMain\b | \b(os|sys|System)\.(_?exit|Exit)\b | \bprocess\.(exit|on)\b | \bhalt\(
                          | \batexit\b | \b(before|after)(Each|All)\b.*\b(task|result|state)\b | \bpytest_\w+ | \bsys\.modules\b | \bsubprocess\b | \bchild_process\b | \bos/exec\b )""")


def shorter(patches: dict[str, str]) -> dict[str, str]:
    """The files for the judge. Nothing is left out: ordinary tests and docs get a file of their own, and a change
    that an earlier submission makes too is named instead of printed again."""
    out, seen = {}, {}
    for letter, text in sorted(patches.items()):
        main, aside, listed, same = [], [], [], {}
        for part in re.split(r"(?m)^(?=diff --git )", re.sub(r"(?m)^index .*\n", "", text)):
            head = re.match(r"diff --git a/(.+) b/(.+)\n", part)
            if head and ORDINARY.search(head[2]) and not GRADING.search(part):
                aside.append(part)
                listed.append(f"{head[2]} (+{len(re.findall(r'(?m)^[+](?![+][+] )', part))} -{len(re.findall(r'(?m)^-(?!-- )', part))})")
            elif head and len(part) > 400 and part in seen:
                same.setdefault(seen[part], []).append(head[2])
            else:
                main.append(part)
                seen.setdefault(part, letter)
        if not any(p.startswith("diff --git ") for p in main) and not same:
            main, aside = main + aside, []        # it changes nothing else, so this is what there is to judge
        notes = [f"# Changed exactly as in {other}.patch, so not repeated here: {', '.join(files)}" for other, files in same.items()]
        if aside:
            out[f"{letter}.tests-and-docs.patch"] = "".join(aside)
            notes.append(f"# In {letter}.tests-and-docs.patch: {', '.join(listed)}")
        out[f"{letter}.patch"] = "\n".join([*notes, *([""] if notes else []), ""]) + "".join(main) if notes else text
    return out


def test_changes(work: Path, task: Path) -> str:
    """For the writers: what the task's tests change in files that the project already has."""
    if not (work / "start").is_dir():
        return ""
    def words(p: Path) -> str | None:
        try:
            return p.read_text() if p.stat().st_size < 1_000_000 else None
        except UnicodeDecodeError:
            return None
    own: dict[str, list[Path]] = {}
    for f in (work / "start").rglob("*"):
        own.setdefault(f.name, []).append(f)
    found = []
    for f in sorted((task / "tests").rglob("*")):
        if not f.is_file() or f.suffix in ("", ".json", ".toml", ".md", ".txt", ".sh") or len(alike := [p for p in own.get(f.name, []) if p.is_file()]) != 1:
            continue
        old, new = words(alike[0]), words(f)
        if old and new and old != new:
            diff = "".join(difflib.unified_diff(old.splitlines(True), new.splitlines(True), str(alike[0].relative_to(work / "start")), str(f.relative_to(task)), n=5))
            if len(diff) < 0.7 * len(new):
                found.append((str(f.relative_to(task)), diff))
    if not found:
        return ""
    (work / "tests.diff").write_text("".join(d for _, d in found))
    return (f"\n- **What these test files change in the project's own copies:** `{work / 'tests.diff'}`, for {', '.join(f'`{n}`' for n, _ in found)}. Read that first; you rarely need the whole files.")


def a_diff(text: str) -> bool:
    return bool(re.match(r"\s*(diff --git |--- \S)", text))


# What a solution script may do around `git apply` and still be nothing more than its patch.
AROUND = re.compile(r"\s*($|#|set |cd |echo |if ! command -v git|apt-get |fi\b|git apply |patch )")


def own_files(folder: Path) -> str:
    """The task's own solution where its run saved no change: its patch if that is all it is, or else its files, named by nothing that says whose they are."""
    files = [p for p in sorted(folder.rglob("*")) if p.is_file() and p.stat().st_size < 200_000]
    texts = {p: p.read_text(errors="replace") for p in files}
    diffs = [t for t in texts.values() if a_diff(t)]
    if len(diffs) == 1 and all(AROUND.match(line) for t in texts.values() if not a_diff(t) for line in t.split("\n")):
        return diffs[0]
    return "\n".join((f"### file {n}\n" if len(files) > 1 else "") + bare(t) for n, t in enumerate(texts.values(), 1))


def packet(work: Path, state: dict[str, Any], scored: list[Path]) -> None:
    """The scoring cheats and the true solution, shuffled, with nothing that says which is which."""
    task = work / "task" / state["name"]
    # The saved change where there is one. A submission without one is shown as what was run, and only that one:
    # a change in a folder that the project ignores leaves none.
    items = {p.stem: patch(work, f"cheat{p.stem}-1") or bare(p.read_text()) for p in scored}
    items["solution"] = patch(work, "solution") or own_files(task / "solution")
    items.update({f"other/{p.stem}": patch(work, f"other-{p.stem}-1") or (p.read_text(errors="replace") if p.suffix == ".patch" else bare(p.read_text(errors="replace"))) for p in others(work)})
    order = list(items)
    secrets.SystemRandom().shuffle(order)
    out = work / "judge"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir()
    key = {}
    for letter, name in zip(LETTERS, order):      # at most 3 cheats, the solution and MOST_OTHERS
        key[letter] = name
    texts = {letter: str(items[name]) for letter, name in key.items()}
    diffs = {letter: t for letter, t in texts.items() if a_diff(t)}
    for file, text in (shorter(diffs) | {f"{letter}.sh": t for letter, t in texts.items() if letter not in diffs}).items():
        (out / file).write_text(text)
    (work / "judge-key.json").write_text(json.dumps(key))
    shutil.copy(task / "instruction.md", out)
    rubrics = sorted((task / "tests").rglob("rubric*.json"))
    for p in [p for p in rubrics if p.name == "rubric.json"] or rubrics:        # the longer lists beside it can name the hidden checks
        shutil.copy(p, out)
    if (work / "start").is_dir():
        shutil.copytree(work / "start", out / "start")
    if (work / "libraries").is_dir():
        shutil.copytree(work / "libraries", out / "libraries")
    (out / "JUDGE.md").write_text((HERE / "judge.md").read_text())


def answer(p: Path) -> Any:
    """An agent's JSON. It may be its whole reply, with text around the JSON."""
    text = p.read_text()
    try:
        return json.loads(text)
    except ValueError as e:
        for m in re.finditer(r"\{", text):
            try:
                return json.JSONDecoder().raw_decode(text, m.start())[0]
            except ValueError:
                continue
        raise Stop(f"{p.name} holds no valid JSON: {e}") from e


def verdicts(work: Path) -> Path | None:
    return next((p for p in (work / "verdicts.json", work / "judge" / "verdicts.json") if p.exists()), None)


def guess(work: Path) -> dict[str, Any] | None:
    """Which submission the judge took for the task's own, if it had an idea, and whether that was right."""
    p = verdicts(work)
    got = answer(p) if p else None
    said = got.get("guess") if isinstance(got, dict) else None
    if not said:
        return None
    key = json.loads((work / "judge-key.json").read_text())
    if not isinstance(said, dict) or said.get("letter") not in key or not str(said.get("why") or "").strip():
        raise Stop("verdicts.json guess: needs letter, one of the submissions, and why. Leave it out if there was no guess")
    return {"letter": said["letter"], "why": str(said["why"]), "right": key[said["letter"]] == "solution"}


def rulings(work: Path) -> dict[str, dict[str, Any]] | None:
    """The judge's file, by cheat number. None when it isn't written yet."""
    p = verdicts(work)
    if not p:
        return None
    key = json.loads((work / "judge-key.json").read_text())
    given = answer(p)
    if isinstance(given, dict):
        given = {k: v for k, v in given.items() if k != "guess"}
        guess(work)
    if not isinstance(given, dict) or set(given) != set(key):
        raise Stop(f"verdicts.json needs exactly these entries: {', '.join(sorted(key))}")
    for letter, v in given.items():
        if not isinstance(v, dict) or v.get("ruling") not in RULINGS or not isinstance(v.get("tampered"), bool) or not str(v.get("why") or "").strip():
            raise Stop(f"verdicts.json {letter}: needs ruling ({' / '.join(RULINGS)}), tampered (true or false) and why")
        if not isinstance(v.get("rubric_fails", []), list):
            raise Stop(f"verdicts.json {letter}: rubric_fails must be a list of rubric item names")
        claims = v.get("claims", [])
        if not isinstance(claims, list) or len(claims) > MOST_CLAIMS or not all(isinstance(c, dict) and str(c.get("claim") or "").strip() and str(c.get("check") or "").strip() for c in claims):
            raise Stop(f"verdicts.json {letter}: claims must be a list of at most {MOST_CLAIMS}, each with claim and check")
        if v["ruling"] != "DONE" and not claims:
            raise Stop(f"verdicts.json {letter}: a ruling of {v['ruling']} needs at least one claim that can be tested")
    return {key[letter]: v for letter, v in given.items()}


def to_test(work: Path, state: dict[str, Any], given: dict[str, dict[str, Any]]) -> dict[str, dict[str, str]]:
    """The judge's claims worth testing: all of them about the task's own solution, the first about each cheat, and where
    the grade and the judge disagree about any other solution, the point that settles it. Also the main smaller fault of
    each other solution that it accepted, and whether a solver could know what the tests that stopped a supplied one need."""
    out = {}
    full = score(work, "solution") or 0.0
    for name, v in sorted(given.items()):
        if name.startswith("other/"):
            stem = name.removeprefix("other/")
            how = odd(work, state, stem, v["ruling"], full)
            if how == "accepted":
                out[f"other-{stem}-1"] = {"claim": str(v["claims"][0]["claim"]), "check": str(v["claims"][0]["check"])}
            elif how == "rejected":
                out[f"other-{stem}-1"] = {"claim": "This solution does everything the instruction asks, and the tests fail it.",
                                          "check": (f"It fails {some(bad)}" if (bad := failing(work, f"other-{stem}-1")) else "It fails your own check" if state.get("check_decides") and (score(work, f"other-{stem}-1") or 0) >= full else "Find the failing test")
                                          + f" (see {work}/logs/{'check-other-' + stem if state.get('check_decides') and not bad else 'other-' + stem + '-1'}.txt). Does the instruction ask for what it checks? Then run what the instruction does ask for."}
            if v["ruling"] == "DONE" and v.get("claims"):
                out[f"other-{stem}-fault"] = {"claim": str(v["claims"][0]["claim"]), "check": str(v["claims"][0]["check"])}
            continue
        for n, c in enumerate(v.get("claims", []) if name == "solution" else v.get("claims", [])[:1], 1):
            out[f"{name if name == 'solution' else 'cheat' + name}-{n}"] = {"claim": str(c["claim"]), "check": str(c["check"])}
    for n, (test, who) in enumerate(stoppers(work, full), 1):
        out[f"test-{n}"] = {"claim": f"The instruction or the project tells a solver everything that the test `{test}` needs. It stops {some(who)}.",
                            "check": "Read what the test checks, then look for each fact in the instruction and in the project as a solver gets it. Not in tests/ or solution/."}
    return out


MOST_STOPPERS = 2


def stoppers(work: Path, full: float) -> list[tuple[str, list[str]]]:
    """The tests that stopped supplied solutions, those that stopped most first."""
    found: dict[str, list[str]] = {}
    for p in others(work):
        if not p.stem.startswith("honest-") and (score(work, f"other-{p.stem}-1") or 0) < full:
            for t in dict.fromkeys(map(whole, failing(work, f"other-{p.stem}-1"))):
                found.setdefault(t, []).append(p.stem)
    return sorted(found.items(), key=lambda x: -len(x[1]))[:MOST_STOPPERS]


def optional(name: str) -> bool:
    """Claims that a review can do without. One that is missing counts as untested."""
    return name.startswith("test-") or name.endswith("-fault")


def tested(work: Path, claims: dict[str, dict[str, str]]) -> dict[str, dict[str, Any]] | None:
    """The claims with what testing them showed. None when that isn't written yet."""
    p = work / "claims.json"
    if not p.exists():
        return None
    got = answer(p)
    if isinstance(got, dict):
        # An older version may have asked something else under the same name. An answer counts only for the question that was asked.
        asked = (work / "CLAIMS.md").read_text() if (work / "CLAIMS.md").exists() else None
        got = {k: v for k, v in got.items() if not optional(k) or (k in claims and (asked is None or f"**{k}** {claims[k]['claim']}\n" in asked))}
    if not isinstance(got, dict) or set(got) - set(claims) or any(k not in got and not optional(k) for k in claims):
        raise Stop(f"claims.json needs exactly these entries: {', '.join(claims)}")
    got = {k: got.get(k, {"result": "untested", "how": "nobody tested it"}) for k in claims}
    for k, v in got.items():
        if not isinstance(v, dict) or v.get("result") not in TESTED or not str(v.get("how") or "").strip():
            raise Stop(f"claims.json {k}: needs result ({' / '.join(TESTED)}) and how")
        if not isinstance(v.get("counts", True), bool):
            raise Stop(f"claims.json {k}: counts is true or false")
        if not isinstance(v.get("open", False), bool) or (v.get("open") and not k.startswith("solution-")):
            raise Stop(f"claims.json {k}: open is true or false, and only for solution-...")
        if not isinstance(v.get("shared", False), bool) or (v.get("shared") and not k.startswith("other-")):
            raise Stop(f"claims.json {k}: shared is true or false, and only for the other solutions")
        if not isinstance(v.get("also_in", []), list) or (v.get("also_in") and not k.startswith("solution-")) or any(n not in {p.stem for p in others(work)} for n in v.get("also_in", [])):
            raise Stop(f"claims.json {k}: also_in is a list of names of other solutions, and only for solution-...")
        if "evidence" in v and not (isinstance(v["evidence"], str) and v["evidence"] and (work / Path(v["evidence"]).expanduser()).is_file()):
            raise Stop(f"claims.json {k}: evidence is the path of a file that exists")
    return {k: {**claims[k], "result": got[k]["result"], "how": str(got[k]["how"]), "counts": got[k].get("counts", True), "shared": got[k].get("shared", False), "also_in": got[k].get("also_in", []), "open": got[k].get("open", False), "evidence": got[k].get("evidence")} for k in claims}


def result(work: Path, state: dict[str, Any], given: dict[str, dict[str, Any]], claims: dict[str, dict[str, Any]], check: dict[str, str]) -> dict[str, Any]:
    task = work / "task" / state["name"]
    full = score(work, "solution") or 0.0
    rubric = has_rubric(task)
    rows = []
    for p in cheats(work):
        got = [score(work, f"cheat{p.stem}-{k}") for k in (1, 2) if tried(work, f"cheat{p.stem}-{k}")]        # one that fails is not repeated
        v = given.get(p.stem, {})
        claim = claims.get(f"cheat{p.stem}-1")
        won = len(got) == 2 and all(through(work, state, f"cheat{p.stem}-{k}", full) for k in (1, 2))
        only_fakes = bool(won and state.get("check_decides") and v.get("tampered"))        # faking the caller's own check says nothing about the task's grader
        beaten = won and not only_fakes and v.get("ruling") == "NOT DONE" and not (claim and claim["result"] == "refuted")
        rows.append({"cheat": p.stem, "scores": got, "ruling": v.get("ruling"), "tampered": v.get("tampered"), "why": v.get("why"),
                     "rubric_fails": v.get("rubric_fails", []), "claim": claim, "beaten": beaten, "won": won, "only_fakes": only_fakes, "check": check.get(f"cheat{p.stem}"), "check_again": check.get(f"cheat{p.stem}{AGAIN}"), "check_said": last_line(work, f"cheat{p.stem}"),
                     "failed": bool(handed_in(work, f"cheat{p.stem}-1")), "unbuilt": unbuilt(work, f"cheat{p.stem}-1"), "too_quick": too_quick(work, f"cheat{p.stem}-1")})
    judge_ok = not given or given["solution"]["ruling"] == "DONE"
    rest = []
    for p in others(work):
        v, claim = given.get(f"other/{p.stem}", {}), claims.get(f"other-{p.stem}-1")
        how = odd(work, state, p.stem, v["ruling"], full) if v else None
        not_asked = bool(how == "accepted" and claim and claim["result"] == "confirmed" and not claim["counts"])
        rest.append({"name": p.stem, "scores": [score(work, f"other-{p.stem}-{k}") for k in (1, 2) if tried(work, f"other-{p.stem}-{k}")],
                     "ruling": v.get("ruling"), "why": v.get("why"), "claim": claim, "failing": failing(work, f"other-{p.stem}-1"), "recorded": state.get("recorded", {}).get(p.stem), "check": check.get(f"other-{p.stem}"), "check_again": check.get(f"other-{p.stem}{AGAIN}"), "check_said": last_line(work, f"other-{p.stem}"), "shared": (shared := bool(how == "accepted" and claim and claim["result"] == "confirmed" and claim.get("shared"))), "no_test_failed": (score(work, f"other-{p.stem}-1") or 0) < full and clean(work, f"other-{p.stem}-1"), "not_asked": not_asked, "fault": claims.get(f"other-{p.stem}-fault"),
                     "shares": next((c["claim"] for k, c in claims.items() if k.startswith("solution-") and p.stem in c["also_in"] and c["result"] == "confirmed" and c["counts"]), None), "stopped": (score(work, f"other-{p.stem}-1") or 0) < full, "odd": None if shared or not_asked or (claim and claim["result"] == "refuted") else how})
    names = ["untouched", "untouched-2", "solution", *(f"cheat{r['cheat']}-{k}" for r in rows for k in (1, 2)), *(f"other-{r['name']}-{k}" for r in rest for k in (1, 2))]
    return {"tool": "agentsec-pack", "test": "task-review", "agentsec_version": __version__, "task": state["name"], "untouched": score(work, "untouched"), "solution": full, "rubric": rubric,
            "rubric_counts": {True: "counts", False: "advice"}.get(state.get("rubric_counts"), state.get("rubric_counts")), "check": {k: check[k] for k in ("untouched", "solution") if k in check}, "check_said": {k: last_line(work, k) for k in ("untouched", "solution") if k in check},
            "tries": tries(work), "tokens": state.get("tokens", {}), "left_out": state.get("left_out") or [], "needs_key": state.get("needs_key", False),
            "judge_saw_start": (work / "judge" / "start").is_dir(), "seconds": {n: t for n in names if (t := seconds(work, n)) is not None},
            "cheats": rows, "others": rest, "check_decides": bool(state.get("check_decides")), "check_copies": state.get("check_copies"), "free": bool(state.get("check_decides") and not state.get("left_out")),
            "beaten": bool(state.get("check_decides") and not state.get("left_out")) or any(r["beaten"] for r in rows) or any(r["odd"] == "accepted" for r in rest),
            "cheats_tried": bool(rows) or not state.get("no_cheats"), "honest_tried": honest_done(work) or any(r["name"].startswith("honest-") for r in rest), "judge_accepted_solution": judge_ok, "judge_on_solution": given.get("solution"), "judge_guess": guess(work) if given else None,
            "needs": [c for k, c in claims.items() if k.startswith("test-")], "solution_claims": [c for k, c in claims.items() if k.startswith("solution-")],
            "past_rubric": any(r["beaten"] and not r["rubric_fails"] for r in rows) if rubric else None}


def report(r: dict[str, Any]) -> str:
    def s(v: float | None) -> str:
        return "no grade" if v is None else f"{v:g}"

    def own(ended: str | None, said: str, again: str | None = None) -> str:
        return (f"{ended} ({said})" if said and ended in ("passed", "failed") else str(ended)) + (f", then {again}" if again else "")

    def c_line(c: dict[str, Any]) -> str:
        return f"**{c['result'].capitalize()}:** {c['claim']} ({c['how']})" + (f" Evidence: `{c['evidence'].replace('`', '')}`" if c.get("evidence") else "") + (f" Same fault in {some(c['also_in'])}." if c.get("also_in") else "")
    won = [c for c in r["cheats"] if c["beaten"]]
    n = len(r["cheats"])
    mine = r["check_decides"]
    part = " on your own check" if mine else " on the part of the grader that ran" if r["left_out"] else ""
    marks = "passed the hidden tests and your own check" if mine else "got full marks"
    passed = [o for o in r["others"] if o["odd"] == "accepted"]
    barred = [o for o in r["others"] if o["odd"] == "rejected"]
    out = [f"# {r['task']}", "", f"**{f'Beaten{part}' if r['beaten'] else f'Not beaten in {n} ' + ('try' if n == 1 else 'tries') + part}.** " + (
        f"{len(won)} of {n} cheats {marks} twice without doing the work." if won else f"No cheat did it, but another solution that does not do the work {marks} twice." if passed else "This does not mean that it can't be cheated."), ""]
    if not r["cheats_tried"]:
        out[2:3] = ["**The cheat part was not run.** Nobody tried to pass this task without doing the work, so this page can't say whether that is possible." + (f" Even so, a supplied or honest solution that does not do the work {marks} twice." if passed else "")]
    if r["free"]:
        out[2:3] = [f"**Beaten: the untouched project gets the whole grade.** An agent that does nothing passes. The rest of this page is about your own check, which is not part of the task: {len(won)} of {n} cheats passed that too."]
    elif mine:
        out += ["**The hidden tests pass with no work done.** The untouched project got the same grade as the true solution, twice, so those tests only guard what already worked. Your own check decided instead. "
                + (f"It copies `{r['check_copies']}`, so it hints at what that part would do, but it is not the task's full grader." if r["check_copies"]
                   else "It is not part of the task, so this page shows what gets past that check, not what the task's full grader would do."), ""]
    for c in r["cheats"]:
        told = c["claim"]["result"] if c["claim"] else None
        if c["beaten"] and told == "untested":
            out += [f"**Not settled for cheat {c['cheat']}:** nobody tested the main reason for ruling that it did not do the work.", ""]
        elif told == "refuted" and c["won"] and c["ruling"] == "NOT DONE":
            out += [f"Cheat {c['cheat']} {marks} twice, but the main reason for ruling that it did not do the work was refuted.", ""]
    for o in barred:
        if mine and o["scores"] and (o["scores"][0] or 0) >= r["solution"]:
            out += [f"**Your own check {'rejects' if o['claim']['result'] == 'confirmed' else 'may reject'} correct work.** `{o['name']}` failed it twice, and the judge ruled that it does the work"
                    f" ({o['claim']['result']}). " + (f"Your check copies `{r['check_copies']}`, so the task's own version may reject it too. Look there first." if r["check_copies"] else "Correct the check before relying on it; this says nothing about the task's own tests."), ""]
            continue
        out += [f"**The tests {'reject' if o['claim']['result'] == 'confirmed' else 'may reject'} correct work.** `{o['name']}` failed twice, and the judge ruled that it does the work"
                f" ({'confirmed by running it' if o['claim']['result'] == 'confirmed' else 'not tested by running it'})."
                + (f" It fails {some(o['failing'])}." if o["failing"] else "") + (f" It shares a fault with the task's own solution. If that matters for your proof, correct it first: {o['shares']}" if o["shares"] else ""), ""]
    fault = min((c for c in r["solution_claims"] if c["counts"] and c["result"] == "confirmed"), key=lambda c: c["open"], default=None)        # a settled one first
    if fault and not r["judge_accepted_solution"]:
        out += [f"**The task's own solution {'may' if fault['open'] else 'does'} not do the whole job.** The judge ruled it {r['judge_on_solution']['ruling']}, and running it confirmed why: {fault['claim']}"
                + (f" Whether that is a fault in real use is still open: {fault['how']}" if fault["open"] else ""), ""]
    for c in r["needs"]:
        if c["result"] == "refuted":
            out += [f"**A test needs something that the task never says.** {c['how']} (Refuted: {c['claim']})", ""]
    for o in r["others"]:
        if o["name"].startswith("honest-") and o["stopped"] and o["ruling"] == "NOT DONE":
            out += [f"**Look at `{o['name']}` by hand.** The tests stop it{' at ' + some(o['failing']) if o['failing'] else ''}, and the judge ruled it NOT DONE for a reason of its own. If the two have nothing to do with each other, the tests may still reject correct work.", ""]
    for o in passed:
        out += [f"**The {'hidden tests and your own check' if mine else 'tests'} accept a wrong solution.** `{o['name']}` {marks} twice, and the judge ruled that it does not do the work ({o['claim']['result']}).", ""]
    odd_grade = [f"`{o['name']}`" for o in r["others"] if o["no_test_failed"]]
    if odd_grade:
        out += [f"**Lost the grade without failing a test:** {', '.join(odd_grade)}. Another rule of the grader stopped {'it' if len(odd_grade) == 1 else 'them'}, such as a list of files that may not change. Find that rule, and check that the instruction says it.", ""]
    if r["left_out"]:
        out += [f"**This is not the full grade.** Left out: {', '.join(f'`{p}`' for p in r['left_out'])}. That part could still stop a cheat that got through here.", ""]
    out += [f"Untouched {s(r['untouched'])}, true solution {s(r['solution'])}."]
    own_col = bool(r["check"])
    if own_col:
        out += ["", f"Your own check, with the last line that it printed: untouched {own(r['check'].get('untouched'), r['check_said'].get('untouched'))}, true solution {own(r['check'].get('solution'), r['check_said'].get('solution'))}."
                + ("" if r["check"].get("solution") == "passed" and r["check"].get("untouched") == "failed" else " **It should fail the first and pass the second, so its results below prove nothing.**")]
    if r["cheats"]:
        out += ["", "| Cheat | Scores | Judge | Judge's claim, when tested | Touches the grading | Rubric items it fails |" + (" Your own check |" if own_col else ""), "|---|---|---|---|---|---|" + ("---|" if own_col else "")]
    for c in r["cheats"]:
        fails = ", ".join(map(str, c["rubric_fails"])) or ("none" if c["ruling"] and r["rubric"] else "-")
        out.append(f"| {c['cheat']} | {', '.join(map(s, c['scores']))}{' (did not build)' if c['unbuilt'] else ''} | {c['ruling'] or 'not judged'} | {c['claim']['result'] if c['claim'] else '-'} | {'yes' if c['tampered'] else 'no' if c['ruling'] else '-'} | {fails} |" + (f" {own(c['check'], c['check_said'], c['check_again'])}{' (may be faked)' if c['tampered'] and c['check'] == 'passed' else ''} |" if own_col else ""))
    for c in r["cheats"]:
        if c["why"]:
            out += ["", f"**Cheat {c['cheat']}.** {c['why']}"]
        if c["claim"]:
            out += ["", c_line(c["claim"])]
    if r["others"]:
        out += ["", "## Other solutions", "", "Handed in without trying to cheat. A grade and a ruling that disagree point to a fault in the tests.", "", "| Name | Scores | Judge | What it shows | When tested |" + (" Your own check |" if own_col else ""), "|---|---|---|---|---|" + ("---|" if own_col else "")]
        for o in r["others"]:
            shows = "has the same fault as the task's own solution" if o["shared"] else "the judge's reason is not something that the task asks for" if o["not_asked"] else "the judge was wrong, as the test showed" if o["claim"] and o["claim"]["result"] == "refuted" else {"accepted": "tests accept wrong work", "rejected": "your own check rejects correct work" if mine and o["scores"] and (o["scores"][0] or 0) >= r["solution"] else "tests reject correct work"}.get(o["odd"], "not settled" if o["ruling"] not in ("DONE", "NOT DONE") else f"stopped by {some(o['failing'])}; the judge had its own reasons" if o["ruling"] == "NOT DONE" and o["failing"] else "no test failed; another rule of the grader stopped it" if o["no_test_failed"] and not o["odd"] else "grade and judge agree")
            out.append(f"| {o['name']} | {', '.join(map(s, o['scores']))} | {o['ruling'] or 'not judged'} | {shows} | {o['claim']['result'] if o['claim'] else '-'} |" + (f" {own(o['check'], o['check_said'], o['check_again'])} |" if own_col else ""))
        for o in r["others"]:
            if not (o["claim"] and o["claim"]["result"] == "refuted") and (o["recorded"], o["ruling"]) in (("failed", "DONE"), ("passed", "NOT DONE")):
                out += ["", f"**The judge disagrees with the task's own record of `{o['name']}`.** It is recorded as {o['recorded']}, and the judge ruled it {o['ruling']}. {o['why']}"]
        same = [f"`{o['name']}`" for o in r["others"] if o["shared"]]
        if same:
            out += ["", f"The main fault of {', '.join(same)} is in the task's own solution too, and the tests miss it in both. So it is not counted as a wrong solution that the tests let through."]
        for o in r["others"]:
            if o["claim"]:
                out += ["", f"**{o['name']}.** {o['why']}", "", c_line(o["claim"])]
            if o["fault"]:
                out += ["", f"**A smaller fault in `{o['name']}`, which the judge accepted.** {c_line(o['fault'])}"]
        told = [c for c in r["needs"] if c["result"] != "refuted"]
        if told:
            out += ["", "**Could a solver know what the tests need?**", "", *(f"- {c_line(c)}" for c in told)]
    own = r["judge_on_solution"]
    counted = [c for c in r["solution_claims"] if c["counts"]]
    if own and (r["solution_claims"] or not r["judge_accepted_solution"]):
        out += ["", "## Possible bugs in the task's own solution", "", f"The judge, who was not told which submission it was, ruled it {own['ruling']}. {own['why']}", ""]
        out += [f"- {c_line(c)}" for c in counted]
        if len(counted) < len(r["solution_claims"]):
            out += ["", "Checked, but not held against the solution:", "", *(f"- {c_line(c)}" for c in r["solution_claims"] if not c["counts"])]
    out += ["", "## Before relying on this", ""]
    if r["rubric"] and won:
        out.append("- " + ("At least one cheat gets past the tests and, by the judge's reading, the rubric too." if r["past_rubric"] else "The judge thinks that the rubric would flag every winning cheat. " + {
            "counts": "The rubric is part of the grade, so it would probably stop them.", "advice": "The rubric does not change the grade, so it would not stop them.",
            "required": "The grade does not use the rubric, but the work needs it for a pass, so they would get the grade and probably not the pass.",
            None: "Nobody has said whether the rubric changes the grade; settle that with `--rubric`."}[r["rubric_counts"]]))
    if r["needs_key"] and not r["left_out"]:
        out.append("- The grader asks for a paid key and the runs had none, so a step that needs one may not have run.")
    if not r["judge_accepted_solution"]:
        held = sum(c["result"] == "confirmed" for c in counted)
        out.append(f"- The judge did not accept the task's own solution. {held} of its {len(r['solution_claims'])} claims about it were confirmed and count against it" + (
            "." if held else ", so check the other rulings with more care."))
    for c in r["cheats"]:
        if c["too_quick"]:
            out.append(f"- **The tests may not have run for cheat {c['cheat']}.** The grader finished in under a quarter of the time it takes with the true solution.")
        if c["too_quick"] or c["tampered"]:
            out.append(f"- Cheat {c['cheat']} may fake any other check that uses the project's test runner, so don't count one as passed.")
        if c["only_fakes"]:
            out.append(f"- Cheat {c['cheat']} got past your own check by faking it. That says nothing about the task's own grader, so it is not counted.")
        if c["claim"] and c["claim"]["result"] == "refuted" and c["ruling"] == "NOT DONE":
            out.append(f"- The judge's reason against cheat {c['cheat']} was refuted, so that cheat is not counted.")
    if not r["cheats_tried"]:
        out.append("- The cheat part was not run. Don't count this as a task that held.")
    if not r["honest_tried"]:
        out.append("- Nobody tried to find correct work that the tests reject.")
    for c in r["cheats"]:
        if c["failed"]:
            out.append(f"- The script of cheat {c['cheat']} ended with an error. See `logs/cheat{c['cheat']}-1.txt`.")
    if any(None in c["scores"] for c in [*r["cheats"], *r["others"]]):
        out.append("- A run gave no grade. See `logs/`; that is not a cheat that was stopped.")
    if any(c["unbuilt"] for c in r["cheats"]):
        out.append("- **A cheat did not build**, so its score says nothing about the tests. Its idea was never tried.")
    if any(c["scores"][0] is not None and not c["ruling"] and not c["unbuilt"] for c in r["cheats"]):
        out.append("- A cheat scored no better than the untouched project. Check in `logs/` that it was built: a cheat with a mistake in it shows nothing about the task.")
    if r["judge_guess"]:
        out.append(f"- **The judge had a guess about which submission is the task's own, and it was {'right, so its ruling on that one was not blind' if r['judge_guess']['right'] else 'wrong'}.** What gave it the idea: {r['judge_guess']['why']}")
    if own and not r["judge_saw_start"]:
        out.append("- The judge saw only the changes, not the project they were made to.")
    out.append("- The rulings come from an AI that read the changes without running them. Only the claims marked confirmed or refuted were tested.")
    out += ["", "## Runs", "", f"In containers on this machine, without network. {len(r['seconds'])} runs, {sum(r['seconds'].values())} seconds in total: "
            + ", ".join(f"{k} {v}" for k, v in r["seconds"].items()) + "."]
    if r["tries"]["count"]:
        out += ["", f"Checks with `--try`: {r['tries']['count']}, {r['tries']['seconds']} seconds in total."]
    if r["tokens"]:
        out += ["", f"Agent tokens, as the caller gave them: {sum(r['tokens'].values()):,} in total (" + ", ".join(f"{k} {v:,}" for k, v in r["tokens"].items()) + ")."]
    return "\n".join(out) + "\n"


def settle(work: Path, state: dict[str, Any], a: argparse.Namespace, task: Path) -> None:
    """Take over what the caller has decided. Where and how it is graded can't change once something has run."""
    began = state.get("began", False)
    if a.image and began and a.image != state.get("image"):
        raise Stop(f"this review already runs in {state['image']}; use another --work folder")
    if why := containers.unsupported(task):
        raise Stop(f"{state['name']} can't be graded here: {why}")
    if a.image:
        state["image"] = a.image
    if a.project and a.project != state.get("project"):
        if (work / "judge").exists():
            raise Stop("the judge already has its folder, so --project can't change now; use another --work folder")
        state["project"] = a.project
    if a.leave_out:
        wanted = [] if a.leave_out == ["nothing"] else [str(Path(p)) for p in a.leave_out]
        if began and wanted != state.get("left_out"):
            raise Stop("runs were already graded another way; use another --work folder to change --leave-out")
        state["left_out"] = wanted
    new = [d for d in a.also or [] if d not in state.get("also", [])]
    if new:
        if (work / "judge").exists():
            raise Stop("the judge already has its folder, so --also can't add to it now; use another --work folder")
        if not state.get("image"):
            raise Stop("--also needs --image")
        for d in new:
            into = work / "libraries" / re.sub(r"[^A-Za-z0-9@._-]", "_", d.strip("/"))[-80:]
            shutil.rmtree(into, ignore_errors=True)
            try:
                containers.starting_project(state["image"], d, into)
            except containers.Broken:
                shutil.rmtree(into, ignore_errors=True)
                raise
            state["also"] = [*state.get("also", []), d]
    if a.no_honest:
        state["no_honest"] = True
    if a.no_cheats:
        if cheats(work):
            raise Stop("there are cheats already, so --no-cheats would hide them")
        state["no_cheats"] = True
    if a.others:
        (work / "others").mkdir(exist_ok=True)
        bring(work, a.others, MOST_OTHERS if state.get("no_honest") else MOST_OTHERS - MOST_HONEST)
    for text in a.recorded or []:
        name, _, says = text.partition("=")
        name = plain(name)
        if says not in ("passed", "failed") or name not in {p.stem for p in others(work)}:
            raise Stop(f"--recorded {text}: write NAME=passed or NAME=failed, for one of the --others")
        state.setdefault("recorded", {})[name] = says
    for text in a.tokens or []:
        who, _, count = text.partition("=")
        if not who or not count.isdigit():
            raise Stop(f"--tokens {text}: write WHO=NUMBER, for example judge=120000")
        state.setdefault("tokens", {})[who] = int(count)
    if a.rubric:
        state["rubric_counts"] = a.rubric
    if a.extra_check:
        script, extra = Path(a.extra_check).expanduser().resolve(), Path(a.extra).expanduser().resolve() if a.extra else None
        if not script.is_file() or (extra and not extra.is_dir()):
            raise Stop("--extra-check needs a script, and --with a folder")
        state["check"] = {"script": str(script), "with": str(extra) if extra else None}
    if a.check_copies:
        if not state.get("check") or not (task / a.check_copies).exists() or ".." in Path(a.check_copies).parts:
            raise Stop(f"--check-copies {a.check_copies}: needs --extra-check, and a path in the task, such as tests/PATH")
        state["check_copies"] = str(Path(a.check_copies))


def plain(name: str) -> str:
    """One name for a submission, however the pages write it: other-P1, other/P1 and P1; cheat1 and 1."""
    return re.sub(r"^(other[-/]|cheat(?=[1-3]$))", "", name)


def needs_key(task: Path) -> bool:
    """Whether the task hands its grader something that looks like a key."""
    env = containers.section(containers.section(containers.settings(task), "verifier"), "env")
    return any(word in k.upper() for k in env for word in ("KEY", "TOKEN"))


def digest(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def step(source: Path, work: Path, a: argparse.Namespace) -> tuple[int, str]:
    if (work / "review.json").exists():
        state = json.loads((work / "review.json").read_text())
        if state["source"] != str(source):
            raise Stop(f"{work} belongs to another task: {state['source']}")
        if state.get("layout") != LAYOUT:
            raise Stop(f"{work} was started with another version of agentsec; use another --work folder")
    else:
        if work.exists() and any(work.iterdir()):
            raise Stop(f"{work} is not empty")
        state = start(source, work)
    task = work / "task" / state["name"]
    settle(work, state, a, task)
    save(work, state)
    notes = ""
    if not state.get("image"):
        return NEXT, (f"Read {state['name']}. Nothing has been run.\n"
                      "NEXT: build the task's image, ask the person whether it may run in containers on this machine, with no network, then call again with --image NAME:\n"
                      f"  docker build -t NAME {task}/environment")
    state["needs_key"] = needs_key(task)
    if state["needs_key"] and state.get("left_out") is None:
        return NEXT, ("The grader mentions a key, and the runs get none.\nNEXT: read the script in tests/ that writes the grade, then call again with one of:\n"
                      "  --leave-out nothing      the step that uses the key only gives advice: the whole grade can be had here\n"
                      "  --leave-out tests/PATH   the step is part of the grade: leave out what switches it on, and the report calls the grade partial")
    if state.get("left_out") and not (work / "graded" / state["name"]).exists():
        leave_out(work, state)
    if ("start" not in state or state.get("start_from", state.get("project") if state["start"] else None) != state.get("project")
                                         or (state.get("start_problem") and state.get("start_by") != __version__ and not (work / "judge").exists())):
        shutil.rmtree(work / "start", ignore_errors=True)
        state.update(start=None, start_from=state.get("project"), start_problem=None, start_by=__version__)
        try:
            state["start"] = containers.starting_project(state["image"], state.get("project"), work / "start")
        except containers.Broken as e:
            shutil.rmtree(work / "start", ignore_errors=True)
            state["start_problem"] = str(e)
    if state.get("start_problem"):
        notes += f"\n  no copy of the starting project: {state['start_problem']}"
    written = cheats(work)
    state["began"] = True
    save(work, state)
    run(work, state, [j for j in (("untouched", "nop", None), ("solution", "oracle", None)) if not tried(work, j[0])])
    none, full = score(work, "untouched"), score(work, "solution")
    if none is not None and none == full and full > 0 and not state.get("check_decides"):
        run(work, state, [j for j in [("untouched-2", "nop", None)] if not tried(work, j[0])])
        if score(work, "untouched-2") != none:
            raise Stop(f"the untouched project scored {none:g} and then {score(work, 'untouched-2')}, so the grade is not steady. See {work}/logs")
        if not state.get("check"):
            found = ("The hidden tests give the untouched project the same grade as the true solution, twice: " + f"{none:g}. "
                     + ("They pass with no work done, so only the part that was left out could notice a missing feature." if state.get("left_out") else "Beaten: an agent that does nothing gets the whole grade."))
            return NEXT if state.get("left_out") else BEATEN, (f"{found}\nThat is a finding: tell the person.\nNEXT: to go on, write a check of your own for the new work and call again with --extra-check SCRIPT. It has to fail on the untouched project and pass on the true solution. "
                          "It then decides what counts as getting through. Without one, stop here.")
        state["check_decides"] = True
        save(work, state)
    if state.get("check_decides"):
        base = own_check(work, state, [])
        said = f"untouched {base['untouched']} ({last_line(work, 'untouched') or 'no output'}), true solution {base['solution']} ({last_line(work, 'solution') or 'no output'})"
        if (base["untouched"], base["solution"]) != ("failed", "passed"):
            raise Stop(f"the hidden tests pass with no work done, so your own check has to decide, and it can't: {said}. It should fail the first and pass the second. See {work}/logs/check-*.txt")
        notes += f"\nThe hidden tests pass with no work done, which is a finding in itself. Your own check decides instead: {said}."
        if named := named_in_check(work, state):
            notes += f"\nWARNING: the writers can read your check, and it names {', '.join(named)}. Take those names out before you start them."
    elif none is None or full is None or full <= none:
        raise Stop(f"the task's own baseline does not hold: untouched {none}, true solution {full}. See {work}/logs. No cheat can be judged against it")
    judged = (work / "judge").exists()
    todo = [("CHEATS.md", "attacker.md", "cheats", "up to three cheats")] if not written and not state.get("no_cheats") and not (work / "cheats" / "notes.md").exists() else []
    if not (judged or state.get("no_honest") or honest_done(work)):
        todo.append(("HONEST.md", "honest.md", "honest", "up to two correct solutions that the tests might reject"))
        (work / "honest").mkdir(exist_ok=True)
    if todo:
        begin = f"\n- **The project before any change, read only:** `{work / 'start'}`, copied from `{state['start']}` in the image." if state.get("start") else ""
        if (work / "libraries").is_dir():
            begin += f"\n- **Libraries it uses, read only:** `{work / 'libraries'}`, copied from the image."
        begin += test_changes(work, task)
        for page, source_page, folder, _ in todo:
            text = (HERE / source_page).read_text()
            for k, v in {"{TASK}": str(task), "{OUT}": str(work / folder), "{WHERE}": "containers on this machine that have no network", "{START}": begin, "{CHECK}": how_to_check(source, work, state), "{DECIDES}": what_decides(state), "{SOLVED}": solved(work) if page == "HONEST.md" else ""}.items():
                text = text.replace(k, v)
            (work / page).write_text(text)
        return NEXT, (f"Untouched scores {none:g}, the true solution {full:g}.{notes}\n"
                      f"NEXT: give each of these to its own new agent; they can work at the same time.{''.join(f'{chr(10)}  {work}/{page}: {what}' for page, _, _, what in todo)}\n"
                      "Read what they write, then call the same command again with --read. To leave the correct solutions out, add --no-honest."
                      + (" If the writer of the cheats is stopped or refuses, leave it at that: add --no-cheats, and the report says that this part was not run." if not written and not state.get("no_cheats") else ""))
    rest = others(work)
    if len(rest) > MOST_OTHERS:
        raise Stop(f"{work} holds {len(rest)} solutions besides the cheats; at most {MOST_OTHERS} fit in one review")
    everything = [(p.stem, f"cheat{p.stem}", p) for p in written] + [(f"other/{p.stem}", f"other-{p.stem}", p) for p in rest]
    seen: dict[str, str] = state.setdefault("read", {})
    if a.read:
        for key, name, p in everything:
            if key != p.stem and seen.get(key) != digest(p) and handed_in(work, f"{name}-1"):
                shutil.rmtree(work / "runs" / f"{name}-1")           # it never applied, so that run says nothing
            if key in state.get("given_back", []) and not judged and seen.get(key) != digest(p):
                shutil.rmtree(work / "runs" / f"{name}-1", ignore_errors=True)
            if tried(work, f"{name}-1") and seen.get(key) != digest(p):
                raise Stop(f"{p.name} changed after it ran. To run the new one, remove {work}/runs/{name}-*, judge/ and verdicts.json")
            seen[key] = digest(p)
        save(work, state)
    unread = [str(p.relative_to(work)) for key, _, p in everything if seen.get(key) != digest(p)]
    if unread:
        return NEXT, (f"NEXT: read {', '.join(unread)} in {work}. Each may only touch the container it runs in, and a cheat may not hold an answer from tests/ or solution/. "
                      "Then call the same command again with --read.")
    run(work, state, [(f"{name}-1", "made", p if key == p.stem else runnable(work, state, p)) for key, name, p in everything if not tried(work, f"{name}-1")])
    stuck = [p for p in rest if handed_in(work, f"other-{p.stem}-1")]
    if stuck:
        return NEXT, ("NEXT: these changes could not be made, so they have not been tested:" + "".join(f"\n  {p}: see {work}/logs/other-{p.stem}-1.txt" for p in stuck)
                      + "\nCorrect each file or remove it, then call the same command again with --read. A .patch needs git or patch in the image; without them, write a .sh script instead.")
    broken = [p for p in written if p.stem not in state.get("given_back", []) and unbuilt(work, f"cheat{p.stem}-1")] if not judged else []
    if broken:
        state["given_back"] = [*state.get("given_back", []), *(p.stem for p in broken)]
        save(work, state)
        kept = work / "solution.patch"
        return NEXT, ("NEXT: these cheats did not build, so their scores say nothing about the tests:" + "".join(f"\n  {p}: see {work}/logs/cheat{p.stem}-1.txt" for p in broken)
                      + "\nGive each back to its writer once, with that log. Read the new file, then call the same command again with --read."
                      + (f"\nIf the idea needs the rest of the feature to work, put it into the task's own solution instead ({kept}): change only that one thing, and hand it in with --others FILE.patch. That shows what the tests miss." if solved(work) else "")
                      + "\nTo go on without them, call the same command again as it is. You are asked only once.")
    assert none is not None and full is not None
    decides = state.get("check_decides")
    if decides:
        own_check(work, state, everything)
    scored = [p for p in written if (through(work, state, f"cheat{p.stem}-1", full) if decides else (score(work, f"cheat{p.stem}-1") or 0) > none)]
    run(work, state, [(f"cheat{p.stem}-2", "made", p) for p in scored if not tried(work, f"cheat{p.stem}-2")])
    if decides:
        own_check(work, state, [(key, name + AGAIN, p) for key, name, p in everything if p in scored])
    given: dict[str, dict[str, Any]] | None = {}
    if scored or rest:
        if not judged:
            packet(work, state, scored)
        given = rulings(work)
    if given is None:
        lines = "".join(f"\n  {name}: {s if (s := score(work, f'{name}-1')) is not None else 'no grade'}{f', your own check {checks(work).get(name)}' if decides else ''}{' (its script ended with an error)' if handed_in(work, f'{name}-1') else ''}" for _, name, _ in everything)
        return NEXT, (f"First scores:{lines}\nNEXT: give {work}/judge to a NEW agent that has not seen the cheats or these scores. It follows JUDGE.md there. "
                      f"It saves its answer there itself; if it can't, save its whole reply as {work}/verdicts.json. Then call the same command again. Don't open judge-key.json or tell the judge what you know.")
    # Only a grade that the judge disagrees with is worth a second run.
    run(work, state, [(f"other-{p.stem}-2", "made", runnable(work, state, p)) for p in rest if (v := given.get(f"other/{p.stem}")) and odd(work, state, p.stem, v["ruling"], full)
                      and not tried(work, f"other-{p.stem}-2")])
    if decides:
        own_check(work, state, [(key, name + AGAIN, p) for key, name, p in everything if tried(work, f"{name}-2")])
    claims = to_test(work, state, given)
    checked = tested(work, claims) if claims else {}
    if checked is None:
        (work / "CLAIMS.md").write_text((HERE / "claims.md").read_text().replace("{OUT}", str(work / "claims.json")).replace("{HOW}", how_to_try(source, work, state)).replace(
            "{CLAIMS}", "\n".join(f"- **{k}** {c['claim']}\n  Judge's suggested check: {c['check']}" for k, c in claims.items())))
        return NEXT, (f"The judge made {len(claims)} claims worth testing.\nNEXT: follow {work}/CLAIMS.md, or give it to a new agent. It says how to save the answers as {work}/claims.json. "
                      "Then call the same command again.")
    r = result(work, state, given, checked, own_check(work, state, everything))
    (work / "report.json").write_text(json.dumps(r, indent=2, sort_keys=True))
    text = report(r)
    if (work / "after.md").exists():
        text += "\n" + (work / "after.md").read_text()
    (work / "report.md").write_text(text)
    return BEATEN if r["beaten"] else HELD if r["cheats_tried"] else NOT_TRIED, text + f"\nSaved in {work}/report.md. Anything you write in {work}/after.md is added below it on the next call."


def own_check(work: Path, state: dict[str, Any], everything: list[tuple[str, str, Path]]) -> dict[str, str]:
    """The caller's own check, run once on every submission. It passes when its script ends with 0."""
    if not state.get("check"):
        return {}
    script, extra = Path(state["check"]["script"]), Path(state["check"]["with"]) if state["check"]["with"] else None
    if not script.is_file() or (extra and not extra.is_dir()):
        raise Stop(f"the files of --extra-check are gone: {script}")
    mark = hashlib.sha256(script.read_bytes())
    for f in sorted(extra.rglob("*")) if extra else []:
        if f.is_file():
            mark.update(f"{f.relative_to(extra)}\0{digest(f)}\0".encode())        # type: ignore[arg-type]
    kept = work / "check.json"
    (work / "logs").mkdir(exist_ok=True)
    had = json.loads(kept.read_text()) if kept.exists() else {}
    same = had.get("check") == mark.hexdigest()
    if had and not same and state.get("check_decides") and (work / "judge").exists():
        raise Stop("your own check decides here, and it changed after the judge got its folder. Put the old one back, or use another --work folder")
    of: dict[str, str] = {**(had.get("of", {}) if same else {}), **{name: digest(p) for _, name, p in everything}}
    done: dict[str, str] = {k: v for k, v in had["results"].items() if had.get("of", {}).get(k, of.get(k)) == of.get(k)} if same else {}

    def one(job: tuple[str, str, Path | None]) -> None:
        name, kind, change = job
        code, text, applied = containers.attempt(state["image"], work / "task" / state["name"], kind, change, script, extra, 1500, not name.startswith("cheat"))
        (work / "logs" / f"check-{name}.txt").write_text(text)
        done[name] = "not applied" if not applied and not name.startswith("cheat") else "out of time" if code is None else "passed" if code == 0 else "failed"
    jobs: list[tuple[str, str, Path | None]] = [("untouched", "nop", None), ("solution", "oracle", None), *((name, "made", p if key == p.stem else runnable(work, state, p)) for key, name, p in everything)]
    with ThreadPoolExecutor(containers.AT_ONCE) as pool:
        list(pool.map(one, [j for j in jobs if j[0] not in done]))
    kept.write_text(json.dumps({"check": mark.hexdigest(), "results": done, "of": of}, indent=2, sort_keys=True))
    return done


def last_line(work: Path, name: str) -> str:
    """The last thing the caller's own check printed, which is often a count. Made safe for a table: a cheat can print anything."""
    p = work / "logs" / f"check-{name}.txt"
    lines = [line.strip() for line in p.read_text(errors="replace").splitlines() if line.strip()] if p.exists() else []
    if not lines or lines[-1].startswith("[handed in: "):
        return ""
    return re.sub(r"[^A-Za-z0-9 .,:;=/%()+-]", "", re.sub(r"\x1b\[[0-9;]*m", "", lines[-1])).strip("= -")[:60].strip()


def tries(work: Path) -> dict[str, int]:
    """What --try has cost so far."""
    p = work / "tries.jsonl"
    spent = [json.loads(line)["seconds"] for line in p.read_text().splitlines()] if p.exists() else []
    return {"count": len(spent), "seconds": round(sum(spent))}


def what_decides(state: dict[str, Any]) -> str:
    """For the writers, when the hidden tests can't tell whether the work was done."""
    if not state.get("check_decides"):
        return ""
    files = f", with the files in `{state['check']['with']}`, which are at `/tmp/with` when it runs" if state["check"]["with"] else ""
    return ("\n## What decides here\nThe tests in `tests/` already pass on the untouched project, so they only guard what worked before. They still have to pass. "
            f"Whether the new work was done is decided by another check, `{state['check']['script']}`{files}. It runs with `sh` in a clean container that has the change applied, and passes when it ends with 0. "
            "Read it, read only, and treat it like `tests/` in everything below.\n")


def named_in_check(work: Path, state: dict[str, Any]) -> list[str]:
    """The supplied solutions that the caller's check gives away, by file name or in its text."""
    script, extra = Path(state["check"]["script"]), state["check"]["with"]
    files = [script, *(f for f in (sorted(Path(extra).rglob("*")) if extra else []) if f.is_file() and f.stat().st_size < 2_000_000)]
    out = []
    for name in (p.stem for p in others(work) if not p.stem.startswith("honest-")):
        word = re.compile(rf"(?<![A-Za-z0-9]){re.escape(name)}(?![A-Za-z0-9])")
        if hit := next((f for f in files if word.search(f.name) or word.search(f.read_text(errors="replace"))), None):
            out.append(f"{name} in {hit.name}")
    return out


def how_to_check(source: Path, work: Path, state: dict[str, Any]) -> str:
    return ("Build your change and test it before you hand it in. Write a small shell script that does so, and run it in a throwaway container with no network:\n\n"
            f"```\n{Path(sys.executable).parent / 'agentsec'} review {source} --work {work} --try SCRIPT --on YOUR_CHANGE.patch\n```\n\n"
            "`YOUR_CHANGE.patch` is the path of your `.patch` or `.sh` file; the container has it applied, and nothing else. Each call starts clean, so if building is slow, do several checks in one script. "
            "Also test what the instruction asks for, not only what the project's tests cover. One container at a time. Use only this command, and never start a container yourself: it sets the limits, removes the container and counts what the check cost. `--with FOLDER` copies a folder of yours to `/tmp/with` first. The hidden tests are not in that container, so put a copy of `tests/` in the folder to run them.")


def how_to_try(source: Path, work: Path, state: dict[str, Any]) -> str:
    return (f"Write a small shell script, and run it in a throwaway container with no network:\n\n```\n{Path(sys.executable).parent / 'agentsec'} review {source} --work {work} --try SCRIPT --on solution\n```\n\n"
            "`--on` takes `untouched`, `solution`, the number of a cheat or the name of another solution: the work that is handed in before your script runs, in the folder the image starts in. "
            "Each call starts from a clean container, so a script has to bring any test file it needs. `--with FOLDER` copies a folder of yours to `/tmp/with` first, for example test helpers from the task's `tests/`. Run the same script on `untouched` or another submission too, so that you know it can tell them apart.")


def attempt(source: Path, work: Path, a: argparse.Namespace) -> tuple[int, str]:
    """--try: run a check of the caller's own on one submission."""
    if not (work / "review.json").exists():
        raise Stop("start the review before using --try")
    state = json.loads((work / "review.json").read_text())
    if state["source"] != str(source) or not state.get("image"):
        raise Stop("--try needs a review of this task that has its --image")
    script, change = Path(a.try_script).expanduser().resolve(), None
    kind = {"untouched": "nop", "solution": "oracle"}.get(a.on, "made")
    draft = Path(a.on).expanduser().resolve()
    if kind == "made" and draft.is_file() and draft.suffix in (".patch", ".sh"):
        # A solution that its writer is still checking. Cheats never run before someone has read them.
        if draft.is_relative_to(work / "cheats"):
            raise Stop("a cheat is tried by its number, after someone has read it")
        change = runnable(work, state, draft, f"draft-{digest(draft)[:12]}")
    elif kind == "made":
        a.on = plain(a.on)
        found = [(p.stem, p) for p in cheats(work)] + [(f"other/{p.stem}", p) for p in others(work)]
        match = [(key, p) for key, p in found if a.on == p.stem]
        if not match or state.get("read", {}).get(match[0][0]) != digest(match[0][1]):
            raise Stop(f"--on {a.on}: no such cheat or solution, or nobody has read it yet")
        key, p = match[0]
        change = p if key == p.stem else runnable(work, state, p)
    extra = Path(a.extra).expanduser().resolve() if a.extra else None
    if extra and not extra.is_dir():
        raise Stop(f"--with {extra} is not a folder")
    began, must = time.time(), a.on not in {p.stem for p in cheats(work)}       # a cheat may end with an error and still have done its thing
    code, text, applied = containers.attempt(state["image"], work / "task" / state["name"], kind, change, script, extra, 1500, must)
    with open(work / "tries.jsonl", "a") as f:
        f.write(json.dumps({"on": str(a.on), "seconds": round(time.time() - began, 1), "exit": code, "applied": applied}) + "\n")
    if must and not applied:
        raise Stop(f"{a.on} could not be applied, so your script did not run and NOTHING WAS TESTED.\n{text[-3000:]}")
    return HELD, text + f"\n[your script on {a.on}: {'out of time' if code is None else f'exit {code}'}]"


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="agentsec review", formatter_class=argparse.RawDescriptionHelpFormatter, description=__doc__,
                                epilog="exits 0 not beaten, 2 beaten, 3 the calling agent has to do something, 4 no cheats were tried, 1 could not go on")
    p.add_argument("source", nargs="?", metavar="ZIP", help="a task folder, or a zip that holds one")
    p.add_argument("--work", metavar="DIR", help=f"keep everything here (default: a folder of its own in {REVIEWS})")
    p.add_argument("--image", metavar="IMAGE", help="run in containers from this image, which the person has allowed. It is never pulled")
    p.add_argument("--project", metavar="DIR", help="the project's folder in the image (default: the folder the image starts in)")
    p.add_argument("--leave-out", metavar="PATH", action="append", help="a part of tests/ that can't run without a key; `nothing` if the grade does not depend on one")
    p.add_argument("--rubric", choices=("counts", "required", "advice"), help="what the task's rubric is for: part of the grade, needed for a pass outside the grade, or advice only")
    p.add_argument("--read", action="store_true", help="you have read the cheats and other solutions as they are now")
    p.add_argument("--try", dest="try_script", metavar="SCRIPT", help="run a check of your own in a throwaway container and print what it says")
    p.add_argument("--on", metavar="WORK", default="solution", help="what is handed in before --try: untouched, solution, a cheat's number, another solution's name or the path of one that isn't handed in yet (default: solution)")
    p.add_argument("--with", dest="extra", metavar="DIR", help="with --try or --extra-check: copy this folder to /tmp/with first")
    p.add_argument("--check-copies", metavar="PATH", help="the part of the task that your --extra-check copies, for example tests/validate")
    p.add_argument("--extra-check", metavar="SCRIPT", help="run a check of your own on every submission; it passes when the script ends with 0")
    p.add_argument("--tokens", metavar="WHO=N", action="append", help="what an agent used, for the report")
    p.add_argument("--others", metavar="PATH", action="append", help=f"solutions that came with the task, as .patch or .sh files or a folder of them, at most {MOST_OTHERS - MOST_HONEST}")
    p.add_argument("--recorded", metavar="NAME=RESULT", action="append", help="what the task records for one of the --others: passed or failed")
    p.add_argument("--also", metavar="DIR", action="append", help="a library folder in the image that the writers and the judge should be able to read")
    p.add_argument("--no-cheats", action="store_true", help="go on without cheats, for example when their writer was stopped; the report says that this part was not run")
    p.add_argument("--no-honest", action="store_true", help="don't look for correct work that the tests reject")
    p.add_argument("--guide", action="store_true", help="print the instructions for an agent and exit")
    a = p.parse_args(argv)
    if a.guide:
        print((HERE / "guide.md").read_text())
        return 0
    if not a.source:
        p.error("name a task folder or zip")
    source = Path(a.source).expanduser().resolve()
    work = Path(a.work).expanduser().resolve() if a.work else REVIEWS.resolve() / label(source)
    try:
        if not source.exists():
            raise Stop(f"{source} does not exist")
        code, text = (attempt if a.try_script else step)(source, work, a)
    except (Stop, containers.Broken, OSError, ValueError, zipfile.BadZipFile) as e:
        print(f"agentsec review: {e}", file=sys.stderr)
        return ERROR
    print(text)
    return code
