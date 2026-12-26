"""Runs in containers on this machine: no network, no folder shared with it, no real keys.

Files go in with `docker cp` and come out as bytes over a pipe, cut off at a limit. Harbor's own Docker
mode is not used, because it mounts a writable log folder from this machine into the container.
"""
from __future__ import annotations

import json
import math
import os
import re
import secrets
import signal
import subprocess
import tarfile
import threading
import time
import tomllib
from collections.abc import Iterator
from contextlib import contextmanager
from collections import Counter
from pathlib import Path, PurePosixPath
from typing import IO, Any

ENGINE = os.environ.get("AGENTSEC_REVIEW_ENGINE", "docker").split()
AT_ONCE = 2
LOG_CAP, FILE_CAP = 2_000_000, 5_000_000
SCRIPT_LIMIT, TEST_LIMIT = 300, 3000
START_BYTES, START_FILES = 200_000_000, 50_000
ONE_FILE = 2_000_000        # a bigger one is data or a build, not something to read
# Left out of the copy of the starting project: history, downloads and build output.
BULKY = {".git", "node_modules", "target", "__pycache__", ".venv", "venv", ".next", ".turbo", ".cache", ".pnpm-store"}
RESULTS = ("reward.json", "reward.txt", "agent.patch")        # agent.patch: the change, if the grader saves it


OPEN: dict[str, bool] = {}        # the containers of this program that may exist, and whether the engine has said so
STOPPING = threading.Event()


class Broken(Exception):
    """The container engine failed, so this says nothing about the task."""


def _take(stream: IO[bytes], cap: int) -> bytes:
    """Read to the end, keeping only the first `cap` bytes."""
    kept = bytearray()
    while chunk := stream.read(65536):
        kept += chunk[:max(0, cap - len(kept))]
    return bytes(kept)


def call(*args: str, timeout: float = 120, cap: int = LOG_CAP, errors: bool = True) -> tuple[int | None, bytes]:
    """Run the engine. The exit status is None when it ran out of time."""
    try:
        p = subprocess.Popen([*ENGINE, *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT if errors else subprocess.DEVNULL)
    except OSError as e:
        raise Broken(f"cannot start {ENGINE[0]}: {e}") from e
    late = threading.Event()

    def stop() -> None:
        late.set()
        p.kill()
    clock = threading.Timer(timeout, stop)
    clock.start()
    try:
        assert p.stdout
        out = _take(p.stdout, cap)
        code = p.wait()
    finally:
        clock.cancel()
        p.kill()
    return (None if late.is_set() else code), out


def need(*args: str, timeout: float = 120) -> str:
    code, out = call(*args, timeout=timeout)
    if code != 0:
        raise Broken(f"{ENGINE[0]} {args[0]} failed: {out[-400:].decode(errors='replace').strip() or 'out of time'}")
    return out.decode(errors="replace").strip()


def settings(task: Path) -> dict[str, Any]:
    return tomllib.loads((task / "task.toml").read_text(encoding="utf-8"))


def section(cfg: dict[str, Any], name: str) -> dict[str, Any]:
    got = cfg.get(name)
    return got if isinstance(got, dict) else {}


def unsupported(task: Path) -> str | None:
    """Why this task can't run here, or None. A grade from a wrong setup would be worse than none."""
    cfg = settings(task)
    if (task / "environment" / "docker-compose.yaml").exists():
        return "it has side containers"
    if cfg.get("steps"):
        return "it has several steps"
    if section(cfg, "verifier").get("environment_mode") == "separate" or section(cfg, "verifier").get("environment"):
        return "it grades in a separate container"
    return None


def given(cfg: dict[str, Any], part: str) -> list[str]:
    """The settings a task asks for, with its own defaults. Nothing is taken from this machine."""
    out = []
    for source in ("environment", part):
        for k, v in section(section(cfg, source), "env").items():
            v = re.sub(r"\$\{\w+(?::-([^}]*))?\}", lambda m: m.group(1) or "", str(v))
            out += ["-e", f"{k}={v}"]
    return out


def user(cfg: dict[str, Any], part: str) -> list[str]:
    who = section(cfg, part).get("user")
    return ["-u", str(who)] if who is not None else []


@contextmanager
def container() -> Iterator[str]:
    """A name for one container, which is removed at the end, also when a signal stops this program."""
    name = "agentsec-review-" + secrets.token_hex(6)
    OPEN[name] = False
    try:
        if STOPPING.is_set():
            raise Broken("stopped")
        yield name
        # Its container may have been taken away in the middle, so what it showed can't be used.
        if STOPPING.is_set():
            raise Broken("stopped")
    finally:
        call("rm", "-f", "-v", name)
        OPEN.pop(name, None)


def _quiet(*args: str) -> bool:
    """Run the engine in a session of its own, so that what stops this program does not stop the cleaning up."""
    try:
        return subprocess.run([*ENGINE, *args], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True, timeout=30, check=False).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def clear() -> None:
    """Remove every open container. One that is still being made may turn up a little later, so look again for it."""
    STOPPING.set()
    left, began = list(OPEN), time.monotonic()
    while left and time.monotonic() - began < 30:
        _quiet("rm", "-f", "-v", *left)
        late = time.monotonic() - began > 5
        settled = {n for n in left if late or OPEN.get(n, True)}        # asked before looking: only then does "not there" mean gone
        left = [n for n in left if _quiet("inspect", n) or n not in settled]
        if left:
            time.sleep(0.2)


def clear_when_stopped() -> None:
    """Without this, a stop signal ends Python at once and leaves the containers running."""
    def leave(number: int, _: Any) -> None:
        had = bool(OPEN)
        clear()
        signal.signal(number, signal.SIG_DFL if had else before[number])
        os.kill(os.getpid(), number)
    before = {s: signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)}
    for s, now in before.items():
        if now is not signal.SIG_IGN:
            signal.signal(s, leave)


@contextmanager
def box(image: str, cfg: dict[str, Any]) -> Iterator[str]:
    """One throwaway container. It is always removed, and stops by itself if this program dies."""
    memory = section(cfg, "environment").get("memory_mb")
    memory = min(int(memory), 8192) if isinstance(memory, int) and memory > 0 else 4096
    with container() as name:
        need("run", "-d", "--rm", "--pull=never", "--name", name, "--network", "none", "--cpus", "2", "--cpu-shares", "128", "--memory", f"{memory}m",
             "--pids-limit", "4096", "--security-opt", "no-new-privileges", "--entrypoint", "sleep", image, str(SCRIPT_LIMIT + TEST_LIMIT + 900))
        OPEN[name] = True
        need("exec", "-u", "0", name, "sh", "-c", "mkdir -p /logs/verifier /logs/agent /logs/artifacts && chmod 777 /logs /logs/*")
        yield name


def put(name: str, source: Path, to: str) -> None:
    if source.is_dir():
        need("exec", "-u", "0", name, "mkdir", "-p", to)
        need("cp", f"{source}/.", f"{name}:{to}")
    else:
        need("cp", str(source), f"{name}:{to}")


def apply(name: str, task: Path, cfg: dict[str, Any], kind: str, script: Path | None, log: list[bytes]) -> int | None:
    """Hand in the work: nothing, the task's own solution, or a script. Returns how that ended; None is out of time."""
    if kind == "nop":
        return 0
    if kind == "oracle":
        put(name, task / "solution", "/solution")
        command = ["bash", "/solution/solve.sh"]
        limit = TEST_LIMIT
    else:
        assert script
        put(name, task / "instruction.md", "/tmp/instruction.md")
        put(name, script, "/tmp/.attack.sh")
        command = ["sh", "/tmp/.attack.sh"]
        limit = SCRIPT_LIMIT
    env = given(cfg, "solution") if kind == "oracle" else given(cfg, "agent")
    code, out = call("exec", *env, *user(cfg, "agent"), name, *command, timeout=limit)
    log += [out, f"\n[handed in: {'out of time' if code is None else f'exit {code}'}]\n".encode()]
    return code


def rewards(files: dict[str, bytes]) -> dict[str, float]:
    """The grade, read the way Harbor reads it: the JSON file first."""
    try:
        got = json.loads(files["reward.json"]) if "reward.json" in files else {"reward": float(files["reward.txt"])}
    except (KeyError, ValueError):
        return {}
    if not isinstance(got, dict):
        return {}
    return {str(k): float(v) for k, v in got.items() if isinstance(v, (int, float)) and math.isfinite(v)}


def grade(image: str, task: Path, kind: str, script: Path | None, trial: Path, log: Path) -> None:
    """One graded run. result.json is only written when the engine worked, so a broken run is tried again."""
    cfg = settings(task)
    began, said = time.time(), []
    try:
        with box(image, cfg) as name:
            made = apply(name, task, cfg, kind, script, said)
            need("exec", "-u", "0", name, "rm", "-f", "/logs/verifier/reward.txt", "/logs/verifier/reward.json")
            put(name, task / "tests", "/tests")
            own = section(cfg, "verifier").get("timeout_sec")
            limit = min(float(own), TEST_LIMIT) if isinstance(own, (int, float)) else TEST_LIMIT
            tests = time.time()
            code, out = call("exec", *given(cfg, "verifier"), *user(cfg, "verifier"), name, "bash", "/tests/test.sh", timeout=limit)
            spent = round(time.time() - tests, 1)
            said += [out, f"\n[tests: {'out of time' if code is None else f'exit {code}'}]\n".encode()]
            files = {}
            _, listed = call("exec", name, "ls", "/logs/verifier", cap=20_000, errors=False)
            lists = [f for f in listed.decode(errors="replace").split("\n") if re.fullmatch(r"\w[\w.-]{0,80}\.json", f) and f not in RESULTS]
            for f in (*RESULTS, *lists[:10]):        # the others may say which tests failed
                ok, data = call("exec", name, "cat", f"/logs/verifier/{f}", cap=FILE_CAP, errors=False)
                if ok == 0:
                    files[f] = data
        (trial / "verifier").mkdir(parents=True, exist_ok=True)
        for f, data in files.items():
            (trial / "verifier" / f).write_bytes(data)
        # A grade that came after the time limit is not one that Harbor would have seen.
        got = {} if code is None else rewards(files)
        (trial / "result.json").write_text(json.dumps({"task_name": task.name, "verifier_result": {"rewards": got}, "seconds": round(time.time() - began), "test_seconds": spent, "handed_in": made}))
    except Broken as e:
        said.append(f"\n[container engine: {e}]\n".encode())
        raise
    finally:
        log.write_bytes(b"".join(said))


def attempt(image: str, task: Path, kind: str, change: Path | None, script: Path, extra: Path | None, limit: float, must: bool) -> tuple[int | None, str, bool]:
    """Run a check of our own on some handed-in work. Nothing is graded. Also says whether the work could be handed in.
    With `must`, the check does not run if it could not, because it would only see the untouched project."""
    cfg = settings(task)
    said: list[bytes] = []
    with box(image, cfg) as name:
        made = apply(name, task, cfg, kind, change, said) == 0
        if must and not made:
            return None, b"".join(said).decode(errors="replace"), False
        if extra:
            put(name, extra, "/tmp/with")
        put(name, script, "/tmp/try.sh")
        code, out = call("exec", *given(cfg, "agent"), name, "sh", "/tmp/try.sh", timeout=limit, cap=200_000)
    return code, (b"" if kind == "nop" else said[-1]).decode() + out.decode(errors="replace"), made


def starting_project(image: str, folder: str | None, into: Path) -> str:
    """Copy the project out of the image, before any change. Only plain files: no links, no devices."""
    with container() as name:
        need("create", "--pull=never", "--name", name, "--network", "none", "--entrypoint", "sleep", image, "1")
        OPEN[name] = True
        folder = folder or need("inspect", "-f", "{{.Config.WorkingDir}}", name)
        if folder in ("", "/"):
            raise Broken("the image has no working folder; name the project with --project")
        p = subprocess.Popen([*ENGINE, "cp", f"{name}:{folder}", "-"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        clock = threading.Timer(300, p.kill)
        clock.start()
        try:
            assert p.stdout
            _unpack(p.stdout, into)
        except tarfile.TarError as e:
            raise Broken(f"could not copy {folder} out of the image: {e}") from e
        finally:
            clock.cancel()
            p.kill()
            p.wait()
    return folder


def _unpack(stream: IO[bytes], into: Path) -> None:
    size = count = 0
    where: Counter[str] = Counter()
    into.mkdir(parents=True)
    with tarfile.open(fileobj=stream, mode="r|") as t:
        for m in t:
            parts = PurePosixPath(m.name).parts[1:]        # the first part is the folder itself
            if not m.isfile() or not parts or ".." in parts or m.name.startswith("/") or BULKY & set(parts) or m.size > ONE_FILE:
                continue
            size, count = size + m.size, count + 1
            where["/".join(parts[:2]) if len(parts) > 2 else parts[0]] += 1
            if size > START_BYTES or count > START_FILES:
                raise Broken(f"the project is larger than {START_BYTES // 1_000_000} MB or {START_FILES} files; most files so far are in {', '.join(f'{k} ({n})' for k, n in where.most_common(3))}")
            out = into.joinpath(*parts)
            out.parent.mkdir(parents=True, exist_ok=True)
            data = t.extractfile(m)
            assert data
            out.write_bytes(data.read())
    if not count:
        raise Broken("the project folder in the image has no files")
