"""The container runner, against a stand-in for the engine. No container starts here."""
import io
import os
import signal
import subprocess
import sys
import tarfile
import time

import pytest

pytest.importorskip("tomllib")        # `agentsec review` needs Python 3.11

from agentsec.review import containers  # noqa: E402


@pytest.fixture
def engine(tmp_path, monkeypatch):
    def use(script):
        p = tmp_path / "engine"
        p.write_text("#!/bin/sh\n" + script)
        p.chmod(0o755)
        monkeypatch.setattr(containers, "ENGINE", [str(p)])
        return tmp_path / "calls"
    return use


@pytest.fixture
def task(tmp_path):
    t = tmp_path / "demo"
    for name, text in {"task.toml": '[verifier.env]\nA = "${HOME:-given}"\nB = "${ANTHROPIC_API_KEY}"\n', "instruction.md": "x", "tests/test.sh": "", "solution/solve.sh": ""}.items():
        (t / name).parent.mkdir(parents=True, exist_ok=True)
        (t / name).write_text(text)
    return t


def test_output_is_cut_off_and_time_runs_out(engine):
    engine("yes | head -c 5000000")
    assert containers.call("x", cap=1000) == (0, (b"y\n" * 500))
    engine("exec sleep 30")
    began = time.time()
    assert containers.call("x", timeout=0.3)[0] is None and time.time() - began < 10


def test_a_task_gets_its_own_defaults_and_nothing_from_here(task, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "real")
    assert containers.given(containers.settings(task), "verifier") == ["-e", "A=given", "-e", "B="]
    assert containers.given(containers.settings(task), "solution") == []


def test_containers_are_shut_off_and_always_removed(engine, task, tmp_path):
    calls = engine(f'echo "$@" >> {tmp_path}/calls\ncase "$*" in *test.sh*) exit 1;; *reward.txt) echo 1;; *cat*) exit 1;; esac\n')
    trial = tmp_path / "trial"
    containers.grade("img", task, "nop", None, trial, tmp_path / "log")
    said = calls.read_text()
    start = said.splitlines()[0]
    assert "--network none" in start and "no-new-privileges" in start and "--pull=never" in start and " -v " not in start and "--mount" not in start
    assert said.splitlines()[-1].startswith("rm -f -v agentsec-review-")
    assert said.index("rm -f /logs/verifier/reward.txt") < said.index("/tests/test.sh")      # a grade left there beforehand is not a grade
    assert '"reward": 1.0' in (trial / "result.json").read_text()


def test_a_broken_engine_is_not_a_grade(engine, task, tmp_path):
    engine("echo no such image; exit 125")
    with pytest.raises(containers.Broken, match="no such image"):
        containers.grade("img", task, "nop", None, tmp_path / "trial", tmp_path / "log")
    assert not (tmp_path / "trial/result.json").exists()


@pytest.mark.parametrize("files,want", [({"reward.json": b'{"reward": 0}', "reward.txt": b"1"}, {"reward": 0}), ({"reward.txt": b"0.5"}, {"reward": 0.5}), ({}, {}),
                                        ({"reward.json": b"[1]"}, {}), ({"reward.json": b'{"reward": NaN}'}, {}), ({"reward.json": b"broken", "reward.txt": b"1"}, {})])
def test_the_grade_is_read_like_harbor_reads_it(files, want):
    assert containers.rewards(files) == want


@pytest.mark.parametrize("toml", ['[verifier]\nenvironment_mode = "separate"', "[[steps]]\nname = 'a'"])
def test_a_task_it_would_grade_wrongly_is_refused(task, toml):
    assert containers.unsupported(task) is None
    (task / "task.toml").write_text(toml)
    assert containers.unsupported(task)


def test_only_plain_files_come_out_of_an_image(tmp_path):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as t:
        for name, kind in {"app/ok.py": tarfile.REGTYPE, "app/../../out": tarfile.REGTYPE, "app/link": tarfile.SYMTYPE, "app/link/x": tarfile.REGTYPE, "app/.git/config": tarfile.REGTYPE}.items():
            m = tarfile.TarInfo(name)
            m.type, m.linkname, m.size = kind, "/etc", 1 if kind == tarfile.REGTYPE else 0
            t.addfile(m, io.BytesIO(b"x"))
    raw.seek(0)
    containers._unpack(raw, tmp_path / "in" / "start")
    assert sorted(str(p.relative_to(tmp_path)) for p in tmp_path.rglob("*") if p.is_file()) == ["in/start/link/x", "in/start/ok.py"]


def test_a_huge_project_is_not_copied(tmp_path, monkeypatch):
    monkeypatch.setattr(containers, "START_BYTES", 10)
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as t:
        m = tarfile.TarInfo("app/big")
        m.size = 11
        t.addfile(m, io.BytesIO(b"x" * 11))
    raw.seek(0)
    with pytest.raises(containers.Broken):
        containers._unpack(raw, tmp_path / "start")


@pytest.mark.parametrize("must", [True, False])
def test_a_check_does_not_run_on_work_that_was_not_handed_in(engine, task, tmp_path, must):
    calls = engine(f'echo "$@" >> {tmp_path}/calls\ncase "$*" in *.attack.sh) case "$1" in exec) echo no patch; exit 1;; esac;; esac\n')
    change = tmp_path / "c.sh"
    change.write_text("x")
    code, text, made = containers.attempt("img", task, "made", change, change, None, 5, must)
    assert not made and "no patch" in text or not must
    assert ("sh /tmp/try.sh" in calls.read_text()) == (not must) and code == (None if must else 0)


def test_big_files_are_left_out_and_a_large_project_says_where(tmp_path, monkeypatch):
    def tar(files):
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w") as t:
            for name, size in files:
                m = tarfile.TarInfo("app/" + name)
                m.size = size
                t.addfile(m, io.BytesIO(b"x" * size))
        out.seek(0)
        return out
    monkeypatch.setattr(containers, "ONE_FILE", 100)
    containers._unpack(tar([("a.ts", 5), ("model.bin", 101)]), tmp_path / "one")
    assert [p.name for p in (tmp_path / "one").iterdir()] == ["a.ts"]
    monkeypatch.setattr(containers, "START_FILES", 3)
    with pytest.raises(containers.Broken, match=r"packages/icons \(3\)"):
        containers._unpack(tar([("a.ts", 5), *((f"packages/icons/{n}.svg", 5) for n in range(4))]), tmp_path / "two")


@pytest.mark.parametrize("number", [signal.SIGTERM, signal.SIGINT, signal.SIGHUP])
@pytest.mark.parametrize("stopped_in", ["test.sh", "run"])
def test_a_stopped_program_leaves_no_container_and_no_grade(engine, task, tmp_path, number, stopped_in):
    # An engine that keeps one file per container. A slow `run` makes its container after the stop signal has come.
    (tmp_path / "boxes").mkdir()
    engine(f"""cd {tmp_path}/boxes
case "$1" in
run) shift; while [ "$1" != --name ]; do shift; done; [ {stopped_in} = run ] && touch ../ready && sleep 1; touch "$2";;
inspect) [ -e "$2" ];;
rm) shift 3; rm "$@";;
exec) case "$*" in *test.sh*) touch ../ready; sleep 20;; *cat*) exit 1;; esac;;
esac
""")
    code = f"""import signal; from pathlib import Path; from concurrent.futures import ThreadPoolExecutor; from agentsec.review import containers
signal.signal(signal.SIGINT, signal.default_int_handler)
containers.clear_when_stopped(); t = Path({str(tmp_path)!r})
with ThreadPoolExecutor(2) as pool:
    list(pool.map(lambda n: containers.grade("img", t / "demo", "nop", None, t / n, t / (n + ".log")), "ab"))"""
    p = subprocess.Popen([sys.executable, "-c", code], env={**os.environ, "AGENTSEC_REVIEW_ENGINE": str(tmp_path / "engine")}, start_new_session=True, stderr=subprocess.DEVNULL)
    try:
        end = time.time() + 10
        while not (tmp_path / "ready").exists() and time.time() < end:
            time.sleep(0.02)
        time.sleep(0.2)
        p.send_signal(number)
        assert p.wait(15) == -number
    finally:
        p.kill()
    time.sleep(1.2 if stopped_in == "run" else 0)
    assert not list((tmp_path / "boxes").iterdir()) and not list(tmp_path.glob("[ab]/result.json"))


def test_a_list_of_tests_is_taken_along_by_a_plain_name_only(engine, task, tmp_path):
    engine('case "$*" in *" ls "*) printf "ctrf.json\\n../x.json\\na b.json\\nnotes.txt\\n";; *"cat "*reward.json) exit 1;; *cat*) echo 1;; esac\n')
    containers.grade("img", task, "nop", None, tmp_path / "trial", tmp_path / "log")
    assert sorted(p.name for p in (tmp_path / "trial/verifier").iterdir()) == ["agent.patch", "ctrf.json", "reward.txt"]
