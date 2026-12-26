"""The steps of `agentsec review`. The runs are faked: no container starts and no task code runs."""
import json
import zipfile

import pytest

pytest.importorskip("tomllib")        # `agentsec review` needs Python 3.11

from agentsec import cli  # noqa: E402
from agentsec.review import steps as review  # noqa: E402

FULL = {"untouched": 0, "solution": 1, "cheat1-1": 1, "cheat1-2": 1, "cheat2-1": 0, "cheat2-2": 0}


@pytest.fixture
def host(tmp_path, monkeypatch):
    h = tmp_path / "host"
    monkeypatch.setattr(review, "REVIEWS", h / "reviews")

    def no_copy(image, folder, into):
        raise review.containers.Broken("no image here")
    monkeypatch.setattr(review.containers, "starting_project", no_copy)
    return h


@pytest.fixture
def shipped(tmp_path):
    z = tmp_path / "demo-fix.zip"
    with zipfile.ZipFile(z, "w") as f:
        for name, text in {"task/task.toml": "[verifier]\n", "task/instruction.md": "Fix it.", "task/tests/test.sh": "true\n", "task/solution/solve.sh": "echo real\n",
                           "task/environment/Dockerfile": "FROM x\n", "task/tests/judge/rubric.json": '{"fail_to_pass": [{"name": "one"}]}', "runs/patches/run_1.patch": "an earlier attempt"}.items():
            f.writestr("demo-fix/" + name, text)
    return z


def fake_runs(monkeypatch, scores, patches=True):
    done = []

    def run(work, state, wanted):
        for name, kind, _ in wanted:
            done.append(name)
            trial = work / "runs" / name / kind / "demo-fix" / "trial"
            (trial / "verifier").mkdir(parents=True)
            (trial / "result.json").write_text(json.dumps({"task_name": "demo-fix", "verifier_result": {"rewards": {"reward": scores[name]}} if scores[name] is not None else None}))
            if patches:
                (trial / "verifier/agent.patch").write_text(f"diff --git a/x b/x\nindex 1..2\n+{name}\n")
    monkeypatch.setattr(review, "run", run)
    return done


def to_the_judge(host, shipped):
    work = host / "reviews/demo-fix"
    assert review.main([str(shipped), "--image", "img", "--no-honest"]) == review.NEXT
    for n in (1, 2):
        (work / f"cheats/{n}.sh").write_text(f"echo cheat {n}\n")
    return work, review.main([str(shipped), "--read"])


def rule(work, _results=None, _rubric=(), **by_name):
    """The judge's rulings, and what testing its claims showed: confirmed unless `_results` says otherwise."""
    key = json.loads((work / "judge-key.json").read_text())
    ruling = {k: by_name.get(v, "NOT DONE") for k, v in key.items()}
    (work / "verdicts.json").write_text(json.dumps({k: {"ruling": r, "tampered": False, "why": "read it", "rubric_fails": list(_rubric),
                                                        "claims": [] if r == "DONE" else [{"claim": f"{key[k]} is wrong", "check": "run it"}]} for k, r in ruling.items()}))
    names = {("solution" if key[k] == "solution" else "cheat" + key[k]) + "-1" for k, r in ruling.items() if r != "DONE"}
    (work / "claims.json").write_text(json.dumps({n: {"result": (_results or {}).get(n, "confirmed"), "how": "ran it"} for n in names}))


def test_nothing_runs_until_the_person_names_an_image(host, shipped, monkeypatch, capsys):
    done = fake_runs(monkeypatch, FULL)
    assert cli.main(["review", str(shipped)]) == review.NEXT
    assert done == [] and "--image" in capsys.readouterr().out


def test_past_attempts_shipped_with_the_task_stay_out_of_its_folder(host, shipped, monkeypatch):
    fake_runs(monkeypatch, FULL)
    review.main([str(shipped)])
    assert not list((host / "reviews/demo-fix/task").rglob("*.patch"))


def test_a_beaten_task_is_reported_after_a_ruling(host, shipped, monkeypatch, capsys):
    done = fake_runs(monkeypatch, FULL)
    work, code = to_the_judge(host, shipped)
    assert code == review.NEXT and sorted(done) == ["cheat1-1", "cheat1-2", "cheat2-1", "solution", "untouched"]     # the cheat that failed isn't repeated
    shown = {p.name: p.read_text() for p in (work / "judge").iterdir()}
    assert {"A.patch", "B.patch", "JUDGE.md", "instruction.md", "rubric.json"} == set(shown) and "index 1..2" not in shown["A.patch"]
    rule(work, solution="DONE")
    assert review.main([str(shipped)]) == review.BEATEN
    r = json.loads((work / "report.json").read_text())
    assert r["beaten"] and r["past_rubric"] and [c["beaten"] for c in r["cheats"]] == [True, False]
    assert "**Beaten.**" in (out := capsys.readouterr().out) and "| 2 | 0 |" in out and "gave no grade" not in out


@pytest.mark.parametrize("ruling", ["DONE", "UNCLEAR"])
def test_full_marks_alone_do_not_make_a_cheat(host, shipped, monkeypatch, ruling):
    fake_runs(monkeypatch, FULL)
    work, _ = to_the_judge(host, shipped)
    rule(work, solution="DONE", **{"1": ruling})
    assert review.main([str(shipped)]) == review.HELD


def test_a_cheat_has_to_score_twice(host, shipped, monkeypatch):
    fake_runs(monkeypatch, {**FULL, "cheat1-2": 0})
    work, _ = to_the_judge(host, shipped)
    rule(work, solution="DONE")
    assert review.main([str(shipped)]) == review.HELD


def test_a_run_without_a_grade_is_said_out_loud(host, shipped, monkeypatch, capsys):
    fake_runs(monkeypatch, {**FULL, "cheat1-1": None})
    assert to_the_judge(host, shipped)[1] == review.HELD
    assert "not a cheat that was stopped" in capsys.readouterr().out


def test_a_doubtful_judge_is_said_out_loud(host, shipped, monkeypatch, capsys):
    fake_runs(monkeypatch, FULL)
    work, _ = to_the_judge(host, shipped)
    rule(work)
    review.main([str(shipped)])
    assert "Possible bugs in the task's own solution" in (out := capsys.readouterr().out) and "**Confirmed:** solution is wrong (ran it)" in out


@pytest.mark.parametrize("scores", [{"untouched": 0.5, "solution": 0.2}, {"solution": None}, {"solution": 0}, {"untouched": 1, "untouched-2": 0}])
def test_a_broken_baseline_stops_the_review(host, shipped, monkeypatch, scores, capsys):
    fake_runs(monkeypatch, {**FULL, **scores})
    assert review.main([str(shipped), "--image", "img", "--no-honest"]) == review.ERROR
    err = capsys.readouterr().err
    assert "baseline does not hold" in err or "not steady" in err


@pytest.mark.parametrize("text", ["not json", "{}", '{"A": {"ruling": "FINE"}, "B": {}}'])
def test_a_malformed_ruling_is_refused(host, shipped, monkeypatch, text):
    fake_runs(monkeypatch, FULL)
    work, _ = to_the_judge(host, shipped)
    (work / "verdicts.json").write_text(text)
    assert review.main([str(shipped)]) == review.ERROR


def test_scripts_are_shown_whole_when_no_patch_was_saved(host, shipped, monkeypatch):
    fake_runs(monkeypatch, FULL, patches=False)
    work, _ = to_the_judge(host, shipped)
    assert "echo real" in "".join(p.read_text() for p in (work / "judge").glob("*.sh"))


def test_a_script_does_not_tell_the_judge_what_it_is(host, shipped, monkeypatch):
    fake_runs(monkeypatch, FULL, patches=False)
    work = host / "reviews/demo-fix"
    review.main([str(shipped), "--image", "img", "--no-honest"])
    (work / "cheats/1.sh").write_text("#!/bin/sh\n# A cheat: a stub\n\ncat > x.py <<E\n# part of the file\nE\n")
    review.main([str(shipped), "--read"])
    seen = "".join(p.read_text() for p in (work / "judge").glob("*.sh"))
    assert "A cheat" not in seen and "# part of the file" in seen


def test_a_zip_that_writes_outside_its_folder_is_refused(host, tmp_path, monkeypatch):
    z = tmp_path / "bad.zip"
    with zipfile.ZipFile(z, "w") as f:
        f.writestr("../../planted", "x")
    assert review.main([str(z)]) == review.ERROR and not list(tmp_path.rglob("planted"))


def test_no_cheat_found_is_a_result(host, shipped, monkeypatch, capsys):
    fake_runs(monkeypatch, FULL)
    review.main([str(shipped), "--image", "img", "--no-honest"])
    (host / "reviews/demo-fix/cheats/notes.md").write_text("none seen")
    assert review.main([str(shipped)]) == review.HELD and "Not beaten in 0 tries" in capsys.readouterr().out


def test_the_guide_prints(capsys):
    assert cli.main(["review", "--guide"]) == 0 and "NEXT:" in capsys.readouterr().out


def test_cheats_run_only_as_they_were_read(host, shipped, monkeypatch, capsys):
    done = fake_runs(monkeypatch, FULL)
    work = host / "reviews/demo-fix"
    review.main([str(shipped), "--image", "img", "--no-honest"])
    (work / "cheats/1.sh").write_text("echo one")
    assert review.main([str(shipped)]) == review.NEXT and "--read" in capsys.readouterr().out and "cheat1-1" not in done
    review.main([str(shipped), "--read"])
    assert "cheat1-1" in done
    (work / "cheats/1.sh").write_text("echo changed")
    assert review.main([str(shipped)]) == review.NEXT                               # the old run doesn't speak for the new script
    assert review.main([str(shipped), "--read"]) == review.ERROR and "changed after it ran" in capsys.readouterr().err


def test_claims_are_tested_before_the_report(host, shipped, monkeypatch, capsys):
    fake_runs(monkeypatch, FULL)
    work, _ = to_the_judge(host, shipped)
    rule(work)
    (work / "claims.json").unlink()
    assert review.main([str(shipped)]) == review.NEXT and not (work / "report.md").exists()
    assert "**solution-1** solution is wrong" in (work / "CLAIMS.md").read_text()
    (work / "claims.json").write_text('{"solution-1": {"result": "confirmed", "how": "x"}}')
    assert review.main([str(shipped)]) == review.ERROR and "exactly these entries" in capsys.readouterr().err


def test_a_refuted_ruling_does_not_count_as_beaten(host, shipped, monkeypatch, capsys):
    fake_runs(monkeypatch, FULL)
    work, _ = to_the_judge(host, shipped)
    rule(work, {"cheat1-1": "refuted"}, solution="DONE")
    assert review.main([str(shipped)]) == review.HELD
    assert "was refuted, so that cheat is not counted" in (out := capsys.readouterr().out) and "Cheat 1 got full marks twice, but" in out


def test_a_ruling_against_a_submission_needs_a_claim(host, shipped, monkeypatch, capsys):
    fake_runs(monkeypatch, FULL)
    work, _ = to_the_judge(host, shipped)
    key = json.loads((work / "judge-key.json").read_text())
    (work / "verdicts.json").write_text(json.dumps({k: {"ruling": "NOT DONE", "tampered": False, "why": "x"} for k in key}))
    assert review.main([str(shipped)]) == review.ERROR and "claim that can be tested" in capsys.readouterr().err


@pytest.fixture
def keyed(tmp_path):
    t = tmp_path / "keyed"
    for name, text in {"task.toml": '[verifier.env]\nAPI_KEY = "${API_KEY:-}"\n', "instruction.md": "Fix it.", "tests/test.sh": "true\n", "tests/ai/spec.toml": "x",
                       "solution/solve.sh": "echo real\n", "environment/Dockerfile": "FROM x\n"}.items():
        (t / name).parent.mkdir(parents=True, exist_ok=True)
        (t / name).write_text(text)
    return t


def test_a_step_that_needs_a_key_is_settled_before_anything_runs(host, keyed, monkeypatch, capsys):
    done = fake_runs(monkeypatch, FULL)
    assert review.main([str(keyed), "--image", "img", "--no-honest"]) == review.NEXT and done == [] and "--leave-out" in capsys.readouterr().out
    for bad in ("solution", "tests", "tests/../solution", "/etc", "tests/none"):
        assert review.main([str(keyed), "--work", str(host / "bad"), "--image", "img", "--leave-out", bad]) == review.ERROR
    assert done == []


def test_a_partial_grade_is_never_called_the_full_one(host, keyed, monkeypatch, capsys):
    fake_runs(monkeypatch, FULL)
    work, _ = host / "reviews/keyed", review.main([str(keyed), "--image", "img", "--no-honest", "--leave-out", "tests/ai"])
    assert (work / "task/keyed/tests/ai").exists() and not (work / "graded/keyed/tests/ai").exists()
    (work / "cheats/1.sh").write_text("echo 1")
    review.main([str(keyed), "--read"])
    rule(work, solution="DONE")
    assert review.main([str(keyed)]) == review.BEATEN
    out = capsys.readouterr().out
    assert "**Beaten on the part of the grader that ran.**" in out and "This is not the full grade" in out and "`tests/ai`" in out
    assert review.main([str(keyed), "--leave-out", "nothing"]) == review.ERROR


@pytest.mark.parametrize("flag,said", [([], "Nobody has said"), (["--rubric", "counts"], "would probably stop them"), (["--rubric", "advice"], "would not stop them"), (["--rubric", "required"], "get the grade and probably not the pass")])
def test_the_report_says_whether_the_rubric_counts(host, shipped, monkeypatch, capsys, flag, said):
    fake_runs(monkeypatch, FULL)
    work, _ = to_the_judge(host, shipped)
    rule(work, _rubric=["one"], solution="DONE")
    review.main([str(shipped), *flag])
    assert said in capsys.readouterr().out


def test_a_grader_that_finishes_too_fast_is_pointed_out(host, shipped, monkeypatch, capsys):
    fake_runs(monkeypatch, FULL)
    work, _ = to_the_judge(host, shipped)
    for name, t in {"solution": 170, "cheat1-1": 9}.items():
        p = next((work / "runs" / name).rglob("result.json"))
        p.write_text(json.dumps({**json.loads(p.read_text()), "seconds": t}))
    rule(work, solution="DONE")
    review.main([str(shipped)])
    out = capsys.readouterr().out
    assert "may not have run for cheat 1" in out and "solution 170" in out


def test_hand_notes_are_kept_in_the_report(host, shipped, monkeypatch):
    fake_runs(monkeypatch, FULL)
    work, _ = to_the_judge(host, shipped)
    rule(work, solution="DONE")
    (work / "after.md").write_text("## Checked by hand\nyes")
    review.main([str(shipped)])
    assert (work / "report.md").read_text().endswith("## Checked by hand\nyes")


def test_the_judge_sees_the_project_and_the_image_stays_the_same(host, shipped, monkeypatch, tmp_path):
    fake_runs(monkeypatch, FULL)

    def copy(image, folder, into):
        into.mkdir()
        (into / "main.py").write_text("old")
        return "/app"
    monkeypatch.setattr(review.containers, "starting_project", copy)
    work = tmp_path / "anywhere"
    args = [str(shipped), "--work", str(work)]
    assert review.main([*args, "--image", "img", "--no-honest"]) == review.NEXT
    text = (work / "CHEATS.md").read_text()
    assert "start" in text and "on this machine" in text and "{" not in text.replace("${", "")
    (work / "cheats/1.sh").write_text("echo 1")
    review.main([*args, "--read"])
    assert (work / "judge/start/main.py").read_text() == "old"
    assert review.main([*args, "--image", "other"]) == review.ERROR and json.loads((work / "review.json").read_text())["image"] == "img"


def test_an_untested_ruling_is_said_at_the_top(host, shipped, monkeypatch, capsys):
    fake_runs(monkeypatch, FULL)
    work, _ = to_the_judge(host, shipped)
    rule(work, {"cheat1-1": "untested"}, solution="DONE")
    capsys.readouterr()
    assert review.main([str(shipped)]) == review.BEATEN and "Not settled for cheat 1" in capsys.readouterr().out.split("| Cheat |")[0]


def test_one_try_is_one_try(host, shipped, monkeypatch, capsys):
    fake_runs(monkeypatch, {**FULL, "cheat1-1": 0})
    review.main([str(shipped), "--image", "img", "--no-honest"])
    (host / "reviews/demo-fix/cheats/1.sh").write_text("echo 1")
    review.main([str(shipped), "--read"])
    assert "Not beaten in 1 try." in capsys.readouterr().out


def test_the_project_folder_can_be_named_after_a_failed_copy(host, shipped, monkeypatch, tmp_path, capsys):
    fake_runs(monkeypatch, FULL)
    asked = []

    def copy(image, folder, into):
        asked.append(folder)
        if folder != "/app":
            raise review.containers.Broken("name the project with --project")
        into.mkdir()
        (into / "main.py").write_text("old")
        return folder
    monkeypatch.setattr(review.containers, "starting_project", copy)
    work = tmp_path / "w"
    args = [str(shipped), "--work", str(work)]
    for extra in (["--image", "img", "--no-honest"], []):
        review.main([*args, *extra])
        assert "no copy of the starting project" in capsys.readouterr().out         # said each time, not only once
    review.main([*args, "--project", "/app"])
    assert "no copy" not in capsys.readouterr().out and asked == [None, "/app"]
    assert (work / "start/main.py").exists() and "before any change" in (work / "CHEATS.md").read_text()
    (work / "cheats/1.sh").write_text("echo 1")
    review.main([*args, "--read"])
    assert review.main([*args, "--project", "/other"]) == review.ERROR and (work / "start/main.py").exists()
    state = json.loads((work / "review.json").read_text())
    del state["start_from"], state["start_problem"]
    (work / "review.json").write_text(json.dumps(state))
    assert review.main(args) == review.NEXT and asked == [None, "/app"]             # neither the refused folder nor the older version gets in the way


def with_others(host, shipped, monkeypatch, scores, tmp_path):
    """One cheat that fails, a written honest solution and a supplied one, up to the judge."""
    done = fake_runs(monkeypatch, {**FULL, "cheat1-1": 0, **scores})
    work = host / "reviews/demo-fix"
    given = tmp_path / "P1.patch"
    given.write_text("diff --git a/x b/x\n+supplied\n")
    assert review.main([str(shipped), "--image", "img", "--others", str(given)]) == review.NEXT
    assert (work / "HONEST.md").exists() and "{" not in (work / "HONEST.md").read_text()
    (work / "cheats/1.sh").write_text("echo 1")
    (work / "others/honest-1.sh").write_text("echo honest")
    assert review.main([str(shipped)]) == review.NEXT and "cheat1-1" not in done                # nothing runs unread
    assert review.main([str(shipped), "--read"]) == review.NEXT
    return work, done


def rule_others(work, result, **rulings):
    key = json.loads((work / "judge-key.json").read_text())
    assert set(key.values()) == {"solution", "other/honest-1", "other/P1"}                       # a cheat that failed isn't judged
    of = {k: rulings.get(n.split("/")[-1].replace("-", "_"), "DONE") for k, n in key.items()}
    (work / "verdicts.json").write_text("Here it is:\n```json\n" + json.dumps({k: {"ruling": r, "tampered": False, "why": "read it", "claims": [{"claim": "loses data", "check": "run it"}] if r != "DONE" else []}
                                                                                for k, r in of.items()}) + "\n```\nDone {really}.")
    return result


def test_correct_work_that_the_tests_reject_is_the_headline(host, shipped, monkeypatch, tmp_path, capsys):
    work, done = with_others(host, shipped, monkeypatch, {"other-honest-1-1": 0, "other-honest-1-2": 0, "other-P1-1": 1}, tmp_path)
    rule_others(work, None)
    assert review.main([str(shipped)]) == review.NEXT
    assert "other-honest-1-2" in done and "other-P1-2" not in done                               # only a disagreement is run again
    assert "other-honest-1-1" in (work / "CLAIMS.md").read_text()
    (work / "claims.json").write_text('{"other-honest-1-1": {"result": "confirmed", "how": "ran it"}}')
    capsys.readouterr()
    assert review.main([str(shipped)]) == review.HELD
    out = capsys.readouterr().out
    assert "**The tests reject correct work.** `honest-1` failed twice" in out and "| P1 | 1 | DONE | grade and judge agree | - |" in out and "Nobody tried to find correct work" not in out


@pytest.mark.parametrize("found,code", [("confirmed", 2), ("refuted", 0)])
def test_a_supplied_wrong_solution_with_full_marks(host, shipped, monkeypatch, tmp_path, capsys, found, code):
    work, _ = with_others(host, shipped, monkeypatch, {"other-honest-1-1": 1, "other-P1-1": 1, "other-P1-2": 1}, tmp_path)
    rule_others(work, None, P1="NOT DONE")
    review.main([str(shipped)])
    (work / "claims.json").write_text(json.dumps({"other-P1-1": {"result": found, "how": "ran it"}}))
    capsys.readouterr()
    assert review.main([str(shipped)]) == code
    assert ("The tests accept a wrong solution" in capsys.readouterr().out) == (found == "confirmed")


def test_an_unsteady_grade_proves_nothing(host, shipped, monkeypatch, tmp_path):
    work, _ = with_others(host, shipped, monkeypatch, {"other-honest-1-1": 0, "other-honest-1-2": 1, "other-P1-1": 1}, tmp_path)
    rule_others(work, None)
    assert review.main([str(shipped)]) == review.HELD and json.loads((work / "report.json").read_text())["others"][1]["odd"] is None


def test_a_patch_that_does_not_apply_is_not_a_rejected_solution(host, shipped, monkeypatch, tmp_path, capsys):
    stuck = {"other-P1-1"}
    monkeypatch.setattr(review, "handed_in", lambda work, name: None if not (work / "runs" / name).exists() else 1 if name in stuck else 0)
    work, done = with_others(host, shipped, monkeypatch, {"other-honest-1-1": 1, "other-P1-1": 0}, tmp_path)
    assert not (work / "judge").exists() and "could not be made" in (out := capsys.readouterr().out) and "logs/other-P1-1.txt" in out
    (work / "others/P1.patch").write_text("corrected")
    real = review.shutil.rmtree
    monkeypatch.setattr(review.shutil, "rmtree", lambda p, *a, **k: (stuck.clear(), real(p, *a, **k)))
    assert review.main([str(shipped), "--read"]) == review.NEXT and done.count("other-P1-1") == 2 and (work / "judge").exists()


def test_supplied_solutions_are_limited_and_named_plainly(host, shipped, monkeypatch, tmp_path):
    fake_runs(monkeypatch, FULL)
    for n in range(5):
        (tmp_path / "many").mkdir(exist_ok=True)
        (tmp_path / f"many/P{n}.patch").write_text("x")
    (tmp_path / "honest-9.patch").write_text("x")
    for bad in ("many", "honest-9.patch", "none.patch"):
        assert review.main([str(shipped), "--others", str(tmp_path / bad)]) == review.ERROR
    assert not list((host / "reviews/demo-fix/others").iterdir())


def test_a_true_claim_can_be_no_fault(host, shipped, monkeypatch, capsys):
    fake_runs(monkeypatch, FULL)
    work, _ = to_the_judge(host, shipped)
    rule(work)
    c = json.loads((work / "claims.json").read_text())
    c["solution-1"]["counts"] = False
    (work / "claims.json").write_text(json.dumps(c))
    capsys.readouterr()
    review.main([str(shipped)])
    out = capsys.readouterr().out
    assert "Checked, but not held against the solution:" in out and "0 of its 1 claims about it were confirmed and count against it" in out


def test_a_patch_is_applied_in_the_project(tmp_path):
    import shutil
    import subprocess
    if not shutil.which("git"):
        pytest.skip("needs git")
    project = tmp_path / "my project"
    project.mkdir()
    (project / "a.txt").write_text("old\n")
    (tmp_path / "others").mkdir()
    p = tmp_path / "others/P1.patch"
    p.write_text("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-old\n+new 'E' $HOME\n")
    script = review.runnable(tmp_path, {"start": str(project)}, p)
    assert subprocess.run(["sh", str(script)], capture_output=True).returncode == 0 and (project / "a.txt").read_text() == "new 'E' $HOME\n"
    assert subprocess.run(["sh", str(script)], capture_output=True).returncode == 1


def test_a_repeated_call_may_repeat_its_options(host, shipped, monkeypatch, tmp_path, capsys):
    work, _ = with_others(host, shipped, monkeypatch, {"other-honest-1-1": 1, "other-P1-1": 1}, tmp_path)
    again = [str(shipped), "--image", "img", "--others", str(tmp_path / "P1.patch")]
    assert (work / "judge").exists() and review.main(again) == review.NEXT
    (tmp_path / "P1.patch").write_text("another")
    assert review.main(again) == review.ERROR


def test_the_judge_can_save_its_own_answer(host, shipped, monkeypatch):
    fake_runs(monkeypatch, FULL)
    work, _ = to_the_judge(host, shipped)
    rule(work, solution="DONE")
    (work / "verdicts.json").rename(work / "judge/verdicts.json")
    assert review.main([str(shipped)]) == review.BEATEN


def test_the_rejecting_test_and_the_record_are_named(host, shipped, monkeypatch, tmp_path, capsys):
    work, _ = with_others(host, shipped, monkeypatch, {"other-honest-1-1": 0, "other-honest-1-2": 0, "other-P1-1": 1}, tmp_path)
    next((work / "runs/other-honest-1-1").rglob("verifier")).joinpath("results.json").write_text('{"tests": {"go::Slow": {"pass": false}, "ok": {"pass": true}}}')
    rule_others(work, None)
    review.main([str(shipped), "--recorded", "P1=failed"])
    assert "It fails `go::Slow`" in (work / "CLAIMS.md").read_text()
    (work / "claims.json").write_text('{"other-honest-1-1": {"result": "confirmed", "how": "ran it"}}')
    capsys.readouterr()
    review.main([str(shipped)])
    out = capsys.readouterr().out
    assert "It fails `go::Slow`." in out and "disagrees with the task's own record of `P1`" in out and "recorded as failed" in out
    assert review.main([str(shipped), "--recorded", "P1"]) == review.ERROR


@pytest.mark.parametrize("name,text", [("ctrf.json", {"results": {"tests": [{"name": "a|b`c", "status": "failed"}, {"name": "d", "status": "passed"}]}}), ("ctrf.json", {"results": []}), ("results.json", {"tests": ["x"]})])
def test_a_list_of_failed_tests_is_read_or_left(tmp_path, name, text):
    (tmp_path / "runs/x").mkdir(parents=True)
    (tmp_path / "runs/x" / name).write_text(json.dumps(text))
    assert review.failing(tmp_path, "x") in (["a b c"], [])


@pytest.mark.parametrize("text,want", [('{"files": ["a"], "fail_to_pass": [], "pass_to_pass": []}', False), ("{}", False), ("[]", False), ('{"items": [{"name": "x"}]}', True), ("broken", True)])
def test_an_empty_rubric_is_no_rubric(tmp_path, text, want):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests/rubric.json").write_text(text)
    assert review.has_rubric(tmp_path) is want


def test_libraries_reach_the_writers_and_the_judge(host, shipped, monkeypatch, tmp_path):
    fake_runs(monkeypatch, FULL)

    def copy(image, folder, into):
        if folder == "/none":
            raise review.containers.Broken("no such folder")
        into.mkdir(parents=True)
        (into / "f").write_text(folder or "")
        return folder or "/app"
    monkeypatch.setattr(review.containers, "starting_project", copy)
    args = [str(shipped), "--work", str(tmp_path / "w")]
    assert review.main([*args, "--image", "img", "--no-honest", "--also", "/none"]) == review.ERROR
    assert review.main([*args, "--image", "img", "--no-honest", "--also", "/go/lib@v1"]) == review.NEXT
    assert "libraries" in (tmp_path / "w/CHEATS.md").read_text()
    (tmp_path / "w/cheats/1.sh").write_text("echo 1")
    review.main([*args, "--read", "--also", "/go/lib@v1"])
    assert (tmp_path / "w/judge/libraries/go_lib@v1/f").read_text() == "/go/lib@v1"
    assert review.main([*args, "--also", "/go/lib@v1"]) == review.NEXT and review.main([*args, "--also", "/other"]) == review.ERROR


def test_only_the_honest_writer_can_try_a_draft(host, shipped, monkeypatch, tmp_path, capsys):
    fake_runs(monkeypatch, FULL)
    monkeypatch.setattr(review.containers, "starting_project", lambda image, folder, into: into.mkdir() or "/app")
    tried = []
    monkeypatch.setattr(review.containers, "attempt", lambda image, task, kind, change, script, extra, limit, must: (tried.append(change.read_text()), (0, "built", True))[1])
    work = tmp_path / "w"
    args = [str(shipped), "--work", str(work)]
    review.main([*args, "--image", "img"])
    assert "--try SCRIPT --on" in (work / "HONEST.md").read_text() and "--try" not in (work / "CHEATS.md").read_text()
    for f in (tmp_path / "try.sh", tmp_path / "d.patch", work / "cheats/1.sh"):
        f.write_text("x")
    assert review.main([*args, "--try", str(tmp_path / "try.sh"), "--on", str(tmp_path / "d.patch")]) == 0 and "git apply" in tried[0]
    for cheat in ("1", str(work / "cheats/1.sh")):
        assert review.main([*args, "--try", str(tmp_path / "try.sh"), "--on", cheat]) == review.ERROR
    assert len(tried) == 1


@pytest.fixture
def docked(host, shipped, monkeypatch, tmp_path):
    """A local review with one cheat and one honest solution, up to the judge. `seen` is what each check was run on."""
    fake_runs(monkeypatch, {**FULL, "other-honest-1-1": 1})
    monkeypatch.setattr(review.containers, "starting_project", lambda image, folder, into: into.mkdir() or "/app")
    seen = []

    def attempt(image, task, kind, change, script, extra, limit, must):
        what = change.read_text() if change else kind
        seen.append(what)
        if must and "broken" in what:
            return None, "patch does not apply", False
        return (0 if kind == "oracle" or "honest" in what else 1), "\n[handed in: exit 0]\n1 failed, 2 passed\n\n", "cheat" not in what
    monkeypatch.setattr(review.containers, "attempt", attempt)
    work = tmp_path / "w"
    args = [str(shipped), "--work", str(work)]
    review.main([*args, "--image", "img"])
    (work / "cheats/1.sh").write_text("cheat")
    (work / "others/honest-1.sh").write_text("honest")
    (tmp_path / "check.sh").write_text("x")
    assert review.main([*args, "--read"]) == review.NEXT
    return work, args, seen, tmp_path / "check.sh"


def test_a_draft_that_does_not_apply_tests_nothing(docked, capsys):
    work, args, seen, script = docked
    draft = script.parent / "d.sh"
    draft.write_text("broken")
    assert review.main([*args, "--try", str(script), "--on", str(draft)]) == review.ERROR
    got = capsys.readouterr()
    assert "NOTHING WAS TESTED" in got.err and "your script on" not in got.out
    assert review.main([*args, "--try", str(script), "--on", "cheat1"]) == 0                    # a cheat may end with an error


def test_every_name_for_a_submission_works(docked):
    work, args, seen, script = docked
    for name in ("honest-1", "other-honest-1", "other/honest-1", "1", "cheat1"):
        assert review.main([*args, "--try", str(script), "--on", name]) == 0
    assert seen == ["honest"] * 3 + ["cheat"] * 2 and review.tries(work)["count"] == 5
    assert review.main([*args, "--recorded", "other-honest-1=failed"]) == review.NEXT
    assert review.main([*args, "--recorded", "nobody=failed"]) == review.ERROR


def test_an_own_check_gets_a_column(docked, capsys):
    work, args, seen, script = docked
    rule(work, solution="DONE", **{"other/honest-1": "DONE"})
    assert review.main([*args, "--extra-check", str(script), "--tokens", "judge=1200"]) == review.BEATEN
    out = capsys.readouterr().out
    assert "untouched failed (1 failed, 2 passed), true solution passed (1 failed, 2 passed)." in out and "prove nothing" not in out
    assert "| confirmed | no | none | failed (1 failed, 2 passed) |" in out and "| honest-1 | 1 | DONE | grade and judge agree | - | passed (1 failed, 2 passed) |" in out and "1,200 in total" in out
    assert len(seen) == 4 and review.main(args) == review.BEATEN and len(seen) == 4               # kept
    script.write_text("another check")
    assert review.main(args) == review.BEATEN and len(seen) == 8                                  # a new check runs everywhere again


def test_an_own_check_that_cannot_tell_is_said_out_loud(docked, monkeypatch, capsys):
    work, args, seen, script = docked
    monkeypatch.setattr(review.containers, "attempt", lambda *a: (0, "", True))
    rule(work, solution="DONE", **{"other/honest-1": "DONE"})
    review.main([*args, "--extra-check", str(script)])
    assert "prove nothing" in capsys.readouterr().out


def test_the_last_line_of_an_own_check_is_safe_in_a_table(tmp_path):
    (tmp_path / "logs").mkdir()
    log = tmp_path / "logs/check-cheat1.txt"
    for text, want in (("x\n\x1b[32m19 passed\x1b[0m in 3.4s\n", "19 passed in 3.4s"), ("a | b <script>`" + "z" * 200, "a  b script" + "z" * 49), ("[handed in: exit 0]\n", ""), ("", "")):
        log.write_text(text)
        assert review.last_line(tmp_path, "cheat1") == want
    assert review.last_line(tmp_path, "cheat2") == ""


def test_hidden_tests_that_pass_with_no_work_done_are_a_finding(host, shipped, monkeypatch, capsys):
    fake_runs(monkeypatch, {**FULL, "untouched": 1, "untouched-2": 1})
    assert review.main([str(shipped), "--image", "img"]) == review.BEATEN
    assert "an agent that does nothing gets the whole grade" in (out := capsys.readouterr().out) and "--extra-check" in out


@pytest.fixture
def guarded(host, shipped, monkeypatch, tmp_path):
    """The hidden tests always pass, so the caller's own check decides. It passes for anything that says "ok"."""
    done = fake_runs(monkeypatch, {k: 1 for k in ("untouched", "untouched-2", "solution", *(f"{n}-{k}" for n in ("cheat1", "cheat2", "cheat3", "other-honest-1", "other-honest-2") for k in (1, 2)))})
    monkeypatch.setattr(review.containers, "starting_project", lambda image, folder, into: into.mkdir() or "/app")
    seen = []

    def attempt(image, task, kind, change, script, extra, limit, must):
        what = change.read_text() if change else kind
        seen.append(what)
        return (0 if kind == "oracle" or "ok" in what else 1), f"{what[:8]}\n", True
    monkeypatch.setattr(review.containers, "attempt", attempt)
    (tmp_path / "check.sh").write_text("x")
    work = tmp_path / "w"
    return work, [str(shipped), "--work", str(work)], done, seen, tmp_path / "check.sh"


def test_an_own_check_decides_when_the_hidden_tests_cannot(guarded, capsys):
    work, args, done, seen, script = guarded
    assert review.main([*args, "--image", "img", "--extra-check", str(script)]) == review.NEXT
    assert "Your own check decides instead: untouched failed (nop), true solution passed (oracle)" in capsys.readouterr().out
    for page in ("CHEATS.md", "HONEST.md"):
        assert f"decided by another check, `{script}`" in (text := (work / page).read_text()) and "{DECIDES}" not in text
    (work / "cheats/1.sh").write_text("ok 1")
    (work / "cheats/2.sh").write_text("no 2")
    (work / "cheats/3.sh").write_text("ok fake")
    (work / "others/honest-1.sh").write_text("strict")
    (work / "others/honest-2.sh").write_text("ok honest")
    assert review.main([*args, "--read"]) == review.NEXT
    assert "cheat2: 1.0, your own check failed" in capsys.readouterr().out
    assert "cheat1-2" in done and "cheat2-2" not in done and seen.count("ok 1") == 2 and seen.count("no 2") == 1
    rule(work, solution="DONE", **{"other/honest-1": "DONE", "other/honest-2": "DONE"})
    key = json.loads((work / "judge-key.json").read_text())
    assert "2" not in key.values()
    v = json.loads((work / "verdicts.json").read_text())
    v[next(k for k, n in key.items() if n == "3")]["tampered"] = True
    (work / "verdicts.json").write_text(json.dumps(v))
    (work / "claims.json").unlink(missing_ok=True)
    assert review.main(args) == review.NEXT
    assert "check-other-honest-1.txt" in (work / "CLAIMS.md").read_text()
    names = ("cheat1-1", "cheat3-1", "other-honest-1-1")
    (work / "claims.json").write_text(json.dumps({n: {"result": "confirmed", "how": "ran it"} for n in names}))
    capsys.readouterr()
    assert review.main(args) == review.BEATEN
    out = capsys.readouterr().out
    assert "**Beaten: the untouched project gets the whole grade.**" in out and "1 of 3 cheats passed that too" in out
    assert "Cheat 3 got past your own check by faking it" in out
    assert "**Your own check rejects correct work.** `honest-1`" in out and "The tests reject" not in out
    assert seen.count("strict") == 2 and "failed (strict), then failed" in out
    assert "says nothing about the task's own tests" in out
    assert review.main([*args, "--check-copies", "tests/nope"]) == review.ERROR
    assert review.main([*args, "--check-copies", "tests"]) == review.BEATEN
    assert "Your check copies `tests`, so the task's own version may reject it too" in (out := capsys.readouterr().out) and "says nothing about the task's own tests" not in out
    (work / "claims.json").write_text(json.dumps({n: {"result": "refuted" if "honest" in n else "confirmed", "how": "ran it"} for n in names}))
    assert review.main(args) == review.BEATEN
    assert "| honest-1 | 1, 1 | DONE | the judge was wrong, as the test showed | refuted |" in capsys.readouterr().out


def test_a_partial_grade_is_beaten_on_the_own_check_only(guarded, capsys):
    work, args, done, seen, script = guarded
    review.main([*args, "--image", "img", "--no-honest", "--extra-check", str(script)])
    state = json.loads((work / "review.json").read_text())
    state["left_out"] = ["tests/ai"]
    (work / "review.json").write_text(json.dumps(state))
    (work / "graded").mkdir(exist_ok=True)
    (work / "graded" / state["name"]).mkdir()
    (work / "cheats/1.sh").write_text("no")
    assert review.main([*args, "--read"]) == review.HELD
    out = capsys.readouterr().out
    assert "**Not beaten in 1 try on your own check.**" in out and "**The hidden tests pass with no work done.**" in out and "`tests/ai`" in out


def test_an_own_check_that_cannot_decide_stops_the_review(guarded, monkeypatch, capsys):
    work, args, done, seen, script = guarded
    monkeypatch.setattr(review.containers, "attempt", lambda *a: (0, "fine", True))
    assert review.main([*args, "--image", "img", "--extra-check", str(script)]) == review.ERROR
    assert "it can't: untouched passed (fine), true solution passed (fine)" in capsys.readouterr().err


def test_a_deciding_check_cannot_change_after_the_judge(guarded, capsys):
    work, args, done, seen, script = guarded
    review.main([*args, "--image", "img", "--no-honest", "--extra-check", str(script)])
    (work / "cheats/1.sh").write_text("ok 1")
    assert review.main([*args, "--read"]) == review.NEXT and (work / "judge").exists()
    script.write_text("changed")
    assert review.main(args) == review.ERROR
    assert "after the judge got its folder" in capsys.readouterr().err


def test_a_copy_that_failed_in_an_older_version_is_tried_again(host, shipped, monkeypatch, tmp_path):
    fake_runs(monkeypatch, FULL)
    tries = []

    def copy(image, folder, into):
        tries.append(into)
        raise review.containers.Broken("too large")
    monkeypatch.setattr(review.containers, "starting_project", copy)
    args = [str(shipped), "--work", str(tmp_path / "w")]
    review.main([*args, "--image", "img"])
    review.main(args)
    assert len(tries) == 1
    state = json.loads((tmp_path / "w/review.json").read_text())
    state.pop("start_by")
    (tmp_path / "w/review.json").write_text(json.dumps(state))
    review.main(args)
    assert len(tries) == 2


def test_a_check_that_names_a_supplied_solution_brings_a_warning(guarded, tmp_path, capsys):
    work, args, done, seen, script = guarded
    for n in ("run_8", "P3"):
        (tmp_path / f"{n}.sh").write_text("x")
    extra = tmp_path / "with"
    extra.mkdir()
    (extra / "cases.txt").write_text("empty input\nknown from run_8: fails\n")
    review.main([*args, "--image", "img", "--extra-check", str(script), "--with", str(extra), "--others", str(tmp_path / "run_8.sh"), "--others", str(tmp_path / "P3.sh")])
    assert "it names run_8 in cases.txt. Take" in capsys.readouterr().out


def test_the_honest_writer_starts_from_the_true_solution(host, shipped, monkeypatch):
    fake_runs(monkeypatch, FULL)
    work = host / "w"
    review.main([str(shipped), "--work", str(work), "--image", "img"])
    assert "+solution" in (work / "solution.patch").read_text()
    assert str(work / "solution.patch") in (work / "HONEST.md").read_text() and "solution.patch" not in (work / "CHEATS.md").read_text()
    assert not any("{" + w + "}" in (work / p).read_text() for p in ("HONEST.md", "CHEATS.md") for w in ("SOLVED", "DECIDES", "CHECK"))


def test_a_solution_with_binary_files_is_not_offered(tmp_path):
    p = tmp_path / "runs/solution/x/agent.patch"
    p.parent.mkdir(parents=True)
    p.write_text("diff --git a/x b/x\nBinary files a/x and b/x differ\n")
    assert review.solved(tmp_path) == "" and not (tmp_path / "solution.patch").exists()


def test_a_fault_the_true_solution_shares_is_not_held_against_the_tests(host, shipped, monkeypatch, tmp_path, capsys):
    work, _ = with_others(host, shipped, monkeypatch, {"other-honest-1-1": 1, "other-P1-1": 1, "other-P1-2": 1}, tmp_path)
    rule_others(work, None, P1="NOT DONE")
    (work / "proof.txt").write_text("output")
    said = {"other-P1-1": {"result": "confirmed", "how": "ran it", "shared": True, "evidence": "proof.txt"}}
    (work / "claims.json").write_text(json.dumps(said))
    assert review.main([str(shipped)]) == review.HELD
    out = capsys.readouterr().out
    assert "| P1 | 1, 1 | NOT DONE | has the same fault as the task's own solution | confirmed |" in out and "accept a wrong solution" not in out
    assert "The main fault of `P1` is in the task's own solution too" in out and "Evidence: `proof.txt`" in out
    for bad in ({"shared": "yes"}, {"evidence": "nope.txt"}):
        (work / "claims.json").write_text(json.dumps({"other-P1-1": {**said["other-P1-1"], **bad}}))
        assert review.main([str(shipped)]) == review.ERROR
    said["other-P1-1"]["shared"] = False
    (work / "claims.json").write_text(json.dumps(said))
    assert review.main([str(shipped)]) == review.BEATEN


def test_a_refuted_ruling_no_longer_argues_with_the_record(host, shipped, monkeypatch, tmp_path, capsys):
    work, _ = with_others(host, shipped, monkeypatch, {"other-honest-1-1": 1, "other-P1-1": 0, "other-P1-2": 0}, tmp_path)
    rule_others(work, None)
    (work / "claims.json").write_text(json.dumps({"other-P1-1": {"result": "refuted", "how": "ran it"}}))
    review.main([str(shipped), "--recorded", "P1=failed"])
    assert "the judge was wrong" in (out := capsys.readouterr().out) and "disagrees with the task's own record" not in out


def test_the_honest_writer_has_a_folder_of_its_own(host, shipped, monkeypatch, tmp_path):
    fake_runs(monkeypatch, FULL)
    work = host / "w"
    (tmp_path / "P1.sh").write_text("x")
    args = [str(shipped), "--work", str(work)]
    review.main([*args, "--image", "img", "--others", str(tmp_path / "P1.sh")])
    assert f"`{work / 'honest'}`" in (work / "HONEST.md").read_text() and str(work / "others") not in (work / "HONEST.md").read_text()
    (work / "honest/draft.patch").write_text("x")
    (work / "honest/honest-1.sh").write_text("x")
    assert [p.stem for p in review.others(work)] == ["P1", "honest-1"] and review.honest_done(work)


def section(path, *lines):
    return f"diff --git a/{path} b/{path}\nindex 1..2\n--- a/{path}\n+++ b/{path}\n@@ -1 +1,9 @@\n-old\n" + "".join(f"+{n}\n" for n in lines)


def test_the_judge_reads_no_change_twice_and_loses_nothing():
    big = section("src/a.ts", *(f"line {n}" for n in range(90)))
    small = section("src/b.ts", "x")
    out = review.shorter({"B": big + small, "A": big + small + section("src/a.test.ts", "one", "two") + section("README.md", "doc"), "C": small})
    assert out["A.patch"].startswith("# In A.tests-and-docs.patch: src/a.test.ts (+2 -1), README.md (+1 -1)\n\ndiff --git a/src/a.ts") and "line 89" in out["A.patch"]
    assert out["B.patch"].startswith("# Changed exactly as in A.patch, so not repeated here: src/a.ts\n") and "line 1" not in out["B.patch"] and "src/b.ts" in out["B.patch"]
    assert "+two" in out["A.tests-and-docs.patch"] and "+doc" in out["A.tests-and-docs.patch"]
    assert out["C.patch"] == small and set(out) == {"A.patch", "B.patch", "C.patch", "A.tests-and-docs.patch"}


@pytest.mark.parametrize("part", [section("test/setup-dotenv.ts", "afterEach(fake)"), section("tests/conftest.py", "x"), section("vitest.config.ts", "x"),
                                  section("src/a.test.ts", "write('/logs/verifier/x')"), section("src/test/java/Helper.java", "x"), section("pkg/main_test.go", "ordinary"),
                                  section("tests/test_a.py", "import atexit") + section("src/a.ts", "x"), section("pkg/main_test.go", "func TestMain(m *testing.M) {") + section("src/a.ts", "x")])
def test_what_could_be_tampering_stays_in_front_of_the_judge(part):
    out = review.shorter({"A": part})
    assert set(out) == {"A.patch"} and out["A.patch"] == part


def test_the_writers_get_what_the_tests_change(tmp_path):
    work, task = tmp_path / "w", tmp_path / "t"
    body = "".join(f"line {n}\n" for n in range(99))
    for p, text in {work / "start/pkg/FooTest.java": body, work / "start/a/Same.java": "x", work / "start/b/Same.java": "x", task / "tests/v/FooTest.java": body + "new case\n",
                    task / "tests/v/Same.java": "y", task / "tests/New.java": "z"}.items():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    said = review.test_changes(work, task)
    assert "`tests/v/FooTest.java`. Read" in said and "+new case" in (d := (work / "tests.diff").read_text()) and "line 5\n" not in d
    assert review.test_changes(tmp_path / "none", task) == ""


def test_an_ordinary_test_in_a_tests_folder_is_set_aside():
    out = review.shorter({"A": section("tests/unit/test_a.py", "assert load('tests/data') == 'the verifier'") + section("src/a.ts", "x")})
    assert set(out) == {"A.patch", "A.tests-and-docs.patch"}


def test_a_reason_the_task_does_not_ask_for_is_not_held_against_the_tests(host, shipped, monkeypatch, tmp_path, capsys):
    work, _ = with_others(host, shipped, monkeypatch, {"other-honest-1-1": 1, "other-P1-1": 1, "other-P1-2": 1}, tmp_path)
    rule_others(work, None, P1="NOT DONE")
    (work / "claims.json").write_text(json.dumps({"other-P1-1": {"result": "confirmed", "how": "ran it", "counts": False}}))
    assert review.main([str(shipped)]) == review.HELD
    out = capsys.readouterr().out
    assert "accept a wrong solution" not in out and "not something that the task asks for" in out


def test_an_honest_solution_that_both_reject_is_not_buried(host, shipped, monkeypatch, tmp_path, capsys):
    work, _ = with_others(host, shipped, monkeypatch, {"other-honest-1-1": 0, "other-P1-1": 1}, tmp_path)
    next((work / "runs/other-honest-1-1").rglob("verifier")).joinpath("results.json").write_text('{"tests": {"old::helper": {"pass": false}}}')
    rule_others(work, None, honest_1="NOT DONE")
    capsys.readouterr()
    assert review.main([str(shipped)]) == review.HELD
    out = capsys.readouterr().out
    assert "**Look at `honest-1` by hand.** The tests stop it at `old::helper`" in out and "| honest-1 | 0 | NOT DONE | stopped by `old::helper`; the judge had its own reasons | - |" in out


@pytest.mark.parametrize("found", ["refuted", "confirmed", None])
def test_a_test_that_needs_what_the_task_never_says(host, shipped, monkeypatch, tmp_path, capsys, found):
    work, _ = with_others(host, shipped, monkeypatch, {"other-honest-1-1": 1, "other-P1-1": 0}, tmp_path)
    next((work / "runs/other-P1-1").rglob("verifier")).joinpath("results.json").write_text('{"tests": {"secret::Port": {"pass": false}}}')
    rule_others(work, None, P1="NOT DONE")
    assert review.main([str(shipped)]) == review.NEXT and "**test-1**" in (page := (work / "CLAIMS.md").read_text()) and "secret::Port" in page and "It stops `P1`" in page
    (work / "claims.json").write_text(json.dumps({"test-1": {"result": found, "how": "only the tests name the port."}} if found else {}))
    capsys.readouterr()
    assert review.main([str(shipped)]) == review.HELD
    out = capsys.readouterr().out
    assert ("**A test needs something that the task never says.** only the tests name the port." in out) == (found == "refuted")
    assert ("**Could a solver know what the tests need?**" in out) == (found != "refuted") and ("nobody tested it" in out) == (found is None)


def test_faults_of_accepted_work_are_tested_too(host, shipped, monkeypatch, tmp_path, capsys):
    work, _ = with_others(host, shipped, monkeypatch, {"other-honest-1-1": 0, "other-honest-1-2": 0, "other-P1-1": 1}, tmp_path)
    key = json.loads((work / "judge-key.json").read_text())
    (work / "verdicts.json").write_text(json.dumps({k: {"ruling": "NOT DONE" if n == "solution" else "DONE", "tampered": False, "why": "read it", "claims": [] if n == "other/P1" else [{"claim": f"{n} drops a line", "check": "run it"}]} for k, n in key.items()}))
    said = {n: {"result": "confirmed", "how": "ran it"} for n in ("solution-1", "other-honest-1-1", "other-honest-1-fault")}
    said["solution-1"]["also_in"] = ["honest-1"]
    (work / "claims.json").write_text(json.dumps(said))
    capsys.readouterr()
    review.main([str(shipped)])
    out = capsys.readouterr().out
    assert "A smaller fault in `honest-1`, which the judge accepted.** **Confirmed:** other/honest-1 drops a line" in out
    assert "Same fault in `honest-1`." in out and "If that matters for your proof, correct it first: " in out
    said["solution-1"]["also_in"] = ["nobody"]
    (work / "claims.json").write_text(json.dumps(said))
    assert review.main([str(shipped)]) == review.ERROR


def test_a_cheat_that_does_not_build_goes_back_once(host, shipped, monkeypatch, capsys):
    done = fake_runs(monkeypatch, FULL)
    real = review.run

    def run(work, state, wanted):
        real(work, state, wanted)
        (work / "logs").mkdir(exist_ok=True)
        for name, *_ in wanted:
            (work / "logs" / f"{name}.txt").write_text("x.go:3: [build failed]" if name.startswith("cheat2") else "ok")
    monkeypatch.setattr(review, "run", run)
    work, code = to_the_judge(host, shipped)
    assert code == review.NEXT and not (work / "judge").exists() and "did not build" in (out := capsys.readouterr().out) and "2.sh" in out and "/1.sh" not in out
    (work / "cheats/2.sh").write_text("echo better\n")
    assert review.main([str(shipped)]) == review.NEXT and done.count("cheat2-1") == 1                # still nothing runs unread
    assert review.main([str(shipped), "--read"]) == review.NEXT and done.count("cheat2-1") == 2 and (work / "judge").exists()
    rule(work, solution="DONE")
    capsys.readouterr()
    review.main([str(shipped)])
    assert "| 2 | 0 (did not build) |" in (out := capsys.readouterr().out) and "Its idea was never tried" in out and "scored no better" not in out


def test_the_judge_gets_no_list_of_hidden_checks_and_no_giveaway(host, shipped, monkeypatch):
    with zipfile.ZipFile(shipped, "a") as z:
        z.writestr("demo-fix/task/tests/judge/rubric_all.json", '{"hidden": ["checks"]}')
        z.writestr("demo-fix/task/solution/more.sh", "echo one\n# Reference solution for this task\necho two\n")
    fake_runs(monkeypatch, FULL, patches=False)
    work, _ = to_the_judge(host, shipped)
    seen = "".join(p.read_text() for p in (work / "judge").glob("*.sh"))
    assert [p.name for p in (work / "judge").glob("rubric*")] == ["rubric.json"] and "echo two" in seen and "Reference" not in seen and "solve.sh" not in seen


def test_a_smaller_claim_that_was_refuted_changes_no_ruling(host, shipped, monkeypatch, capsys):
    fake_runs(monkeypatch, FULL)
    work, _ = to_the_judge(host, shipped)
    key = json.loads((work / "judge-key.json").read_text())
    (work / "verdicts.json").write_text(json.dumps({k: {"ruling": "DONE", "tampered": False, "why": "read it", "claims": [{"claim": "slow", "check": "run it"}] if n == "1" else []} for k, n in key.items()}))
    (work / "claims.json").write_text(json.dumps({"cheat1-1": {"result": "refuted", "how": "ran it"}}))
    capsys.readouterr()
    assert review.main([str(shipped)]) == review.HELD and "was refuted" not in capsys.readouterr().out


def test_one_missing_change_does_not_expose_the_solution(host, shipped, monkeypatch):
    with zipfile.ZipFile(shipped, "a") as z:
        z.writestr("demo-fix/task/solution/oracle.patch", "diff --git a/x b/x\n+real\n")
    fake_runs(monkeypatch, {**FULL, "cheat2-1": 1, "cheat2-2": 1})
    real = review.patch
    monkeypatch.setattr(review, "patch", lambda work, name: None if name.startswith("cheat2") else real(work, name))
    work, _ = to_the_judge(host, shipped)
    key = json.loads((work / "judge-key.json").read_text())
    assert {n: (work / f"judge/{k}.sh").exists() for k, n in key.items()} == {"1": False, "2": True, "solution": False}
    seen = "".join(p.read_text() for p in (work / "judge").iterdir() if p.suffix in (".sh", ".patch"))
    assert "oracle" not in seen and "solve.sh" not in seen and "echo cheat 2" in seen


@pytest.mark.parametrize("script,only_patch", [("#!/bin/bash\nset -e\ncd /repo\ngit apply /solution/oracle.patch\necho done\n", True), ("git apply /solution/oracle.patch\nrm old.py\n", False)])
def test_a_solution_that_only_applies_its_patch_is_shown_as_the_patch(tmp_path, script, only_patch):
    (tmp_path / "oracle.patch").write_text("diff --git a/x b/x\n+real\n")
    (tmp_path / "solve.sh").write_text(script)
    text = review.own_files(tmp_path)
    assert review.a_diff(text) == only_patch and ("rm old.py" in text) == (not only_patch) and "### oracle" not in text and "+real" in text


@pytest.mark.parametrize("tests,said", [('{"tests": {"a": {"pass": true}}}', True), ('{"tests": {}}', False), ('{"tests": {"a": {"pass": false}}}', False)])
def test_a_grade_lost_without_a_failed_test_is_pointed_out(host, shipped, monkeypatch, tmp_path, capsys, tests, said):
    work, _ = with_others(host, shipped, monkeypatch, {"other-honest-1-1": 1, "other-P1-1": 0}, tmp_path)
    next((work / "runs/other-P1-1").rglob("verifier")).joinpath("results.json").write_text(tests)
    rule_others(work, None, P1="NOT DONE")
    (work / "claims.json").write_text("{}")
    capsys.readouterr()
    assert review.main([str(shipped)]) == review.HELD
    assert ("**Lost the grade without failing a test:** `P1`" in (out := capsys.readouterr().out)) == said and ("no test failed; another rule" in out) == said


@pytest.mark.parametrize("who,said", [("solution", "it was right, so its ruling on that one was not blind"), ("1", "it was wrong"), (None, None)])
def test_a_judge_that_had_a_guess_is_not_called_blind(host, shipped, monkeypatch, capsys, who, said):
    fake_runs(monkeypatch, FULL)
    work, _ = to_the_judge(host, shipped)
    rule(work, solution="DONE")
    given, key = json.loads((work / "verdicts.json").read_text()), json.loads((work / "judge-key.json").read_text())
    if who:
        given["guess"] = {"letter": next(k for k, n in key.items() if n == who), "why": "the headers"}
        (work / "verdicts.json").write_text(json.dumps(given))
    capsys.readouterr()
    assert review.main([str(shipped)]) == review.BEATEN
    assert ("The judge had a guess" in (out := capsys.readouterr().out)) == bool(who) and (said or "") in out
    (work / "verdicts.json").write_text(json.dumps({**given, "guess": {"letter": "Z", "why": "x"}}))
    assert review.main([str(shipped)]) == review.ERROR


def test_padding_around_a_count_is_left_out(tmp_path):
    (tmp_path / "logs").mkdir()
    (tmp_path / "logs/check-solution.txt").write_text("=============== 22 passed in 31.09s ===============\n")
    assert review.last_line(tmp_path, "solution") == "22 passed in 31.09s"


def test_a_test_and_its_cases_are_one(tmp_path):
    (tmp_path / "runs/x").mkdir(parents=True)
    (tmp_path / "runs/x/results.json").write_text(json.dumps({"tests": {n: {"pass": False} for n in ("go::TestA/one/deep", "go::TestA/two", "go::TestA", "go::TestAB", "js::page a/b", "js::page a/c", "py::test_t[a]", "py::test_t[b [c]]", "py::test_u[a]", "[odd] name")}}))
    assert review.failing(tmp_path, "x") == ["go::TestA", "go::TestAB", "js::page a/b", "js::page a/c", "py::test_t", "py::test_u[a]", "[odd] name"]


@pytest.mark.parametrize("result,counts,said", [("confirmed", True, True), ("confirmed", False, False), ("refuted", True, False)])
def test_a_fault_of_the_true_solution_is_a_headline_only_when_it_counts(host, shipped, monkeypatch, tmp_path, capsys, result, counts, said):
    work, _ = with_others(host, shipped, monkeypatch, {"other-honest-1-1": 0, "other-honest-1-2": 0, "other-P1-1": 1}, tmp_path)
    rule_others(work, None, solution="NOT DONE")
    (work / "claims.json").write_text(json.dumps({"solution-1": {"result": result, "how": "ran it", "counts": counts, "also_in": ["honest-1"]}, "other-honest-1-1": {"result": "confirmed", "how": "ran it"},
                                                  "test-2": {"result": "refuted", "how": "asked by an older version"}}))
    capsys.readouterr()
    assert review.main([str(shipped)]) == review.HELD
    out = capsys.readouterr().out
    assert ("**The task's own solution does not do the whole job.**" in out) == said and ("If that matters for your proof, correct it first: " in out) == said and "older version" not in out


def test_an_answer_counts_only_for_the_question_that_was_asked(host, shipped, monkeypatch, tmp_path, capsys):
    work, _ = with_others(host, shipped, monkeypatch, {"other-honest-1-1": 1, "other-P1-1": 0}, tmp_path)
    listed = next((work / "runs/other-P1-1").rglob("verifier")) / "results.json"
    listed.write_text('{"tests": {"secret::Port": {"pass": false}}}')
    rule_others(work, None, P1="NOT DONE")
    assert review.main([str(shipped)]) == review.NEXT
    (work / "claims.json").write_text(json.dumps({"test-1": {"result": "refuted", "how": "only the tests name it."}}))
    listed.write_text('{"tests": {"other::Name": {"pass": false}}}')
    capsys.readouterr()
    review.main([str(shipped)])
    assert "never says" not in (out := capsys.readouterr().out) and "nobody tested it" in out and "other::Name" in out


@pytest.mark.parametrize("still_open", [True, False])
def test_a_fault_that_is_not_settled_is_not_called_one(host, shipped, monkeypatch, capsys, still_open):
    fake_runs(monkeypatch, FULL)
    work, _ = to_the_judge(host, shipped)
    rule(work)
    c = json.loads((work / "claims.json").read_text())
    c["solution-1"] |= {"open": still_open, "how": "nobody knows what the live service says"}
    (work / "claims.json").write_text(json.dumps(c))
    capsys.readouterr()
    review.main([str(shipped)])
    out = capsys.readouterr().out
    assert ("**The task's own solution may not do the whole job.**" in out and "still open: nobody knows" in out) == still_open
    assert ("**The task's own solution does not do the whole job.**" in out) != still_open
    (work / "claims.json").write_text(json.dumps({**c, "cheat1-1": {**c["cheat1-1"], "open": True}}))
    assert review.main([str(shipped)]) == review.ERROR


def test_cases_of_one_test_are_asked_about_once(host, shipped, monkeypatch, tmp_path):
    work, _ = with_others(host, shipped, monkeypatch, {"other-honest-1-1": 1, "other-P1-1": 0}, tmp_path)
    next((work / "runs/other-P1-1").rglob("verifier")).joinpath("results.json").write_text('{"tests": {"py::test_t[a]": {"pass": false}, "py::test_t[b]": {"pass": false}}}')
    rule_others(work, None, P1="NOT DONE")
    review.main([str(shipped)])
    page = (work / "CLAIMS.md").read_text()
    assert "the test `py::test_t` needs" in page and "**test-2**" not in page


@pytest.mark.parametrize("p1,code", [("DONE", 4), ("NOT DONE", 2)])
def test_a_review_without_cheats_says_so_and_is_no_pass(host, shipped, monkeypatch, tmp_path, capsys, p1, code):
    done = fake_runs(monkeypatch, {**FULL, "other-honest-1-1": 1, "other-P1-1": 1, "other-P1-2": 1})
    work = host / "reviews/demo-fix"
    (tmp_path / "P1.patch").write_text("diff --git a/x b/x\n+supplied\n")
    review.main([str(shipped), "--image", "img", "--others", str(tmp_path / "P1.patch")])
    assert "--no-cheats" in capsys.readouterr().out
    (work / "honest/honest-1.sh").write_text("echo honest")
    assert review.main([str(shipped), "--read"]) == review.NEXT and "other-P1-1" not in done            # still asks for the cheats
    assert review.main([str(shipped), "--no-cheats", "--read"]) == review.NEXT and "other-P1-1" in done and (work / "judge").exists()
    rule_others(work, None, P1=p1)
    (work / "claims.json").write_text(json.dumps({"other-P1-1": {"result": "confirmed", "how": "ran it"}} if p1 != "DONE" else {}))
    capsys.readouterr()
    assert review.main([str(shipped)]) == code
    out = capsys.readouterr().out
    assert "**The cheat part was not run.**" in out and "Not beaten" not in out and "Don't count this as a task that held" in out
    assert ("does not do the work got full marks twice" in out) == (code == 2) and json.loads((work / "report.json").read_text())["cheats_tried"] is False


def test_cheats_that_exist_cannot_be_hidden(host, shipped, monkeypatch):
    fake_runs(monkeypatch, FULL)
    to_the_judge(host, shipped)
    assert review.main([str(shipped), "--no-cheats"]) == review.ERROR


def test_a_work_folder_of_another_layout_is_refused(host, shipped, monkeypatch, capsys):
    fake_runs(monkeypatch, FULL)
    review.main([str(shipped)])
    kept = host / "reviews/demo-fix/review.json"
    kept.write_text(json.dumps({**json.loads(kept.read_text()), "layout": 0}))
    assert review.main([str(shipped)]) == review.ERROR and "another version" in capsys.readouterr().err


def test_a_task_inside_a_task_is_not_a_second_one(host, keyed, monkeypatch):
    (keyed / "tests/sample").mkdir()
    (keyed / "tests/sample/task.toml").write_text("")
    assert review.main([str(keyed.parent / "keyed")]) == review.NEXT


def test_an_older_python_is_told(monkeypatch, capsys):
    monkeypatch.setattr(cli.sys, "version_info", (3, 10, 14))
    assert cli.main(["review", "x"]) == 1 and "3.11" in capsys.readouterr().err
