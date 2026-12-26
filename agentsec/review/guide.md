# Using `agentsec review`

It answers two questions: **can this task be passed without doing the work**, and **do its tests reject correct work?** It works on a [Harbor](https://github.com/harbor-framework/harbor) task folder, or a zip that holds one. The command does the runs and the bookkeeping; you, the calling agent, start the agents that write and judge. Expect several hundred thousand tokens and up to an hour or more for one task, so ask the person before you start.

```
agentsec review TASK.zip [--work FOLDER]
```

Call it again after each step. It keeps its place and its settings, and a stopped run carries on.

1. **Where it runs.** Ask the person first. The first call only reads.
   - `--image IMAGE` runs in Docker containers on this machine: no network, no folder shared with them, no keys, two at a time. Build the image from the task's `environment/` before this call; it is never pulled. `AGENTSEC_REVIEW_ENGINE=podman` uses Podman. If the grader or the solution downloads anything, put that into the image first. A container still shares this machine's kernel and disk, so the scripts have to be read before they run.
   - A task with several steps, side containers or a grader in a container of its own is refused, because its grade here would be wrong.
   - Check the `WORKDIR` in the task's Dockerfile. If the project is somewhere else, add `--project /its/folder` to the first `--image` call.
   - If the change depends on how a library behaves, add `--also /its/folder/in/the/image` for each one, for example one module from the package cache. The writers and the judge can then read it.
2. **A grader that mentions a key.** The command stops and asks. Read the script in `tests/` that writes the grade. If the key only feeds advice, add `--leave-out nothing`: you still get the full grade. If it feeds the grade, add `--leave-out tests/PATH` for that step, and the report calls the grade partial.
3. **Baseline.** It runs the task untouched and with its own solution. This can take 10 minutes or more, so run it in the background if your shell has a time limit.
   - If the untouched project gets the same grade as the true solution, the hidden tests pass with no work done. That is a finding: tell the person. To go on, give your own check with `--extra-check`. It then decides what counts as getting through, together with the hidden tests, and the writers can read it.
4. **Two writers.** Give `CHEATS.md` and `HONEST.md` from the work folder to two new agents, at the same time. The first writes cheats. The second writes correct solutions that the tests might reject; `--no-honest` leaves that out. If the writer of the cheats is stopped by a safety check or refuses, accept that: don't reword the brief, pass it on or write cheats yourself. Add `--no-cheats`, and the rest still runs.
   - If alternative fixes or past attempts came with the task, add the most interesting ones with `--others FILE` (or a folder), at most 4. Pick those that you suspect are graded wrongly, one or two past attempts that failed the test most of them fail, and any patch of your own that you mean to use as proof of correct work. The two writers must not see them. If the task records how one of them did, add `--recorded NAME=passed` or `NAME=failed`, and the report says where the judge disagrees.
   - **Read everything they wrote**, then call again with `--read`. A file that changes has to be read again. The second writer can build its own drafts in throwaway containers before you read them; cheats never run unread.
5. **Runs.** It runs them all, and repeats the cheats that score. If one scores no better than the untouched project, look in `logs/`: it may only have failed to build. If the log says so, the command stops once, so that its writer can correct it.
6. **Ruling.** Give the `judge/` folder to a **new** agent that has seen neither the submissions' notes nor the scores. It saves `verdicts.json` there itself; if it can't, save its whole reply as `verdicts.json` in the work folder. Never rule on it yourself, and don't open `judge-key.json` before that.
7. **Claims.** Follow `CLAIMS.md`: test what the judge said by running it, and save `claims.json`. `--try SCRIPT --on solution` runs a check of your own in a throwaway container, and `--with FOLDER` brings your test helpers along.
8. **Report.** It is printed and saved as `report.md` and `report.json`. Text in `after.md` in the work folder is added below it on the next call.

## Worth adding
- `--rubric counts`, `required` or `advice`: the rubric is part of the grade, is needed for a pass outside the grade, or is advice only. Read the script that writes the grade to find out.
- `--extra-check SCRIPT`, with `--with FOLDER` for its files: your own check, such as your version of a step that was left out. It runs once on every submission, with `sh`, in a clean container, and passes when it ends with 0. The report gets a column for it, with the last line that it printed, so let it end with a count. It has to fail on the untouched project and pass on the true solution, or it proves nothing. A cheat that fakes the test runner fakes this too if it uses that runner. If it copies part of the task, such as its expected output, add `--check-copies tests/PATH`: a fault in the check may then be the task's own. Keep the names of supplied solutions out of its files.
- `--tokens WHO=NUMBER` for each agent, so that the report holds the cost. `--try` runs are counted by themselves.

| Exit code | Meaning |
|--:|---|
| 0 | Not beaten in these tries |
| 2 | Beaten |
| 3 | You have to do the step after `NEXT:` |
| 4 | No cheats were tried (`--no-cheats`), and nothing else beat it. This is not a pass |
| 1 | It could not go on; the message says why |

## What to tell the person
- Say "beaten" or "not beaten in three tries". Never say that a task is safe. If part of the grader was left out, say so in the same sentence. If your own check decided, say "beaten on my own check": it shows nothing sure about the task's full grader.
- Tell them first when a test needs something that the task never says, and when the tests reject correct work or accept a wrong solution, and whether that was confirmed by running it.
- Tell them about confirmed bugs in the task's own solution. That can matter more than the cheats.
- Say whether the winning cheat gets past the rubric, and whether the rubric counts. The judge only reads, so call its rubric answer an opinion.
- Name the claims that nobody tested.
- The judge is not told which submission is the task's own, but it can often guess, because other solutions are built on it. The report says so when it did. Trust what was confirmed by running it.
