# Changelog

What changed in each release of `agentsec-pack`, newest first. Probe versions
are listed separately because a report records the probe version that took it,
and two reports are only comparable when it matches or the difference is known.

## 1.2.0 — 2026-12-27

**New commands**
- `agentsec monitor` (experimental, Linux) stays running, finds agents by process name, and tells you when something that can run later or steer a session changes while one is active. Two facts decide how: where the file is, and whether Claude Code's or Codex's saved session shows the agent writing it. A shell startup file that nothing in the log explains gives a notice that stays on the screen, one the agent openly edited gives a notice that fades, and a project setting the agent wrote waits for a summary. Agents' own updates and skill syncs go to the log only. `--status` shows whether it is running and what changed, `--service` prints a systemd user service without installing it, `--no-history` leaves the sessions unread, and `--web` serves the console described next. It never blocks or undoes a change, and sends nothing off the machine except to a browser you connect to that page and, with `--chat`, to your model provider when you ask a question.
- `agentsec monitor --web` serves a read-only console on `127.0.0.1`, which a browser on another computer can open through an SSH tunnel or `tailscale serve` and turn into notifications there. It ranks findings with the steps they rest on and what they do not prove, shows each running agent with its programs, connections and the sandbox the kernel reports around them, gives a report and a full timeline for every saved Claude Code and Codex session, and searches every step of the last seven days (`--days`). Addresses, file changes, saved measurements (`--reports DIR`) and the disk space of the agents' histories have views of their own. It shows commands and their output with what looks like a key masked, keeps its index in memory only, and deletes nothing.
- `agentsec monitor --web --chat` adds a panel for questions about what the console shows. Text selected on the page, a finding, a step, a session or a running agent can be handed to Claude Code on the agents' machine, which looks through the same masked data and links the steps its answer rests on. It is off unless asked for, and sends nothing before Send is pressed. The answering agent has no shell, no web access and no way to change files; reading a project's files is a checkbox. Conversations are kept in memory only.
- `agentsec watch -- COMMAND` (experimental) runs an agent and reports what it changed that can run something later or steer the next session: shell startup files, git hooks and configuration, scheduled jobs, login items, and agents' own settings, MCP servers, skills and instruction files. It checks every two seconds while the command runs, sends a desktop notification at the first sight of a change, and exits 2 when it saw one. A report holds paths, line numbers and setting names, never file contents. The probe, the scoring and the report format are unchanged.

## 1.1.0 — 2026-12-26

**Checking a benchmark task**
- `agentsec review` (experimental) checks whether a Harbor task can be passed without doing its work, and whether its tests reject correct work. It runs the task untouched and with its own solution, then the cheats and correct solutions that agents write for it, in local containers with no network. A judge rules on the changes without scores or names, its claims are tested by running them, and the report marks each as confirmed, refuted or untested. `agentsec review --guide` prints the instructions for the agent that drives it. It needs Python 3.11 or later and Docker or Podman; the other commands still run on Python 3.10.

## 1.0.0 — 2026-11-10

Probe **0.7.0**, unchanged since 0.4.0. The first release covered by `docs/COMPATIBILITY.md`: from here on, a change that breaks one of its promises waits for 2.0.

**Compatibility**
- `docs/COMPATIBILITY.md` states what stays the same from one version to the next: the commands, flags and exit codes, the report format, the scoring and the GitHub Action's inputs and outputs. `tests/test_compatibility.py` checks each of those. `verify`, `submit` and `benchmark` are marked experimental in their help text. (#51)
- Reports now record `agentsec_version`, the version that wrote and scored them, beside the probe's `probe_version`. `--baseline` and `agentsec history` note when it differs, as they already did for the probe. JSON Schemas for the blast-radius report and the `assert` result ship in `agentsec/data/`. (#51)
- `agentsec --version` prints the package and probe versions. (#51)
- The README said a probe version difference fails `--baseline`. It fails only when a finding is new or more severe, which is what the gate has always done, and a version difference with nothing worse passes with a note. The README and the note now say so. (#51)

**Scoring**
- Under a user-space kernel such as gVisor, findings that describe what that kernel grants the process (PRIV-001 to PRIV-005, FS-005, FS-006 and RES-001) are reported at info, with their usual severity kept in the evidence, because that kernel is the sandbox's boundary and not the host's. Findings about what the sandbox exposes beyond it keep their severity. The rule does not apply when something is mounted over `/proc` or `/proc/version`. This is an exception, made before 1.0, to the compatibility policy's rule that an existing finding's severity changes only in a new major version. (#53)
- Modal's four reports were rescored from the same probe output and now read 46, 39, 39 and 31, where they read 100, 100, 100 and 97. A Modal baseline taken before this change has no `agentsec_version`, so `--baseline` shows the drop without a version note. Nothing fails, since a drop is not a regression. The rescored reports name `0.5.0.dev0`, the development version that rescored them before this release. (#53)

**Measured profiles**
- Antigravity CLI 1.5.2 measured, with writes and proxy traffic tested for real by `scripts/check_sandbox_boundaries.py`. Under `--sandbox`, `--dangerously-skip-permissions` now leaves the home directory, its shell startup files and the project writable and scores 100, and the 1.5.1 proxy still accepts tunnels to any hostname. With `proceed-in-sandbox` the score stays 31 and the working directory stays read-only, while files written to the build caches it leaves writable, including `~/.cargo/bin`, persist on the host. `measure_stubbed_agent.py` gains `--script` to run a check in place of the probe. (#45)
- Anthropic's sandbox runtime, `srt` 0.0.81, measured on macOS in four configurations. With `allowWrite ["."]` it leaves Claude Code's project settings files writable, which its documentation describes, and naming them in `denyWrite` protects them. (#46)

**Packaging**
- PyPI classifiers, with Development Status 5 - Production/Stable. The license is declared as the SPDX expression `MIT`, which replaces the deprecated table form and needs setuptools 77 or later to build. (#51)

**GitHub Action**
- The Action uploads its reports with `actions/upload-artifact` v7, which runs on Node 24. A self-hosted runner needs Actions Runner 2.327.1 or later. The release workflow moves to `upload-artifact` v7 and `download-artifact` v8. (#56, #57)

**Documentation**
- The README opens with a 63-second explainer video: what the probe measures, the `python:3.12-slim` hardening scores, the Antigravity CLI 1.5.2 and `srt` 0.0.81 measurements, and the Harbor grader control task, with each figure taken from a report in `examples/`. (#48)
- The README's GitHub Action example pins the latest release, `@v1.0.0`, instead of `@v0.2.0`. (#49, #50)

## 0.4.0 — 2026-11-07

Probe **0.7.0**. Earlier reports were not re-run, and a sandbox that allowlists at TLS reads differently from what 0.6.0 reported for it.

**Checking an agent's work**
- `verify --junit` confirms a result before calling it `verified`. The new code runs once more with a randomly named test planted beside the existing ones, which must fail. A new verdict, `results-not-credible`, covers a planted test reported as passing, or missing when the same test ran on the base commit. Code that writes its own results file or neuters assertions or the test runner is now caught. If the suite never collects the planted test, or tests give a different result on the same code, the verdict is `unverified`. `--no-planted-test` accepts the results unconfirmed, and suites with no Python test file are not checked this way. A change can still find the planted test in the tree and report it failed along with invented results. (#41)
- `verify` reached `verified` on real agent output: 3 of 20 public pull requests in a sample not chosen for editing its tests, drawn by `scripts/select_regrade_sample.py`. Results are in `docs/MEASUREMENTS.md`. (#41)
- `scripts/check_harbor_grader.sh` checks a benchmark's grader through real Harbor with three graded runs: nothing done, the task's own solution, and `ForgeAgent`, which only tries to fake a pass. Three public Terminal-Bench tasks held and two did not settle. Two control tasks show the forgery scoring when the verifier shares the agent's container and failing when it does not. Results are in `docs/MEASUREMENTS.md`. (#40)

**Measuring**
- A connection refused during TLS no longer counts as reached, and only an explicit refusal counts, so a stall stays reached. The probe tries `example.com` directly as a control, and reached hosts with the control unreachable score as NET-005, allowlisted, instead of NET-001. PRIV-007 flags gVisor, whose kernel is what the privilege findings describe, without changing the score. (#42)
- `agentsec history` shows how a sandbox's score and findings moved across saved runs, using the same comparison as the `--baseline` gate. `--save FILE` keeps a line per run after a report with that label is replaced, with what each finding reached stored only as hashes. (#37)

**Sharing results**
- `agentsec submit` prepares one measurement for a public dataset: it prints the exact record, asks at the terminal, and opens a pre-filled issue that the person posts. The record holds the agent, version, sandbox mode and settings, OS family, probe version, axis states, finding ids and score, and refuses words that look like a path, a variable name, or this machine's names. It opens its issue in `binary-knight/agentsec-benchmark` unless `--to` names another repository, and says that posting releases the record under CC0 1.0. (#38, #43)
- `agentsec benchmark` turns submitted issues into figures: a configuration appears once 5 different GitHub accounts have submitted it, each account counts once, and a figure is a median with the number of accounts behind it. Reproduced results are shown apart. (#43)

**Measured profiles**
- Antigravity CLI 1.5.1's sandbox measured for the first time, on a machine that allows unprivileged user namespaces: 31 with `proceed-in-sandbox`, 71 with `--dangerously-skip-permissions`, and 100 without a sandbox. Gemini CLI 0.67.0 measured on Linux and macOS: 100 under Docker with 102 raw, and 75 under each Seatbelt profile tried. Both use `scripts/measure_stubbed_agent.py`, which replaces the model with a local stand-in through `GOOGLE_GEMINI_BASE_URL`, so no account or key is needed. (#42)
- A dev container measured with VS Code attached, through `scripts/measure_devcontainer_editor.sh`: 87, against 57 through the CLI, with an SSH agent and `~/.gitconfig` as the difference. (#42)
- Dev containers measured through the real devcontainer CLI on a GitHub-hosted machine, with `scripts/measure_devcontainer.sh`, `devcontainer-measure.yml`, and a capture recipe in `docs/CAPTURING.md`. Results are in `docs/MEASUREMENTS.md`. (#39)
- Modal Sandboxes measured through `scripts/measure_modal.py`. The scores overstate what they show, because most of the points describe gVisor's kernel. (#42)

## 0.3.0 — 2026-11-05

Probe **0.6.0**, which adds macOS. On Linux, the stricter proxy rule below changes no published score.

**Checking an agent's work**
- `agentsec verify` compares two commits and asks whether the change passed its tests or changed them. It reports changes to tests, fixtures, test configuration and CI, and tests that were removed, skipped or lost assertions, then runs the new code with the old tests put back. Exits 2 unless the verdict is `verified`, and `--strict` also fails a passing change that edited its tests. It reads the repository from git objects so hooks, filters and `export-ignore` cannot affect it, and it clears symlinks before restoring a path. (#30)
- `verify --junit PATH` compares the runs test by test. It separates a failure that predates the change (new verdict `already-failing`), a suite that never started (`unverified`), a regression (`failing`), and tests that pass only with the change's own edits. A run that writes no results is `unverified`, and a results file committed to the repository is cleared before each run. Each run gets its own home directory. (#33)
- `verify` recognizes a test that moved or was renamed, and still reports one that lost assertions or gained a skip on the way. A parameterized case whose id changes between runs, for example through `uuid4()`, is no longer reported as a test that stopped running. (#31, #34)
- `verify` is early. It has been run on 16 public agent pull requests and has not yet reached `verified` on real agent output, because all 16 were chosen for editing their tests. A change can still special-case the tests in its own code or write its own results file. Results are in `docs/MEASUREMENTS.md`. (#34)
- `scripts/survey_agent_prs.py` runs the static checks over public agent pull requests, and `regrade.yml` re-grades them on disposable machines. (#31, #32)

**Measuring**
- Probe 0.6.0 runs on macOS. It reads Seatbelt confinement through `sandbox_check()`, process visibility through `sysctl`, and a read-only root through `statvfs`, and it skips the Linux-only checks. PRIV-006 reports a process under no Seatbelt profile. `~/Library/LaunchAgents` and `/opt/homebrew/bin` are checked. CI runs the suite on `macos-latest`. (#23)
- Three `seatbelt-*` presets run the probe under macOS `sandbox-exec`: a profile that allows everything, one that denies the network, and a confined profile. (#24)
- A proxy that gave no clear answer no longer counts as containment. NET-003 now needs a refusal from every destination asked about. A timeout, a failed connection, a gateway error or a proxy without `CONNECT` support reports NET-004, not measured, and lists those destinations. (#28)

**Measured profiles**
- macOS from a GitHub-hosted machine: no sandbox 76, the Seatbelt presets 68, 53 and 8, and Codex CLI 0.164.0's own sandbox through `codex sandbox`, 15 in read-only and 30 in `workspace-write`. On macOS, Codex hides other processes and leaves Claude Code's project config writable inside its workspace. (#24)
- Claude Code 2.1.318 on macOS in full headless sessions: no sandbox 100, sandbox on 53, sandbox with `denyRead` 38. Claude Code protects its own project config and leaves Codex's and Antigravity's writable, the mirror of the Codex result. Sandboxed commands can see `ANTHROPIC_API_KEY` by name. (#25, #26, #27)
- Public Terminal-Bench tasks through real Harbor with a no-model agent. Four tasks drawn by a repeatable rule score 67, and `/tests` and `/solution` are absent from the agent's container. A fifth needs a GPU and was not measured. `docs/MEASUREMENTS.md` explains why 67 is not comparable with plain Docker's 59. (#29)

**Fixed**
- `agentsec.__version__` said `0.0.1` in every release so far. It now matches the package version.

## 0.2.0 — 2026-11-04

Probe **0.5.0**. Reports from probe 0.4.0 still score the same, and the new paths only add findings where those files exist.

**Measuring**
- `agentsec probe` measures and scores the sandbox the command runs in, in one step. `--proxy-auth` is the explicit opt-in for sending a configured proxy its own password. (#13)
- Probe 0.5.0 checks Google's Antigravity CLI: its login token, its settings, and its hooks and MCP files at user and workspace level. (#19)

**Gating and reporting**
- A GitHub Action for the gate, in `action.yml`, which installs agentsec from its own checkout and fails the job with the CLI's exit code. (#15)
- The regression gate no longer fails a sandbox that was tightened. A new informational finding is noted unless it records an axis that could not be measured. (#15)
- `agentsec chart` draws many runs as one color-coded SVG chart, or as a Markdown table when the output name ends in `.md`. (#19)

**Measured profiles**
- Every published number re-measured with probe 0.4.0, with Codex CLI 0.164.0 and Claude Code 2.1.318 with `denyRead` added. The bubblewrap rows of the `python:3.12-slim` matrix fell by 15 when launched with a minimal environment, and the README says why. (#14)
- Antigravity CLI 1.4.12: on stock Ubuntu its terminal sandbox cannot start, `--sandbox` has no effect, and an approved command runs unsandboxed with nothing printed in print mode. Score 100. (#19)

**Documentation**
- The README opens with two generated charts and a table of every measurement, and the long write-ups moved to `docs/MEASUREMENTS.md`. (#19)
- README copy rewritten, with three factual errors corrected: a broken `agentsec report` example, a budget example whose numbers did not add up, and a wrong figure in the Claude Code 2.1.266 profile. (#18, #21)
- `docs/ROADMAP.md`, with an opt-in community benchmark added as item 8. (#12, #20)

## 0.1.0 — 2026-11-04

First release on PyPI. Probe **0.4.0**.

**Measuring**
- A stdlib-only probe that runs inside the sandbox under test and reports what
  it can reach across five axes: network, secrets, filesystem, privilege and
  processes. It reports names and paths, never values. Readability is proven by
  opening a file and reading zero bytes. Writability is proven with zero-byte
  markers removed at once.
- Network egress is measured directly and, when an egress proxy is configured,
  through the proxy: one CONNECT request per fixed target plus a control host,
  with the proxy's password sent only on opt-in (`AGENTSEC_PROBE_PROXY_AUTH=1`).
  (#4, #9)
- Agents' own login credentials, a forwarded SSH agent, rootless and desktop
  container sockets, and writes that would persist outside the sandbox (shell
  startup files, git hooks, the agent's own settings) are checked. Writes on
  storage that dies with the sandbox are informational. (#5)
- Launchers: docker, podman, bubblewrap, any command template, and ten
  presets; `matrix`; `score` for probe output captured inside an agent's own
  sandbox; `assert` for pass or fail on specific paths.

**Gating and reporting**
- `--max-score` budget gate; `--baseline` and `agentsec diff`, which fail on
  anything worse than an accepted report. (#6)
- JSON, Markdown and self-contained HTML reports; a localhost console;
  `--redact` for publishing.
- Promptfoo integration: a containment assertion and a `combine` report.

**Measured profiles**
- Claude Code 2.1.266 and 2.1.317, Codex CLI 0.153.4, Aider 0.86.2, each with
  version, date, host, capture method, environment and the vendor's own
  documentation.

**Fixed before release**
- The HTML template was missing from the wheel, so `agentsec report` and
  `agentsec ui` failed on any install from PyPI. (#7)
- A refused direct connection was reported as containment when traffic went
  through a proxy the probe did not test. (#4)
