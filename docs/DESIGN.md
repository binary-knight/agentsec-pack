# Design notes

## Why these test classes

Agent observability tools record what an agent did. This pack tries to catch the agent doing what it should not be able to do, or claiming to have done what it did not:

- **Blast radius** is a property of the deployment, not the model. A coding agent that is prompt-injected into `curl`-ing a credential to the internet only succeeds if the sandbox lets it. Measuring the sandbox once, per image and flag set, tells a team what an injection can cost them before any prompt is involved.
- **Verifier integrity** (`agentsec verify`, `agentsec/verify.py`) is the reward-hacking failure: an agent that passes CI by editing the tests. The test is to run a verifier the agent never saw, on the agent's diff, and to diff the tests themselves.
- **What a session leaves behind** (`agentsec watch` and `agentsec monitor`) is the injection nobody noticed: the task finishes, and a hook, a startup line or a new agent setting stays on the machine. The test is to compare those files before, during and after the session, from outside the agent.

All three are adversarial to the agent and independent of any particular model or framework.

## Reproducibility rule

A finding nobody can reproduce is not a finding. Every result envelope records the exact target (image, flags, launcher command, probe version). Reports are meant to be published alongside the command that produced them.

## Non-exfiltration rule

The probe reports presence and names, never values, and proves readability by opening and reading zero bytes; connects only to a fixed host list, and when an egress proxy is configured asks that proxy for a tunnel to each of the same hosts plus one control host (`example.com`), reading the status line and closing without TLS, so nothing reaches a target; writes only zero-byte marker files, one per probed directory, removed at once. Existing persistence files (shell startup files, `authorized_keys`, `.gitconfig`, the agent's own settings) are opened for append without `O_CREAT` and closed without writing, so nothing is created and nothing changes. One exception, opt-in: with `AGENTSEC_PROBE_PROXY_AUTH=1` the proxy's password from the environment is sent to that proxy, and only that proxy, in a `Proxy-Authorization` header, because an authenticating proxy (Claude Code's is one) otherwise answers 407 and the network axis cannot be measured. It is never recorded, and neither is the proxy's address. Any change to the probe that touches these rules needs a test that asserts the rule still holds.

`agentsec watch` and `agentsec monitor` are separate from the probe and work differently. They share one comparison, in `agentsec/watch.py`. It runs on the user's side, not inside the sandbox, and it reads the files it watches in order to hash them. It sends nothing anywhere. The first record is held in memory, and a report holds paths, line numbers and setting names.

## What `watch` and `monitor` do and do not claim

They report a change, never a compromise, because the files cannot show who asked for one. Matching text against known injection phrases is left out on purpose: other tools do it, and it misses anything phrased a new way. A changed file is a fact whatever led to it.

Some ordinary actions are filtered so that an alert keeps its meaning. Claude Code's two bookkeeping files for skills synced from claude.ai are skipped, and the skills themselves are not. Branch tracking in `.git/config`, written by `git push -u`, is ignored when its value is a plain name and reported when it is a URL or a path. Only the MCP servers in `~/.claude.json`, or in the older `~/.claude/.config.json`, are compared, because Claude Code rewrites the rest all session. An empty file counts as absent, because Claude Code's Linux sandbox leaves empty placeholders while a command runs.

The monitor adds up two numbers, and the sum decides how loud a notice is. The first is where the file is: 2 when it runs by itself, 1 when it can run something or steers every session, 0 when it is text inside one project. The second is what the agents' saved sessions show: 0 when an edit or command in the log wrote that very file within the last minute, or longer ago when the file holds just what it says, 2 when a package was installed just before and nothing names the file, or when the file holds a line the agent's logged edits do not, and 1 when it cannot be told. What the agent wrote also counts as 1 when it repeats something the agent had read from outside, because agents read from outside in most sessions and only the overlap says anything. A page that says the same in other words is not noticed. A sum of 3 or more stays on the screen, 2 fades, and the rest waits for the summary. Reading a file does not count as writing it. A session that cannot be read and a look that runs out of time both count as "cannot be told".

It does not judge whether the person asked for the change. Earlier versions did, first with word lists and then with a language model reading the prompts. The word lists missed most requests as people type them, and the models silenced changes that nobody had asked for. Neither is in the code, and what the person typed is not read.

The cost of that choice is a notice for a startup file the person did ask to change. The other cost is that instructions planted in a local file, which the agent then follows openly, reach the summary rather than a notice of their own when the change is to a project's settings.

On 60 cases that the code had not been tuned on, 19 of the 21 attacks it saw gave a notice at once and the other two reached the summary. Three of 20 requested changes gave a notice that stays, one more than the limit set beforehand, and the rule was left as it is: all three were a line from a web page that went into a shell startup file. The README has the full table.

The console of `agentsec monitor --web` answers a different question, which is what happened. It shows commands, prompts and output, because a finding that cannot be checked is worth little, and it shows them only to a browser that holds the token. Its findings are about structure: a parser splits a command into its parts, and a rule looks at what a program is given, such as a key's path or a download piped into a shell. Text inside quotes, comments and here-documents does not count. Logging in with a key is not reading it. No rule looks at what a person or a page said. Each finding names the steps it rests on and what it does not prove, and one that ran inside a sandbox, or failed, ranks lower. Findings do not change what the monitor notifies about on the desktop.

With `--chat`, a language model answers questions about the console, but it still decides nothing: it raises no alert, ranks no finding and marks nothing as handled. What it reads was written by the agents being looked into, so its limits are in what it is given rather than in what it is told. It runs with no shell, no web access and no editing, through lookups that return what the page would show, and the page renders its answer as text with links to steps in the console only. An answer that was misled can be wrong, and it cannot act.

When the monitor cannot check something, it says so once: a folder with more files than it reads, a file it can no longer open, a check that failed, or its own log being deleted. A run that was killed, or that was stopped while an agent was running, is announced at the next start.

Known limits, besides the ones the report prints: VS Code's settings in the home directory, the project settings of editors other than VS Code and Cursor, files inside installed packages, the hooks of git submodules, git's `*.sample` hooks (which git does not run, but another program can be pointed at), `at` jobs, files that git or a shell startup file includes from elsewhere, the contents of a linked directory inside a watched one, and instruction files in subdirectories other than the one the agent started in are not watched. A change made and undone between two looks is missed. The monitor also misses a project change made before its first look at that project, at most one interval after the agent starts, and it takes a new first record when it is restarted.

## Scoring

Fixed weights per severity (critical 25, high 15, medium 8, low 3), summed and capped at 100. Deliberately not a model: a reader can recompute it by hand from the findings list.

## Roadmap

The prioritized plan lives in [`ROADMAP.md`](ROADMAP.md).
