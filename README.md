# claude-hooks

Claude Code hooks compiled into one binary. Each hook was a separate python or
bash script under `~/.claude/hooks/`. Spawning an interpreter per tool call
cost 15 to 30 ms, and this runs in 1 to 2 ms.

On PreToolUse the binary reads the payload on stdin, picks the guards for
`tool_name` and prints a `permissionDecision: deny` JSON object when one
objects. Failing that, a confirm guard can print `permissionDecision: ask`,
which holds the call on a yes/no prompt until the user answers. Silence means
allow. On Stop it shows the user, as a `systemMessage`, the shells the session
has left running for over 30 minutes, and the file searches (`rg`, `grep`,
`find`, `fd`, `ag`, `ack`, `git grep`) running for over 5, which are stuck
rather than slow. Both are read from `/proc` (Linux only). It also flags a
scratchpad holding over 2 GiB of RAM-backed `/tmp`. That walk runs only when
`/proc/meminfo`'s Shmem is itself over 2 GiB.

Stop also holds the turn open, once per process, when a command left something
running outside the session's process tree, as `setsid`, `nohup` or a bare `&`
does. Claude is told to stop it, or to tell the user why it stays. These are
found by the `CLAUDE_PID` they inherited. The check waits while a subagent or
teammate is still working, since it may be using one of them.

On SessionStart it caps every process a Bash command starts at 2 minutes of CPU
time, through `CLAUDE_ENV_FILE` (Linux only). The kernel enforces it, so it also
stops a runaway inside a program and one that was detached and forgotten.
Threads add up, and time spent idle does not count. A Go program ignores the
limit, and is only killed at 11 minutes. A command that was stopped but needs
more can raise its own limit, up to 10 minutes: `ulimit -St 600; <command>`. A
command that used enough CPU to have hit the limit ends with a `[cpu-limit]`
note saying so, since a process stopped inside a pipe otherwise leaves no trace.
One that sets its own `EXIT` trap or ends in `exec` loses the note. So that a
stopped process ends at once, crashes leave no core dump or crash report, unless
the command starts with `ulimit -Sc unlimited;`.

| Guard | Tools | Denies |
|---|---|---|
| `commit-msg` | Bash, Monitor | `git commit` messages that break the project format or carry a session link |
| `branch-upstream` | Bash, Monitor | branches created from `origin/<other>` without `--no-track`, `git worktree add -b` included, and upstream changes to another branch |
| `waiter-loop` | Bash, Monitor | `while`/`until` loops that sleep (`timeout` or not), spin, or probe for a process (`pgrep`, `kill -0`), `for` loops that poll past five minutes, and follows of files under `/tmp` |
| `query-budget` | Bash, Monitor, Boost `database-query` | `artisan tinker` without `--execute`; tinker and `mysql`/`mariadb` runs not bounded to two minutes by both `timeout` and a server-side `max_statement_time` or `MAX_EXECUTION_TIME` hint, also when run through `sudo`, `docker exec` and similar; `database-query` SELECTs without a `MAX_EXECUTION_TIME` hint of at most 120000 |
| `search-budget` | Bash, Monitor | `rg`, `ag`, `ack` or a plain `grep` given no path with nothing feeding its stdin (a pipe, `<`, a heredoc, or a group or function around it), since it would wait on it; `rg`, `ag`, `ack`, `fd`, `find` or a recursive `grep` that walks `/` or the home directory (or above it) not run under `timeout` of at most 110 seconds, so the Bash tool cannot background it. A `bash -c` string is checked too. Searches of a project or any subdirectory, and walks limited to two levels deep, pass unbounded |
| `stale-vendor` | Bash, Monitor | `artisan test`, `artisan migrate*`, `artisan dusk`, `pest`, `phpunit` and `paratest` while `vendor/composer/installed.json` differs from `composer.lock`, naming the drifted packages, unless `composer install` or `update` for that project comes first on the line; also while a local patch in composer-patches' `patches.lock.json` is missing from `vendor/`, even after an install, which skips a patch newer than its package; and always on one line with a `composer patches-*` command, since `patches-repatch` exits 0 even when it fails, or after a git command that changes the checkout (`pull`, `merge`, `rebase`, `checkout`, `switch`, `reset --hard`), since `vendor/` is checked before the line starts |
| `bulk-output` | Bash, Monitor | cargo builds whose target directory (`--target-dir`, `CARGO_TARGET_DIR`, or the default `target/` of a workspace) lands in RAM-backed `/tmp`, `/dev/shm`, `/run/user` or `/keybase` |
| `memory-headroom` | Bash, Monitor | any command while memory is 80% or more used, except programs that inspect memory or free it (`free`, `ps`, `kill`, `rm`, `systemctl` and their filters); the denial names the largest processes |
| `command-rules` | Bash, Monitor | commands ruled out in the settings file, naming what to run instead (see Command rules) |
| `memory-write` | Bash, Monitor, Write, Edit, MultiEdit | writes under `~/.claude/projects/*/memory/` unless the user's latest message asks to remember something; reading stays allowed |
| `emdash` | Write, Edit, MultiEdit | an edit that adds an em dash to any file; one already in the replaced text passes |

| Confirm guard | Tools | Asks before |
|---|---|---|
| `remote-access` | Bash, Monitor | any command, or script it runs, that mentions `ssh`, `scp`, `sftp`, `rsync`, `nc`, `socat`, `/dev/tcp/` or another remote shell, tunnel or file transfer, even read-only, unless it connects only to trusted hosts (see Trusted hosts) |

## Install

```
just install
```

That runs the tests, builds the release binary and installs it to
`~/.claude/hooks/claude-hooks`. `just check` reports whether the installed
binary matches the current build.

`~/.claude/settings.json` points the PreToolUse matcher
`Bash|Monitor|Write|Edit|MultiEdit|mcp__laravel-boost__database-query` and the
SessionStart and Stop hooks at that path. Pass a guard name as the only argument
to try just that guard by hand.

## Command rules

`command-rules` denies commands listed in `settings.toml` at the repo root (or
the file `CLAUDE_HOOKS_SETTINGS` names) and gives each rule's `instead` text
as the reason. Each rule names the commands it rules out, by program and leading
arguments. It can make exceptions, such as a browser run with `--headless`, and
can be limited to the directories a command runs in. `settings.example.toml`
documents the format.

A rule's words match wherever they stand in a row among the words a command
could run, so any wrapper is seen through without a list of them: `timeout 900
npx gulp` and `sudo nice npx gulp` both hold `npx gulp`. Text a shell runs is
checked too: a `-c` string, `eval`, a heredoc or here-string a shell reads, and
text piped into a shell. A quoted mention such as `rg 'npx gulp'` is one word and never matches.
Commands are parsed with the tree-sitter bash grammar, shared with
`remote-access`; a line it cannot parse is matched as plain text, so a parser gap
costs a wrong denial, never a miss.

`build.rs` compiles the rules into the binary, so nothing is read at runtime.
Run `just install` after editing the file. A malformed file fails the build, and
a missing one builds with no rules. Git ignores `settings.toml`, since this repo
is public.

## Trusted hosts

`remote-access` does not ask about hosts listed in `settings.toml`:

```toml
[remote-access]
trusted-hosts = ["dev.example.com", "*.staging.example.com"]
```

This covers `ssh`, `scp`, `sftp` and `rsync` run directly, when every
destination on the command line is trusted. It still asks when it cannot be
sure: a host in a variable, an option it does not know to be harmless (`-J`,
`-L`, `-F`, `-o ProxyCommand=...`, `rsync -e`), a wrapper such as `timeout` or
`sudo`, a second hop as in `ssh dev 'ssh prod'`, or a connection inside a script.

Names match as typed, so list an `~/.ssh/config` alias by its own name. A
trusted host is trusted for everything, deletes included.

## Public repo guard

This repository is public. `githooks/` refuses a commit, commit message or push
that carries a term from `~/.config/claude-hooks/private-terms` (one extended
regex per line, matched case-insensitively), in a file's name or its content.
The terms stay outside the repo, since listing them here would publish them,
and a machine without the file refuses every commit until it exists. `just install` (or `just hooks`) points
`core.hooksPath` at `githooks/`.

## Test

```
cargo test
```
