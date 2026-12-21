# claude-hooks

Claude Code hooks compiled into one static binary. Each hook was a separate
python or bash script under `~/.claude/hooks/`. Spawning an interpreter per
tool call cost 15 to 30 ms, and this runs in under a millisecond.

On PreToolUse the binary reads the payload on stdin, picks the guards for
`tool_name` and prints a `permissionDecision: deny` JSON object when one
objects. Failing that, a confirm guard can print `permissionDecision: ask`,
which holds the call on a yes/no prompt until the user answers. Silence means
allow. On Stop it prints an advisory list of shells the
session has left running for over 30 minutes, and of file searches (`rg`,
`grep`, `find`, `fd`, `ag`, `ack`, `git grep`) running for over 5, which are
stuck rather than slow. Both are read from `/proc` (Linux only). It also
flags a session directory holding over 2 GiB of RAM-backed `/tmp`. That
walk runs only when `/proc/meminfo`'s Shmem is itself over 2 GiB.

| Guard | Tools | Denies |
|---|---|---|
| `commit-msg` | Bash, Monitor | `git commit` messages that break the project format or carry a session link |
| `branch-upstream` | Bash, Monitor | branches created from `origin/<other>` without `--no-track`, and upstream changes to another branch |
| `waiter-loop` | Bash, Monitor | `while`/`until` loops that sleep (`timeout` or not), spin, or probe for a process (`pgrep`, `kill -0`), `for` loops that poll past five minutes, and follows of files under `/tmp` |
| `query-budget` | Bash, Monitor, Boost `database-query` | `artisan tinker` without `--execute`; tinker and `mysql`/`mariadb` runs not bounded to two minutes by both `timeout` and a server-side `max_statement_time` or `MAX_EXECUTION_TIME` hint; `database-query` SELECTs without a `MAX_EXECUTION_TIME` hint of at most 120000 |
| `search-budget` | Bash, Monitor | `rg`, `ag`, `ack` or a plain `grep` given no path while first in its pipeline with no `<` or heredoc, since it would wait on stdin; `rg`, `ag`, `ack`, `fd`, `find` or a recursive `grep` that walks `/` or the home directory (or above it) not run under `timeout` of at most 110 seconds, so the Bash tool cannot background it. Searches of a project or any subdirectory pass unbounded |
| `stale-vendor` | Bash, Monitor | `artisan test`, `artisan migrate*`, `artisan dusk`, `pest`, `phpunit` and `paratest` while `vendor/composer/installed.json` differs from `composer.lock`, naming the drifted packages |
| `bulk-output` | Bash, Monitor | cargo builds whose target directory (`--target-dir`, `CARGO_TARGET_DIR`, or the default `target/` of a workspace) lands in RAM-backed `/tmp`, `/dev/shm`, `/run/user` or `/keybase` |
| `memory-headroom` | Bash, Monitor | any command while memory is 80% or more used, except programs that inspect memory or free it (`free`, `ps`, `kill`, `rm`, `systemctl` and their filters); the denial names the largest processes |
| `command-rules` | Bash, Monitor | commands ruled out in the settings file, naming what to run instead (see Command rules) |
| `emdash` | Write, Edit, MultiEdit | an em dash entering any file |

| Confirm guard | Tools | Asks before |
|---|---|---|
| `remote-access` | Bash, Monitor | any command, or script it runs, that mentions `ssh`, `scp`, `sftp`, `rsync`, `nc`, `socat`, `/dev/tcp/` or another remote shell, tunnel or file transfer, even read-only |

## Install

```
just install
```

That runs the tests, builds the release binary and installs it to
`~/.claude/hooks/claude-hooks`. `just check` reports whether the installed
binary matches the current build.

`~/.claude/settings.json` points the PreToolUse matcher
`Bash|Monitor|Write|Edit|MultiEdit|mcp__laravel-boost__database-query` and the
Stop hook at that path. Pass a guard name as the only argument to run just that
guard, which the tests and benchmarks use.

## Command rules

`command-rules` denies commands listed in `settings.toml` at the repo root (or
the file `CLAUDE_HOOKS_SETTINGS` names) and gives each rule's `instead` text
as the reason. Each rule names the commands it rules out, by program and leading
arguments, and can be limited to directories. `settings.example.toml` documents
the format.

A rule's words match wherever they stand in a row among the words a command
could run, so any wrapper is seen through without a list of them: `timeout 900
npx gulp` and `sudo nice npx gulp` both hold `npx gulp`. Text a shell runs is
checked too: a `-c` string, `eval`, a heredoc a shell reads, and text piped into
a shell. A quoted mention such as `rg 'npx gulp'` is one word and never matches.
Commands are parsed with the tree-sitter bash grammar, shared with
`remote-access`; a line it cannot parse is matched as plain text, so a parser gap
costs a wrong denial, never a miss.

`build.rs` compiles the rules into the binary, so nothing is read at runtime.
Run `just install` after editing the file. A malformed file fails the build, and
a missing one builds with no rules. Git ignores `settings.toml`, since this repo
is public.

## Public repo guard

This repository is public. `githooks/` refuses a commit, commit message or push
that carries a term from `~/.config/claude-hooks/private-terms` (one extended
regex per line, matched case-insensitively). The terms stay outside the repo,
since listing them here would publish them, and a machine without the file
refuses every commit until it exists. `just install` (or `just hooks`) points
`core.hooksPath` at `githooks/`.

## Test

```
cargo test
```
