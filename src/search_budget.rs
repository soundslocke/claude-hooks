//! Deny file searches that could hang the shell or outlive the Bash tool.
//!
//! A whole-repo `rg` given no path sat for over six minutes printing nothing.
//! With no path, rg searches stdin whenever stdin is a pipe or a file, so a
//! shell handed a pipe that never closes waits on it forever. Separately, a
//! command still running when the Bash tool's two-minute limit hits is moved
//! to the background instead of killed, and a runaway search runs on unseen.
//!
//! Denied shapes:
//!   - `rg`, `ag`, `ack` or a plain `grep` given no path and no stdin, by a
//!     pipe, a `<` redirect, a heredoc or whatever it runs inside: it reads
//!     the shell's stdin instead of searching the directory. One given
//!     `"$@"` or `"${args[@]}"` passes, since that may hold a path.
//!   - `rg`, `ag`, `ack`, `fd`, `find` or a recursive `grep` that walks the
//!     filesystem root or the home directory or an ancestor of it, unless it
//!     runs under `timeout` of at most 110 seconds. Those trees take minutes
//!     to walk. One limited to a depth of 2 or less passes, since it finishes
//!     at once. A search of a project or any subdirectory passes unbounded,
//!     since it finishes in seconds, and so does one `xargs` runs.
//!
//! A search inside `bash -c` or other text a shell runs is checked the same
//! way, and a `timeout` around that shell bounds it. A line the parser cannot
//! follow passes: this guard prefers a miss to a wrong denial.

use std::path::Path;

use crate::payload::Payload;
use crate::script::{has_stdin, home, is_partial, launch, locate, plain, scripts, tighter, Script};

/// Under the Bash tool's two minutes, so `timeout` kills a search first.
pub const MAX_SECONDS: f64 = 110.0;

/// The deepest walk of a broad tree that finishes at once.
const SHALLOW: usize = 2;
/// `find` options that come before its paths, with `-D` taking a value.
const FIND_LEADING: &[&str] = &["-H", "-L", "-P"];
/// Expansions to any number of words, so an argument holding one may hold a
/// path.
const SPREADS: &[&str] = &["$@", "$*", "[@]", "[*]"];

/// How a searcher's arguments read.
struct Grammar {
    /// Short options whose value is the rest of the cluster or the next word.
    short_values: &'static str,
    long_values: &'static [&'static str],
    /// Options that supply the pattern, so every positional is a path.
    pattern_options: &'static [&'static str],
    /// Options that list files instead of searching, so there is no pattern.
    listing_options: &'static [&'static str],
    /// Options whose value limits how deep it walks.
    depth_options: &'static [&'static str],
    /// Options after which the program only prints something and exits.
    trivial_options: &'static [&'static str],
}

const RG: Grammar = Grammar {
    short_values: "ABCEMTdefgjmrt",
    long_values: &[
        "--after-context",
        "--before-context",
        "--context",
        "--color",
        "--colors",
        "--context-separator",
        "--dfa-size-limit",
        "--encoding",
        "--engine",
        "--field-context-separator",
        "--field-match-separator",
        "--file",
        "--glob",
        "--hostname-bin",
        "--hyperlink-format",
        "--iglob",
        "--ignore-file",
        "--max-columns",
        "--max-count",
        "--max-depth",
        "--maxdepth",
        "--max-filesize",
        "--path-separator",
        "--pre",
        "--pre-glob",
        "--regex-size-limit",
        "--regexp",
        "--replace",
        "--sort",
        "--sortr",
        "--threads",
        "--type",
        "--type-add",
        "--type-clear",
        "--type-not",
    ],
    pattern_options: &["-e", "-f", "--regexp", "--file"],
    listing_options: &["--files"],
    depth_options: &["-d", "--max-depth", "--maxdepth"],
    trivial_options: &[
        "-h",
        "-V",
        "--help",
        "--version",
        "--type-list",
        "--pcre2-version",
        "--generate",
    ],
};

const AG: Grammar = Grammar {
    short_values: "ABCGWgmp",
    long_values: &[
        "--after",
        "--before",
        "--context",
        "--depth",
        "--file-search-regex",
        "--ignore",
        "--ignore-dir",
        "--max-count",
        "--pager",
        "--path-to-ignore",
        "--width",
        "--workers",
    ],
    pattern_options: &["-g"],
    listing_options: &["-l"],
    depth_options: &["--depth"],
    trivial_options: &["-h", "-V", "--help", "--version", "--list-file-types"],
};

const ACK: Grammar = Grammar {
    short_values: "ABCgm",
    long_values: &[
        "--after-context",
        "--before-context",
        "--context",
        "--ignore-dir",
        "--ignore-file",
        "--match",
        "--max-count",
        "--output",
        "--pager",
        "--type",
    ],
    pattern_options: &["-g", "--match"],
    listing_options: &["-f"],
    depth_options: &[],
    trivial_options: &["--help", "--version", "--help-types"],
};

const GREP: Grammar = Grammar {
    short_values: "ABCDdefm",
    long_values: &[
        "--after-context",
        "--before-context",
        "--binary-files",
        "--context",
        "--devices",
        "--directories",
        "--exclude",
        "--exclude-dir",
        "--exclude-from",
        "--file",
        "--group-separator",
        "--include",
        "--label",
        "--max-count",
        "--regexp",
    ],
    pattern_options: &["-e", "-f", "--regexp", "--file"],
    listing_options: &[],
    depth_options: &[],
    trivial_options: &["-V", "--help", "--version"],
};

const FD: Grammar = Grammar {
    short_values: "cdEejoStxX",
    long_values: &[
        "--base-directory",
        "--batch-size",
        "--changed-before",
        "--changed-within",
        "--color",
        "--exact-depth",
        "--exclude",
        "--exec",
        "--exec-batch",
        "--extension",
        "--format",
        "--ignore-file",
        "--max-buffer-time",
        "--max-depth",
        "--max-results",
        "--min-depth",
        "--owner",
        "--path-separator",
        "--search-path",
        "--size",
        "--threads",
        "--type",
    ],
    pattern_options: &[],
    listing_options: &[],
    depth_options: &["-d", "--max-depth", "--exact-depth"],
    trivial_options: &["-h", "-V", "--help", "--version"],
};

const RECURSIVE: &[&str] = &["-r", "-R", "--recursive", "--dereference-recursive"];

/// One search a command runs.
struct Search {
    /// The program as a reason names it, such as `rg` or `find`.
    program: &'static str,
    /// The seconds a `timeout` in front of it allows, if they can be read.
    timeout: Option<f64>,
    /// What it walks or reads, with `.` for the working directory when it
    /// walks that unnamed. Empty when it reads stdin.
    paths: Vec<String>,
    /// How deep it walks, when it is told.
    depth: Option<usize>,
}

pub fn check(payload: &Payload) -> Option<String> {
    let command = &payload.command;
    // Cheap substring test first; nearly every command skips the parse.
    if !["rg", "ag", "ack", "fd", "find", "grep"]
        .iter()
        .any(|p| command.contains(p))
    {
        return None;
    }
    let home = home();
    scripts(command, &payload.cwd)
        .ok()?
        .iter()
        .find_map(|script| check_script(script, home.as_deref()))
}

fn check_script(script: &Script, home: Option<&Path>) -> Option<String> {
    for (i, command) in script.commands.iter().enumerate() {
        let Some(search) = search(&plain(command)) else {
            continue;
        };
        if search.paths.is_empty() {
            if !script.fed && !has_stdin(&script.commands, i) {
                return Some(stdin_reason(search.program));
            }
            continue;
        }
        let bounded =
            tighter(script.timeout, search.timeout).is_some_and(|s| s > 0.0 && s <= MAX_SECONDS);
        if bounded || search.depth.is_some_and(|depth| depth <= SHALLOW) {
            continue;
        }
        let root = search
            .paths
            .iter()
            .find(|p| !is_partial(command, p) && is_broad(p, &script.dirs[i], home));
        if let Some(root) = root {
            return Some(broad_reason(search.program, root));
        }
    }
    None
}

fn stdin_reason(program: &str) -> String {
    format!(
        "DENIED: `{program}` with no path reads stdin.

Given no path, rg, ag, ack and a plain grep search stdin whenever it is a pipe
or a file, and a shell's stdin can be a pipe that never closes. The search then
waits forever and prints nothing. Name what to search, `.` for the working
directory:
    rg -n 'pattern' ."
    )
}

fn broad_reason(program: &str, root: &str) -> String {
    format!(
        "DENIED: `{program}` over `{root}` without `timeout`.

A walk of the filesystem root or the home directory can take many minutes, and
the Bash tool moves a command still running at two minutes to the background
instead of killing it, where it runs on unseen. Search the subdirectory you
mean, or bound the walk under `timeout` of at most {MAX_SECONDS} seconds:
    timeout 60 find / -name 'pattern'"
    )
}

/// The search a command's words run, past any wrapper, if they run one. One
/// that `xargs` or `parallel` runs is given the files to read, so it is none.
fn search(words: &[&str]) -> Option<Search> {
    let launch = launch(words)?;
    let args = launch.args;
    let timeout = launch.timeout;
    let (program, grammar, reads_stdin): (&'static str, &Grammar, bool) = match launch.name {
        "rg" => ("rg", &RG, true),
        "ag" => ("ag", &AG, true),
        "ack" => ("ack", &ACK, true),
        "grep" | "egrep" | "fgrep" => ("grep", &GREP, true),
        "fd" | "fdfind" => ("fd", &FD, false),
        "find" => {
            let depth = args.iter().position(|a| *a == "-maxdepth");
            return Some(Search {
                program: "find",
                timeout,
                paths: or_here(find_paths(args)),
                depth: depth.and_then(|at| args.get(at + 1)?.parse().ok()),
            });
        }
        _ => return None,
    };

    let parsed = parse(args, grammar)?;
    let listing = parsed.has(grammar.listing_options);
    let patterned = parsed.has(grammar.pattern_options);
    let depth = parsed.depth;
    let spread = parsed
        .positionals
        .iter()
        .any(|p| SPREADS.iter().any(|spread| p.contains(spread)));
    let recursive = program == "grep" && parsed.has(RECURSIVE);
    let paths: Vec<String> = if listing || patterned {
        parsed.positionals
    } else {
        parsed.positionals.into_iter().skip(1).collect()
    };

    // A plain grep of named files is no directory search.
    if program == "grep" && !recursive && !paths.is_empty() {
        return None;
    }
    // A listing, fd or a recursive grep walks the working directory instead
    // of reading stdin.
    let reads_stdin = reads_stdin && !listing && !recursive;
    if reads_stdin && paths.is_empty() && spread {
        return None;
    }
    Some(Search {
        program: if recursive { "grep -r" } else { program },
        timeout,
        paths: if reads_stdin { paths } else { or_here(paths) },
        depth,
    })
}

/// `paths`, or the working directory when there are none.
fn or_here(paths: Vec<String>) -> Vec<String> {
    if paths.is_empty() {
        vec![".".to_string()]
    } else {
        paths
    }
}

/// The paths `find` walks: its words after any leading options, up to the
/// first test or operator.
fn find_paths(args: &[&str]) -> Vec<String> {
    let mut at = 0;
    while let Some(word) = args.get(at) {
        if FIND_LEADING.contains(word) || word.starts_with("-O") {
            at += 1;
        } else if *word == "-D" {
            at += 2;
        } else {
            break;
        }
    }
    args[at.min(args.len())..]
        .iter()
        .take_while(|w| !w.starts_with('-') && !matches!(**w, "(" | "!"))
        .map(|w| w.to_string())
        .collect()
}

struct Parsed {
    /// Every option given, long ones without any `=value`, short ones split
    /// out of their clusters as `-x`.
    options: Vec<String>,
    positionals: Vec<String>,
    /// The value of the last depth option, when it is a number.
    depth: Option<usize>,
}

impl Parsed {
    /// Whether any of `options` was given.
    fn has(&self, options: &[&str]) -> bool {
        self.options.iter().any(|o| options.contains(&o.as_str()))
    }
}

/// A searcher's arguments split into options and positionals. None when it
/// only prints help or a version.
fn parse(args: &[&str], grammar: &Grammar) -> Option<Parsed> {
    let mut parsed = Parsed {
        options: Vec::new(),
        positionals: Vec::new(),
        depth: None,
    };
    let mut at = 0;
    while let Some(arg) = args.get(at) {
        let next = args.get(at + 1).copied();
        let mut value = None;
        if *arg == "--" {
            let rest = args[at + 1..].iter();
            parsed.positionals.extend(rest.map(|a| a.to_string()));
            break;
        }
        if let Some(long) = arg.strip_prefix("--") {
            let (name, given) = match long.split_once('=') {
                Some((name, given)) => (format!("--{name}"), Some(given)),
                None => (format!("--{long}"), None),
            };
            value = given;
            if given.is_none() && grammar.long_values.contains(&name.as_str()) {
                value = next;
                at += 1;
            }
            parsed.options.push(name);
        } else if let Some(cluster) = arg.strip_prefix('-').filter(|c| !c.is_empty()) {
            for (i, flag) in cluster.char_indices() {
                parsed.options.push(format!("-{flag}"));
                if grammar.short_values.contains(flag) {
                    let given = &cluster[i + flag.len_utf8()..];
                    value = Some(given);
                    if given.is_empty() {
                        value = next;
                        at += 1;
                    }
                    break;
                }
            }
        } else {
            parsed.positionals.push(arg.to_string());
        }
        let limits = |option: &String| grammar.depth_options.contains(&option.as_str());
        if value.is_some() && parsed.options.last().is_some_and(limits) {
            parsed.depth = value.and_then(|v| v.parse().ok());
        }
        at += 1;
    }
    (!parsed.has(grammar.trivial_options)).then_some(parsed)
}

/// Whether `path` is the filesystem root, or the home directory or one of
/// its ancestors: a tree that takes minutes to walk.
fn is_broad(path: &str, dir: &Path, home: Option<&Path>) -> bool {
    // Stdin, a device, or a process substitution, which reads as an empty word.
    if path.is_empty() || path == "-" || path.starts_with("/dev/") {
        return false;
    }
    let resolved = locate(path, dir);
    resolved.is_absolute()
        && (resolved == Path::new("/") || home.is_some_and(|h| h.starts_with(&resolved)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The repo itself: `Cargo.toml` is a file and `src` a directory.
    const REPO: &str = env!("CARGO_MANIFEST_DIR");

    fn bash(command: &str) -> Option<String> {
        check(&Payload {
            tool_name: "Bash".to_string(),
            command: command.to_string(),
            cwd: REPO.to_string(),
            ..Payload::default()
        })
    }

    fn denied_for_stdin(command: &str) -> bool {
        bash(command).is_some_and(|r| r.contains("with no path reads stdin"))
    }

    fn denied_unbounded(command: &str) -> bool {
        bash(command).is_some_and(|r| r.contains("without `timeout`"))
    }

    #[test]
    fn denies_a_search_that_would_read_stdin() {
        for command in [
            "rg -n -i 'pattern' -g '!vendor' 2>/dev/null | sed 's/x/y/' | head -30",
            "cd /tmp && timeout 60 rg foo",
            "cd /g && rg -n -i x -g '!vendor' 2>/dev/null | head -30",
            "timeout 60 rg -e foo -e bar",
            "timeout 60 ag foo",
            "grep -n foo",
            "x=$(timeout 60 rg -l foo)",
            "for t in a b; do echo $t; rg -c \"$t\"; done | head",
            "bash -c 'rg foo'",
        ] {
            assert!(denied_for_stdin(command), "{command}");
        }
    }

    #[test]
    fn lets_a_search_read_the_stdin_it_is_given() {
        for command in [
            "git log | rg foo",
            "rg foo < notes.txt",
            "rg foo <<< \"$text\"",
            "rg foo <<EOF\nfoo\nEOF",
            "ps aux | grep -v grep | grep foo",
            "cat x | rg -c foo -",
            "git log | rg foo | head -5 && echo done",
            "make 2> >(grep -v warning >&2)",
            "clean() { grep -v noise; }; make | clean",
            "{ head -1; grep foo; } < notes.txt",
            "cat <<EOF | grep -c foo && echo hi\nfoo\nEOF",
            "rg -n \"$@\"",
            "args=(-n foo src); rg \"${args[@]}\"",
        ] {
            assert!(bash(command).is_none(), "{command}");
        }
    }

    #[test]
    fn lets_a_project_search_run_unbounded() {
        for command in [
            "rg -n foo .",
            "rg foo src",
            "rg -e foo src/main.rs src",
            "rg --files",
            "rg -g '!vendor' -t rust foo .",
            "grep -rn foo src",
            "grep -r foo",
            "find . -name '*.rs'",
            "find -name '*.rs'",
            "fd -e rs",
            "fd -e rs foo src",
            "git grep foo",
            "rg foo ~/code/project",
            "rg foo $HOME/code",
            "find /tmp -name x",
            "rg foo Cargo.toml",
            "rg foo <(git show HEAD:Cargo.toml)",
            "cd /tmp && rg foo .",
            "rg foo .; cd ~",
            "(cd ~ && ls); rg foo .",
            "find \"$(dirname x)/..\" -name x",
            "find ~ -maxdepth 1 -name '.z*'",
            "rg --max-depth 1 foo ~",
            "fd -d1 x ~",
        ] {
            assert!(bash(command).is_none(), "{command}");
        }
    }

    #[test]
    fn denies_an_unbounded_walk_of_root_or_home() {
        for command in [
            "rg foo /",
            "rg foo ~",
            "rg foo ~/",
            "rg foo $HOME",
            "rg --files ${HOME}",
            "grep -rn foo /",
            "find / -name '*.conf'",
            "find -L ~ -name x",
            "find ~/.. -name x",
            "fd -e conf . /",
            "cd ~ && rg foo .",
            "cd / && find -name x",
            "nice -n 5 rg foo /",
            "timeout 600 find / -name x",
            "timeout 3m rg foo ~",
            "timeout $T rg foo /",
            "cd \"$HOME\" && rg foo .",
            "cd && find . -name x",
            "bash -c 'find / -name x'",
            "find / -maxdepth 3 -name x",
        ] {
            assert!(denied_unbounded(command), "{command}");
        }
    }

    #[test]
    fn allows_a_bounded_walk_of_root_or_home() {
        for command in [
            "timeout 60 find / -name x",
            "timeout 110 rg foo ~",
            "timeout -k 5 1.5m rg foo /",
            "timeout --signal=KILL 90 rg --files ~",
            "LC_ALL=C timeout 60 grep -rn foo /",
            "sudo -u www timeout 60 rg foo /",
            "env RG=1 timeout 60 nice rg foo $HOME",
            "timeout 60 bash -c 'find / -name x'",
        ] {
            assert!(bash(command).is_none(), "{command}");
        }
    }

    #[test]
    fn reads_option_values_as_options() {
        // `-g` and `-t` take values, so `/` is the only path.
        assert!(denied_unbounded("rg -g '!vendor' -t rust foo /"));
        // `-A3` carries its value, so `foo` is the pattern and no path is left.
        assert!(denied_for_stdin("rg -nA3 foo"));
        // `--max-count=2` carries its value too.
        assert!(denied_for_stdin("rg --max-count=2 foo"));
        // `-e` takes `/` as its value, so fd walks the working directory.
        assert!(bash("fd -e / foo").is_none());
    }

    #[test]
    fn ignores_runners_given_files_and_trivial_runs() {
        for command in [
            "fd -e rs | xargs rg foo",
            "git ls-files | xargs -0 grep -n foo",
            "command -v rg",
            "rg --version",
            "rg --type-list",
            "rg --help",
            "echo rg foo /",
            "cargo test -q search_budget",
            "git log --grep foo",
            "rg 'unterminated",
        ] {
            assert!(bash(command).is_none(), "{command}");
        }
    }
}
