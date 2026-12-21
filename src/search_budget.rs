//! Deny file searches that could hang the shell or outlive the Bash tool.
//!
//! A whole-repo `rg` given no path sat for over six minutes printing nothing.
//! With no path, rg searches stdin whenever stdin is a pipe or a file, so a
//! shell handed a pipe that never closes waits on it forever. Separately, a
//! command still running when the Bash tool's two-minute limit hits is moved
//! to the background instead of killed, and a runaway search runs on unseen.
//!
//! Denied shapes:
//!   - `rg`, `ag`, `ack` or a plain `grep` given no path, first in its
//!     pipeline and with no `<` redirect or heredoc: it reads stdin instead
//!     of searching the directory.
//!   - `rg`, `ag`, `ack`, `fd`, `find` or a recursive `grep` that walks the
//!     filesystem root or the home directory or an ancestor of it, unless it
//!     runs under `timeout` of at most 110 seconds. Those trees take minutes
//!     to walk. A search of a project or any subdirectory passes unbounded,
//!     since it finishes in seconds, and so does one `xargs` runs.
//!
//! A line the parser cannot follow passes: this guard prefers a miss to a
//! wrong denial.

use std::env::var;
use std::path::{Component, Path, PathBuf};

use crate::payload::Payload;
use crate::remote_access::{program_index, resolve, CD};
use crate::shell::{lex, Command};

/// Under the Bash tool's two minutes, so `timeout` kills a search first.
pub const MAX_SECONDS: f64 = 110.0;

/// Programs that run the rest of their words as a command, each with the
/// options that take the next word as their value.
const WRAPPERS: &[(&str, &[&str])] = &[
    ("env", &["-u", "-C", "--unset", "--chdir"]),
    ("nice", &["-n", "--adjustment"]),
    ("ionice", &["-c", "-n", "-p", "--class", "--classdata"]),
    (
        "sudo",
        &["-u", "-g", "-C", "-h", "-p", "-U", "--user", "--group"],
    ),
    ("stdbuf", &["-i", "-o", "-e"]),
    ("time", &["-f", "-o", "--format", "--output"]),
    ("command", &[]),
    ("nohup", &[]),
    ("exec", &["-a"]),
];
/// `timeout` options that take the next word as their value.
const TIMEOUT_VALUES: &[&str] = &["-k", "-s", "--kill-after", "--signal"];
/// Runners that hand a search the files to read.
const FILE_FEEDERS: &[&str] = &["xargs", "parallel"];
/// `find` options that come before its paths, with `-D` taking a value.
const FIND_LEADING: &[&str] = &["-H", "-L", "-P"];

/// How a searcher's arguments read.
struct Grammar {
    /// Short options whose value is the rest of the cluster or the next word.
    short_values: &'static str,
    long_values: &'static [&'static str],
    /// Options that supply the pattern, so every positional is a path.
    pattern_options: &'static [&'static str],
    /// Options that list files instead of searching, so there is no pattern.
    listing_options: &'static [&'static str],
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
    trivial_options: &["-h", "-V", "--help", "--version"],
};

const RECURSIVE: &[&str] = &["-r", "-R", "--recursive", "--dereference-recursive"];

/// One search a command runs.
struct Search {
    /// The program as a reason names it, such as `rg` or `find`.
    program: &'static str,
    /// The `timeout` it runs under: None without one, Some(None) when its
    /// duration cannot be read.
    timeout: Option<Option<f64>>,
    /// What it walks or reads, with `.` for the working directory when it
    /// walks that unnamed.
    paths: Vec<String>,
    /// Given no path, it reads stdin.
    reads_stdin: bool,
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
    let commands = lex(command).ok()?;
    let home = var("HOME")
        .ok()
        .filter(|h| !h.is_empty())
        .map(PathBuf::from);
    let base = base(payload, home.as_deref());
    for (i, current) in commands.iter().enumerate() {
        let Some(search) = search(current) else {
            continue;
        };
        if search.paths.is_empty() && search.reads_stdin {
            let fed = commands[..i].iter().any(|c| c.pipeline == current.pipeline)
                || current.words.iter().any(|w| w.input)
                || !current.heredocs.is_empty();
            if !fed {
                return Some(stdin_reason(search.program));
            }
            continue;
        }
        let Some(root) = search
            .paths
            .iter()
            .find(|p| is_broad(p, &base, home.as_deref()))
        else {
            continue;
        };
        let bounded = search
            .timeout
            .flatten()
            .is_some_and(|s| s > 0.0 && s <= MAX_SECONDS);
        if !bounded {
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

/// The search `command` runs, past any wrapper, if it runs one.
fn search(command: &Command) -> Option<Search> {
    let start = program_index(&command.words)?;
    let words: Vec<&str> = command.words[start..]
        .iter()
        .filter(|w| !w.redirect)
        .map(|w| w.text.as_str())
        .collect();

    let mut at = 0;
    let mut timeout = None;
    loop {
        let name = basename(words.get(at)?);
        if name == "timeout" {
            let (duration, next) = timeout_duration(&words, at + 1)?;
            timeout = Some(duration);
            at = next;
        } else if FILE_FEEDERS.contains(&name) {
            return None;
        } else if let Some((_, values)) = WRAPPERS.iter().find(|(w, _)| *w == name) {
            at = skip_options(&words, at + 1, values);
        } else {
            break;
        }
    }

    let args = &words[at + 1..];
    let (program, grammar, reads_stdin): (&'static str, &Grammar, bool) = match basename(words[at])
    {
        "rg" => ("rg", &RG, true),
        "ag" => ("ag", &AG, true),
        "ack" => ("ack", &ACK, true),
        "grep" | "egrep" | "fgrep" => ("grep", &GREP, true),
        "fd" | "fdfind" => ("fd", &FD, false),
        "find" => {
            return Some(Search {
                program: "find",
                timeout,
                paths: or_here(find_paths(args)),
                reads_stdin: false,
            });
        }
        _ => return None,
    };

    let parsed = parse(args, grammar)?;
    let listing = parsed
        .options
        .iter()
        .any(|o| grammar.listing_options.contains(&o.as_str()));
    let patterned = parsed
        .options
        .iter()
        .any(|o| grammar.pattern_options.contains(&o.as_str()));
    let paths = if listing || patterned {
        parsed.positionals
    } else {
        parsed.positionals.into_iter().skip(1).collect()
    };

    if program == "grep" {
        let recursive = parsed
            .options
            .iter()
            .any(|o| RECURSIVE.contains(&o.as_str()));
        if recursive {
            // A recursive grep given no path searches the working directory.
            return Some(Search {
                program: "grep -r",
                timeout,
                paths: or_here(paths),
                reads_stdin: false,
            });
        }
        // A plain grep of named files is no directory search.
        if !paths.is_empty() {
            return None;
        }
    }
    // A listing, or fd, walks the working directory instead of reading stdin.
    let reads_stdin = reads_stdin && !listing;
    Some(Search {
        program,
        timeout,
        paths: if reads_stdin { paths } else { or_here(paths) },
        reads_stdin,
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

/// The duration of a `timeout` whose options start at `at`, and where the
/// command it runs starts. None when nothing follows.
fn timeout_duration(words: &[&str], mut at: usize) -> Option<(Option<f64>, usize)> {
    while let Some(word) = words.get(at) {
        if !word.starts_with('-') || *word == "-" {
            break;
        }
        at += if TIMEOUT_VALUES.contains(word) { 2 } else { 1 };
    }
    let duration = words.get(at)?;
    Some((seconds(duration), at + 1))
}

/// A `timeout` duration such as `90`, `1.5m` or `2h`, in seconds.
fn seconds(duration: &str) -> Option<f64> {
    let (number, scale) = match duration.char_indices().last()? {
        (i, 's') => (&duration[..i], 1.0),
        (i, 'm') => (&duration[..i], 60.0),
        (i, 'h') => (&duration[..i], 3_600.0),
        (i, 'd') => (&duration[..i], 86_400.0),
        _ => (duration, 1.0),
    };
    number.parse::<f64>().ok().map(|n| n * scale)
}

/// Where the command a wrapper runs starts, past its options and any
/// `VAR=value` assignments.
fn skip_options(words: &[&str], mut at: usize, values: &[&str]) -> usize {
    while let Some(word) = words.get(at) {
        if *word == "--" {
            return at + 1;
        }
        if word.starts_with('-') && *word != "-" {
            at += if values.contains(word) { 2 } else { 1 };
        } else if is_assignment(word) {
            at += 1;
        } else {
            break;
        }
    }
    at
}

struct Parsed {
    /// Every option given, long ones without any `=value`, short ones split
    /// out of their clusters as `-x`.
    options: Vec<String>,
    positionals: Vec<String>,
}

/// A searcher's arguments split into options and positionals. None when it
/// only prints help or a version.
fn parse(args: &[&str], grammar: &Grammar) -> Option<Parsed> {
    let mut options = Vec::new();
    let mut positionals = Vec::new();
    let mut at = 0;
    while let Some(arg) = args.get(at) {
        if *arg == "--" {
            positionals.extend(args[at + 1..].iter().map(|a| a.to_string()));
            break;
        }
        if let Some(long) = arg.strip_prefix("--") {
            let (name, valued) = match long.split_once('=') {
                Some((name, _)) => (format!("--{name}"), true),
                None => (format!("--{long}"), false),
            };
            if !valued && grammar.long_values.contains(&name.as_str()) {
                at += 1;
            }
            options.push(name);
        } else if let Some(cluster) = arg.strip_prefix('-').filter(|c| !c.is_empty()) {
            for (i, flag) in cluster.char_indices() {
                options.push(format!("-{flag}"));
                if grammar.short_values.contains(flag) {
                    if i + flag.len_utf8() == cluster.len() {
                        at += 1;
                    }
                    break;
                }
            }
        } else {
            positionals.push(arg.to_string());
        }
        at += 1;
    }
    if options
        .iter()
        .any(|o| grammar.trivial_options.contains(&o.as_str()))
    {
        return None;
    }
    Some(Parsed {
        options,
        positionals,
    })
}

/// The directory a relative path is under: the last `cd` target, or the
/// working directory.
fn base(payload: &Payload, home: Option<&Path>) -> PathBuf {
    let cwd = PathBuf::from(&payload.cwd);
    match CD.captures_iter(&payload.command).last() {
        Some(dir) => expand(&dir[1], &cwd, home),
        None => cwd,
    }
}

/// `path` resolved against `base`, with `~` and `$HOME` read as home.
fn expand(path: &str, base: &Path, home: Option<&Path>) -> PathBuf {
    let bare_home = matches!(path.trim_end_matches('/'), "~" | "$HOME" | "${HOME}");
    match home {
        Some(home) if bare_home => home.to_path_buf(),
        _ => resolve(path, base),
    }
}

/// Whether `path` is the filesystem root, or the home directory or one of
/// its ancestors: a tree that takes minutes to walk.
fn is_broad(path: &str, base: &Path, home: Option<&Path>) -> bool {
    // Stdin, a device, or a process substitution, which reads as an empty word.
    if path.is_empty() || path == "-" || path.starts_with("/dev/") {
        return false;
    }
    let resolved = normalize(&expand(path, base, home));
    if !resolved.is_absolute() {
        return false;
    }
    resolved == Path::new("/") || home.is_some_and(|h| normalize(h).starts_with(&resolved))
}

/// `path` with `.` and `..` folded away, without touching the filesystem.
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

fn basename(word: &str) -> &str {
    Path::new(word)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(word)
}

fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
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
