//! Deny commands the settings file rules out, naming what to run instead.
//!
//! Each rule is "not X, do Y instead", compiled in from the untracked
//! `settings.toml` at the repo root by build.rs, so no file is read here.
//!
//! A rule's words match wherever they stand in a row among the words a
//! command could run, not only as its program. No list of wrappers is
//! kept: `timeout 900 npx gulp`, `sudo nice npx gulp` and
//! `find -exec gulp {} +` all hold `npx gulp` or `gulp` as words in a row.
//! A quoted mention, as in `rg 'npx gulp'` or a commit message, is one word
//! and does not match, and the arguments of a reader or printer such as
//! `rg gulp` or `echo gulp` are data. The text a shell runs is checked the
//! same way: a `-c` string, `eval` and `watch` arguments, a heredoc a shell
//! reads, and text piped into a shell. A line the parser cannot follow is
//! matched as plain text, so a miss there costs a wrong denial, never a
//! command that should have been stopped.

use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;

use crate::payload::Payload;
use crate::remote_access::{data_starts, program_index, resolve, CD, INERT};
use crate::shell::{lex, Command};

pub(crate) struct Rule {
    /// Commands to deny, each as words: the program, then the words its
    /// arguments must start with.
    pub not: &'static [&'static [&'static str]],
    pub instead: &'static str,
    /// Regexes over directory paths; empty means everywhere.
    pub within: &'static [&'static str],
}

include!(concat!(env!("OUT_DIR"), "/command_rules.rs"));

/// Shells, whose input, heredocs and `-c` strings are commands.
const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "fish", "nu"];
/// Programs that run their arguments, joined, as a command line.
const EVALUATORS: &[&str] = &["eval", "watch"];
/// How deep command strings inside command strings are followed.
const MAX_DEPTH: usize = 4;

/// Separators between words, once quotes and backslashes are removed, for a
/// line the parser cannot follow.
static SEPARATORS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\s;&|()<>`]+").unwrap());

pub fn check(payload: &Payload) -> Option<String> {
    check_rules(payload, RULES)
}

fn check_rules(payload: &Payload, rules: &[Rule]) -> Option<String> {
    let dirs = directories(payload);
    let rules: Vec<&Rule> = rules.iter().filter(|rule| in_scope(rule, &dirs)).collect();
    if rules.is_empty() {
        return None;
    }
    let runs = runs(&payload.command, 0);
    rules.iter().find_map(|rule| {
        let denied = rule
            .not
            .iter()
            .find(|not| runs.iter().any(|run| holds(run, not)))?;
        Some(format!(
            "DENIED: `{}` here.\n\n{}",
            denied.join(" "),
            rule.instead
        ))
    })
}

/// The words of each command in `text` that could run, in order, and those
/// of every command line a shell would run from it.
fn runs(text: &str, depth: usize) -> Vec<Vec<String>> {
    let Ok(commands) = lex(text) else {
        return vec![plain_words(text)];
    };
    let data = data_starts(&commands);
    let mut found = Vec::new();
    for (i, command) in commands.iter().enumerate() {
        let words = live_words(command, data[i]);
        if depth < MAX_DEPTH {
            for line in shell_input(&commands, i, &words) {
                found.extend(runs(&line, depth + 1));
            }
        }
        found.push(words);
    }
    found
}

/// A command's words up to where its data starts, less redirect targets.
/// A printer's arguments are data too.
fn live_words(command: &Command, data: Option<usize>) -> Vec<String> {
    let words = &command.words;
    let program = program_index(words);
    let printer = program.is_some_and(|at| INERT.contains(&basename(&words[at].text)));
    let end = match (data, program) {
        (_, Some(at)) if printer => at + 1,
        (Some(start), _) => start,
        _ => words.len(),
    };
    words[..end]
        .iter()
        .filter(|w| !w.redirect)
        .map(|w| w.text.clone())
        .collect()
}

/// The command lines a shell would run from command `i`: its `-c` string,
/// the arguments `eval` or `watch` runs, and, when a shell is among its
/// words, its heredocs and the arguments of whatever pipes into it.
fn shell_input(commands: &[Command], i: usize, words: &[String]) -> Vec<String> {
    let mut lines = Vec::new();
    for (j, word) in words.iter().enumerate().skip(1) {
        if is_command_option(&words[j - 1]) {
            lines.push(word.clone());
        }
        if let Some(value) = word.strip_prefix("--command=") {
            lines.push(value.to_string());
        }
    }
    let program = words.iter().position(|w| !is_assignment(w));
    if let Some(at) = program.filter(|&at| EVALUATORS.contains(&basename(&words[at]))) {
        lines.push(words[at + 1..].join(" "));
    }
    if words.iter().any(|w| SHELLS.contains(&basename(w))) {
        let command = &commands[i];
        lines.extend(command.heredocs.iter().map(|h| h.body.clone()));
        for feeder in commands[..i]
            .iter()
            .filter(|c| c.pipeline == command.pipeline)
        {
            if let Some(at) = program_index(&feeder.words) {
                let args: Vec<&str> = feeder.words[at + 1..]
                    .iter()
                    .filter(|w| !w.redirect)
                    .map(|w| w.text.as_str())
                    .collect();
                lines.push(args.join(" "));
            }
        }
    }
    lines
}

/// Whether an option hands the next word to a shell: `-c`, or a cluster
/// ending in it such as `-lc`, or `--command`.
fn is_command_option(word: &str) -> bool {
    word == "--command"
        || word.strip_prefix('-').is_some_and(|flags| {
            flags.ends_with('c') && flags.chars().all(|c| c.is_ascii_alphabetic())
        })
}

/// The words of a line the parser cannot follow, quotes and backslashes
/// removed.
fn plain_words(text: &str) -> Vec<String> {
    let bare: String = text
        .chars()
        .filter(|c| !matches!(c, '\'' | '"' | '\\'))
        .collect();
    SEPARATORS
        .split(&bare)
        .filter(|w| !w.is_empty())
        .map(str::to_string)
        .collect()
}

/// Whether `not`'s words stand in a row anywhere in `run`. Its program is
/// also matched by basename where a path names a program: as the command's
/// program, or in a `bin` directory, as `node_modules/.bin/gulp` is.
fn holds(run: &[String], not: &[&str]) -> bool {
    let Some((program, args)) = not.split_first() else {
        return false;
    };
    let first = run.iter().position(|w| !is_assignment(w));
    (0..run.len()).any(|i| {
        let named = names(&run[i], program, Some(i) == first);
        named
            && run.len() > i + args.len()
            && run[i + 1..=i + args.len()]
                .iter()
                .zip(args.iter())
                .all(|(word, arg)| package(word) == *arg)
    })
}

/// Whether `word` names `program`.
fn names(word: &str, program: &str, at_program: bool) -> bool {
    if package(word) == program {
        return true;
    }
    let path = Path::new(word);
    let in_bin = path
        .parent()
        .and_then(Path::file_name)
        .is_some_and(|dir| dir == "bin" || dir == ".bin");
    (at_program || in_bin) && package(basename(word)) == program
}

/// A word less any `@version` suffix, so `gulp@4` is `gulp`. A scoped
/// package such as `@org/gulp` keeps its leading `@`.
fn package(word: &str) -> &str {
    match word.get(1..).and_then(|rest| rest.find('@')) {
        Some(at) => &word[..=at],
        None => word,
    }
}

fn basename(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// The cwd and every `cd` target in the command.
fn directories(payload: &Payload) -> Vec<PathBuf> {
    let cwd = PathBuf::from(&payload.cwd);
    let mut dirs = vec![cwd.clone()];
    for dir in CD.captures_iter(&payload.command) {
        dirs.push(resolve(&dir[1], &cwd));
    }
    dirs
}

fn in_scope(rule: &Rule, dirs: &[PathBuf]) -> bool {
    rule.within.is_empty()
        || rule.within.iter().any(|pattern| {
            Regex::new(pattern).is_ok_and(|re| dirs.iter().any(|dir| re.is_match(&path_text(dir))))
        })
}

fn path_text(dir: &Path) -> String {
    dir.to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    const GULP: Rule = Rule {
        not: &[&["npx", "gulp"], &["gulp"], &["npm", "exec", "gulp"]],
        instead: "Run `npm run build <task>` instead.",
        within: &["^/home/u/code/app[^/]*(?:/|$)"],
    };
    const BARE_GULP: Rule = Rule {
        not: &[&["gulp"]],
        instead: "No.",
        within: &[],
    };
    const GREP: Rule = Rule {
        not: &[&["grep"]],
        instead: "Use rg.",
        within: &[],
    };

    fn bash_in(cwd: &str, command: &str) -> Option<String> {
        check_rules(
            &Payload {
                tool_name: "Bash".to_string(),
                command: command.to_string(),
                cwd: cwd.to_string(),
                ..Payload::default()
            },
            &[GULP, GREP],
        )
    }

    const APP: &str = "/home/u/code/app-main/frontend";

    #[test]
    fn denies_a_ruled_out_command_with_the_alternative() {
        let reason = bash_in(APP, "npx gulp jsBuild").unwrap();
        assert!(reason.starts_with("DENIED: `npx gulp` here."));
        assert!(reason.contains("npm run build <task>"));
    }

    #[test]
    fn sees_through_assignments_paths_wrappers_and_chains() {
        for command in [
            "NODE_ENV=production npx gulp --gulpfile g.js jsBuild",
            "./node_modules/.bin/gulp jsBuild",
            "cd sub && npx gulp",
            "env -i NODE_ENV=production gulp",
            "time npm exec gulp",
            "echo $(gulp --tasks)",
            "true; if true; then gulp; fi",
        ] {
            assert!(bash_in(APP, command).is_some(), "{command}");
        }
    }

    #[test]
    fn finds_the_command_past_any_wrapper() {
        for command in [
            "NODE_ENV=production timeout 900 npx gulp jsBuild",
            "sudo -u www nice -n 5 npx gulp",
            "flock /tmp/l stdbuf -oL npx gulp",
            "find . -name x -exec npx gulp {} +",
            "timeout 9 ./node_modules/.bin/gulp",
            "xargs -n1 npx gulp < tasks",
        ] {
            assert!(bash_in(APP, command).is_some(), "{command}");
        }
    }

    #[test]
    fn finds_the_command_in_text_a_shell_runs() {
        for command in [
            "bash -c \"npx gulp x\"",
            "bash -lc 'timeout 9 npx gulp x'",
            "sh -c \"bash -c 'npx gulp'\"",
            "eval npx gulp x",
            "watch -n 5 'npx gulp x'",
            "bash <<EOF\nnpx gulp x\nEOF",
            "echo \"npx gulp x\" | bash",
            "printf '%s\\n' 'npx gulp' | sudo sh",
        ] {
            assert!(bash_in(APP, command).is_some(), "{command}");
        }
    }

    #[test]
    fn finds_the_command_in_any_bash_syntax() {
        for command in [
            "case a in a) npx gulp x;; esac",
            "for t in a b; do npx gulp \"$t\"; done",
            "f() { npx gulp; }; f",
            "npx gu\\\nlp x",
            "x=$(npx gulp --tasks)",
            "cat <<EOF\n$(npx gulp --tasks)\nEOF",
        ] {
            assert!(bash_in(APP, command).is_some(), "{command}");
        }
    }

    #[test]
    fn reads_a_line_it_cannot_parse_as_text() {
        assert!(bash_in(APP, "npx gulp 'unterminated").is_some());
        assert!(bash_in(APP, "exec 3<>f npx gulp").is_some());
        assert!(bash_in(APP, "rg 'npx gulp' 3<>f").is_some());
    }

    #[test]
    fn a_one_word_rule_covers_every_runner() {
        let denied = |command: &str| {
            check_rules(
                &Payload {
                    tool_name: "Bash".to_string(),
                    command: command.to_string(),
                    cwd: "/".to_string(),
                    ..Payload::default()
                },
                &[BARE_GULP],
            )
            .is_some()
        };
        for command in [
            "npx -y gulp x",
            "npm exec --yes -- gulp x",
            "pnpm exec gulp x",
            "yarn gulp x",
            "bunx gulp@4 x",
        ] {
            assert!(denied(command), "{command}");
        }
        for command in [
            "rg gulp src",
            "ls node_modules/gulp",
            "echo gulp",
            "cd node_modules/gulp",
        ] {
            assert!(!denied(command), "{command}");
        }
    }

    #[test]
    fn passes_mentions_and_other_commands() {
        for command in [
            "rg 'npx gulp' src",
            "git commit -m 'stop running npx gulp'",
            "npx prettier --check .",
            "npm run build jsBuild",
            "npm exec prettier",
            "npx",
            "echo npx gulp",
            "bash -c 'rg \"npx gulp\" src'",
            "cat <<EOF > notes.md\nnpx gulp\nEOF",
        ] {
            assert!(bash_in(APP, command).is_none(), "{command}");
        }
    }

    #[test]
    fn scoped_rules_apply_only_within_their_directories() {
        assert!(bash_in("/home/u/code/other", "npx gulp").is_none());
        assert!(bash_in("/home/u/code/application", "npx gulp").is_some());
        assert!(bash_in("/home/u/code/other", "cd /home/u/code/app && npx gulp").is_some());
    }

    #[test]
    fn unscoped_rules_apply_everywhere() {
        assert!(bash_in("/", "grep -r x .").is_some());
        assert!(bash_in("/", "ls | grep x").is_some());
    }
}
