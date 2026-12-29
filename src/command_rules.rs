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
//! same way: a `-c` string, `eval` and `watch` arguments, a heredoc or
//! here-string a shell reads, and text piped into a shell. A line the parser
//! cannot follow is matched as plain text and gets no exception, so a miss
//! there costs a wrong denial, never a command that should have been stopped.
//!
//! A rule's `within` is checked against the directory each command runs in,
//! after any `cd` before it, or the working directory when a `cd` goes
//! somewhere only known at runtime. For a line the parser cannot follow, any
//! directory it moves to counts.

use std::path::{Path, PathBuf};

use regex::Regex;

use crate::payload::Payload;
use crate::remote_access::{data_starts, program_index, INERT};
use crate::script::{plain_text, scripts, PlainText};
use crate::shell::{basename, is_assignment, unquote, Command, Word};

pub(crate) struct Rule {
    /// Commands to deny, each as words: the program, then the words its
    /// arguments must start with.
    pub not: &'static [&'static [&'static str]],
    /// Words that let a command through when it also holds them.
    pub unless: &'static [&'static [&'static str]],
    pub instead: &'static str,
    /// Regexes over directory paths; empty means everywhere.
    pub within: &'static [&'static str],
}

include!(concat!(env!("OUT_DIR"), "/command_rules.rs"));

/// The words of one command that could run, and where it could run.
struct Run {
    words: Vec<String>,
    /// The words that may make an exception: all of the command's, its data
    /// included. None when the parser could not follow it, since they may come
    /// from a comment or a quoted mention.
    excepting: Vec<String>,
    dirs: Vec<PathBuf>,
}

pub fn check(payload: &Payload) -> Option<String> {
    check_rules(payload, RULES)
}

fn check_rules(payload: &Payload, rules: &[Rule]) -> Option<String> {
    // Cheap substring test first; nearly every command skips the parse.
    let bare = unquote(&payload.command.replace("\\\n", ""));
    let rules: Vec<&Rule> = rules
        .iter()
        .filter(|rule| {
            let mut nots = rule.not.iter();
            nots.any(|not| not.iter().all(|word| bare.contains(word)))
        })
        .collect();
    if rules.is_empty() {
        return None;
    }
    let runs = runs(&payload.command, &payload.cwd);
    rules.iter().find_map(|rule| {
        let denied = rule.not.iter().find(|not| {
            runs.iter().any(|run| {
                holds(&run.words, not) && !excepted(rule, run) && in_scope(rule, &run.dirs)
            })
        })?;
        Some(format!(
            "DENIED: `{}` here.\n\n{}",
            denied.join(" "),
            rule.instead
        ))
    })
}

/// Each command in `text`, and in every command line a shell would run from
/// it.
fn runs(text: &str, cwd: &str) -> Vec<Run> {
    let Ok(scripts) = scripts(text, cwd) else {
        return unread_runs(plain_text(text, Path::new(cwd)));
    };
    let mut found = Vec::new();
    for script in scripts {
        let data = data_starts(&script.commands);
        for (i, command) in script.commands.iter().enumerate() {
            let dir = &script.dirs[i];
            // One that starts with a variable is not known.
            let known = dir.is_absolute();
            found.push(Run {
                words: live_words(command, data[i]),
                excepting: texts(&command.words),
                dirs: vec![if known { dir.clone() } else { cwd.into() }],
            });
        }
        found.extend(script.unread.into_iter().flat_map(unread_runs));
    }
    found
}

/// The commands of a line the parser cannot follow, each of which could run
/// in any directory the line moves to.
fn unread_runs(text: PlainText) -> Vec<Run> {
    let dirs = text.dirs;
    text.commands
        .into_iter()
        .map(|words| Run {
            words,
            excepting: Vec::new(),
            dirs: dirs.clone(),
        })
        .collect()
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
    texts(&words[..end])
}

/// The text of each word but redirect targets.
fn texts(words: &[Word]) -> Vec<String> {
    words
        .iter()
        .filter(|w| !w.redirect)
        .map(|w| w.text.clone())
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
                .all(|(word, arg)| is(word, arg))
    })
}

/// Whether `run` holds what a rule's `unless` names. A flag is also found with
/// a value attached, as `--headless` is in `--headless=new`.
fn excepted(rule: &Rule, run: &Run) -> bool {
    let bare: Vec<String> = run
        .excepting
        .iter()
        .map(|word| match word.split_once('=') {
            Some((flag, _)) if flag.starts_with('-') => flag.to_string(),
            _ => word.clone(),
        })
        .collect();
    let mut exceptions = rule.unless.iter();
    exceptions.any(|unless| holds(&run.excepting, unless) || holds(&bare, unless))
}

/// Whether `word` names `program`.
fn names(word: &str, program: &str, at_program: bool) -> bool {
    if is(word, program) {
        return true;
    }
    let path = Path::new(word);
    let in_bin = path
        .parent()
        .and_then(Path::file_name)
        .is_some_and(|dir| dir == "bin" || dir == ".bin");
    (at_program || in_bin) && is(basename(word), program)
}

/// Whether `word` is what a rule wrote, which covers every version unless it
/// names one: `gulp` covers `gulp@4`.
fn is(word: &str, written: &str) -> bool {
    word == written || package(word) == written
}

/// A word less any `@version` suffix, so `gulp@4` is `gulp`. A scoped
/// package such as `@org/gulp` keeps its leading `@`.
fn package(word: &str) -> &str {
    match word.get(1..).and_then(|rest| rest.find('@')) {
        Some(at) => &word[..=at],
        None => word,
    }
}

/// Whether a rule applies in any of `dirs`.
fn in_scope(rule: &Rule, dirs: &[PathBuf]) -> bool {
    rule.within.is_empty()
        || rule.within.iter().any(|pattern| {
            Regex::new(pattern)
                .is_ok_and(|re| dirs.iter().any(|dir| re.is_match(&dir.to_string_lossy())))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const GULP: Rule = Rule {
        not: &[&["npx", "gulp"], &["gulp"], &["npm", "exec", "gulp"]],
        unless: &[],
        instead: "Run `npm run build <task>` instead.",
        within: &["^/home/u/code/app[^/]*(?:/|$)"],
    };
    const BARE_GULP: Rule = Rule {
        not: &[&["gulp"]],
        unless: &[],
        instead: "No.",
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
            &[GULP],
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
            "cat <<'EOF' | bash\nnpx gulp x\nEOF",
            "bash <<< 'npx gulp x'",
            "bash -c \"npx gulp 'unterminated\"",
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
            "timeout 60 rg gulp src",
            "rg -n gulp src | sed 's/a/b/'",
            "rg -n gulp package.json; node -v",
            "rg -l gulp src | xargs wc -l",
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
    fn an_exception_covers_only_the_command_that_holds_it() {
        const BROWSER: Rule = Rule {
            not: &[&["chrome"], &["tail"]],
            unless: &[&["--headless"], &["--mode=print"], &["chrome@98"]],
            instead: "No.",
            within: &[],
        };
        let denied = |command: &str| {
            let payload = Payload {
                command: command.to_string(),
                cwd: "/".to_string(),
                ..Payload::default()
            };
            check_rules(&payload, &[BROWSER]).is_some()
        };
        assert!(!denied("timeout 40 chrome --headless --screenshot x.html"));
        assert!(!denied("bash -c 'chrome --headless=new x.html'"));
        assert!(!denied("chrome --mode=print x.html"));
        // A reader's arguments are data, yet they can make an exception.
        assert!(!denied("tail --headless x.html"));
        assert!(!denied("npx chrome@98 x.html"));
        assert!(denied("npx chrome@99 x.html"));
        assert!(denied("chrome --mode=edit x.html"));
        assert!(denied("chrome x.html"));
        assert!(denied("chrome --headless=new a.html; chrome b.html"));
        // Matched as text, where a comment is no different from an argument.
        assert!(denied("chrome x.html 3<>f # not --headless"));
    }

    #[test]
    fn scoped_rules_apply_only_within_their_directories() {
        assert!(bash_in("/home/u/code/other", "npx gulp").is_none());
        assert!(bash_in("/home/u/code/application", "npx gulp").is_some());
        for command in [
            "cd /home/u/code/app && npx gulp",
            "cd \"/home/u/code/app\" && npx gulp",
            "cd ../app && npx gulp",
            "cd /home/u/code && cd app && npx gulp",
            "if true; then cd ../app; npx gulp; fi",
            "bash -c 'cd ../app && npx gulp'",
            "cd ../app && npx gulp 'unterminated",
        ] {
            assert!(
                bash_in("/home/u/code/other", command).is_some(),
                "{command}"
            );
        }
        assert!(bash_in("/home/u/code/other", "(cd ../app && ls); npx gulp").is_none());
        // A directory only known at runtime leaves the working directory.
        assert!(bash_in(APP, "cd \"$DIR\" && npx gulp").is_some());
        assert!(bash_in(APP, "cd \"$(pwd)/x\" && npx gulp").is_some());
    }
}
