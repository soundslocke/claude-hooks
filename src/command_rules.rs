//! Deny commands the settings file rules out, naming what to run instead.
//!
//! Each rule is "not X, do Y instead", compiled in from the untracked
//! `settings.toml` at the repo root by build.rs, so no file is read here. A rule matches the program a command runs, past variable
//! assignments and wrappers such as `env`, and compared by basename, so
//! `NODE_ENV=production ./node_modules/.bin/gulp` is `gulp`. Words that only
//! mention a program, as in `rg 'npx gulp'`, never match. Input the lexer
//! cannot follow passes.

use std::path::{Path, PathBuf};

use regex::Regex;

use crate::payload::Payload;
use crate::remote_access::{program_index, resolve, CD};
use crate::shell::{lex, Word};

pub(crate) struct Rule {
    /// Commands to deny, each as words: the program, then the words its
    /// arguments must start with.
    pub not: &'static [&'static [&'static str]],
    pub instead: &'static str,
    /// Regexes over directory paths; empty means everywhere.
    pub within: &'static [&'static str],
}

include!(concat!(env!("OUT_DIR"), "/command_rules.rs"));

/// Programs that run the command that follows them, after their own options.
const WRAPPERS: &[&str] = &["env", "command", "exec", "nohup", "time"];

pub fn check(payload: &Payload) -> Option<String> {
    check_rules(payload, RULES)
}

fn check_rules(payload: &Payload, rules: &[Rule]) -> Option<String> {
    if rules.is_empty() {
        return None;
    }
    let commands = lex(&payload.command).ok()?;
    let dirs = directories(payload);

    rules
        .iter()
        .filter(|rule| in_scope(rule, &dirs))
        .find_map(|rule| {
            let denied = commands.iter().find_map(|command| {
                let run = run_words(&command.words)?;
                rule.not.iter().find(|not| matches(&run, not))
            })?;
            Some(format!(
                "DENIED: `{}` here.\n\n{}",
                denied.join(" "),
                rule.instead
            ))
        })
}

/// The program a command runs and its arguments, looking through wrappers.
fn run_words(words: &[Word]) -> Option<Vec<&str>> {
    let mut rest: Vec<&str> = words
        .get(program_index(words)?..)?
        .iter()
        .filter(|w| !w.redirect)
        .map(|w| w.text.as_str())
        .collect();
    while rest.first().is_some_and(|p| WRAPPERS.contains(&basename(p))) {
        rest.remove(0);
        while rest
            .first()
            .is_some_and(|w| w.starts_with('-') || is_assignment(w))
        {
            rest.remove(0);
        }
    }
    (!rest.is_empty()).then_some(rest)
}

fn matches(run: &[&str], not: &[&str]) -> bool {
    let Some((program, args)) = not.split_first() else {
        return false;
    };
    basename(run[0]) == *program && run.len() > args.len() && run[1..=args.len()] == *args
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
            Regex::new(pattern)
                .is_ok_and(|re| dirs.iter().any(|dir| re.is_match(&path_text(dir))))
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
    fn passes_mentions_and_other_commands() {
        for command in [
            "rg 'npx gulp' src",
            "git commit -m 'stop running npx gulp'",
            "npx prettier --check .",
            "npm run build jsBuild",
            "npm exec prettier",
            "npx",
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

    #[test]
    fn unlexable_input_passes() {
        assert!(bash_in(APP, "npx gulp 'unterminated").is_none());
    }
}
