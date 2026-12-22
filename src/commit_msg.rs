//! Enforce the commit message format from ~/.claude/CLAUDE.md.
//!
//! Pulls the message out of each `git commit` command (`-m`, `-F <file>`, or
//! a heredoc given to either) and denies the call when one breaks the spec.
//! Anything it cannot parse is allowed through: this guards known mistakes,
//! it is not a gate on every possible commit form.

use std::fs::read_to_string;
use std::iter::once;
use std::mem::take;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use crate::branch_upstream::git;
use crate::payload::Payload;
use crate::script::{locate, plain, scripts, Script};
use crate::shell::{Command, Heredoc};

const SUBJECT_MAX: usize = 50;
const BODY_WRAP: usize = 72;
const BULLET_MAX_LINES: usize = 2;
const MAX_SEMICOLONS: usize = 1;

/// Openings that are imperative despite ending in -ed or -ing.
const IMPERATIVE_EXCEPTIONS: &[&str] = &[
    "embed", "exceed", "feed", "proceed", "read", "reseed", "seed", "shed", "shred", "speed",
    "spread", "succeed", "bring", "ping", "ring", "sing", "string", "swing",
];
const THIRD_PERSON: &[&str] = &[
    "adds", "allows", "bumps", "changes", "converts", "deletes", "drops", "ensures", "fixes",
    "improves", "makes", "moves", "prevents", "removes", "renames", "replaces", "returns",
    "updates", "uses",
];

static TRAILER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[A-Za-z][A-Za-z-]*:\s|Co-Authored-By:|Signed-off-by:)").unwrap()
});
/// Session links are private to one conversation and rot immediately.
static SESSION_TRAILER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^\s*Claude-Session\s*:").unwrap());
static SESSION_URL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)claude\.ai/code/session[_/]").unwrap());
static CODE_SPAN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"`[^`]*`").unwrap());
/// Framing that retells the old implementation instead of describing the
/// change. The diff and the history already hold the previous state. Stating
/// what a bug did is still fine in plain terms: "Coupon revenue ignored
/// reversal_type", never "Previously coupon revenue ignored reversal_type".
static NARRATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(previously|formerly|beforehand|historically|used to|prior to this|before this (?:change|commit|patch)|up (?:un)?til now)\b",
    )
    .unwrap()
});

// Spelled as escapes so this file holds no literal dash of its own.
const DASHES: &[(char, &str)] = &[('\u{2014}', "emdash"), ('\u{2013}', "endash")];

pub fn check(payload: &Payload) -> Option<String> {
    if !payload.command.contains("commit") {
        return None;
    }
    let problems: Vec<String> = messages(&payload.command, &payload.cwd)
        .iter()
        .flat_map(|message| validate(message))
        .collect();
    if problems.is_empty() {
        return None;
    }
    Some(format!(
        "Commit message does not match the project format:\n{}",
        problems
            .iter()
            .map(|p| format!("  - {p}"))
            .collect::<Vec<_>>()
            .join("\n")
    ))
}

/// The message of each commit `command` makes, where it can be read.
fn messages(command: &str, cwd: &str) -> Vec<String> {
    let Ok(scripts) = scripts(command, cwd) else {
        return Vec::new();
    };
    scripts
        .iter()
        .flat_map(|script| (0..script.commands.len()).filter_map(move |i| message(script, i)))
        .collect()
}

/// The message command `i` commits with, up to the first part that cannot be
/// read. None when there is nothing to check.
fn message(script: &Script, i: usize) -> Option<String> {
    let commands = &script.commands;
    let words = plain(&commands[i]);
    let git = git(&words, &script.dirs[i]).filter(|g| g.subcommand == "commit")?;

    // One part per `-m` or `-F`, empty when its text is not known.
    let mut parts: Vec<String> = Vec::new();
    let mut args = git.args.iter().copied().take_while(|arg| *arg != "--");
    while let Some(arg) = args.next() {
        let Some((option, attached)) = value_option(arg) else {
            continue;
        };
        let Some(value) = attached.or_else(|| args.next()) else {
            break;
        };
        match option {
            'm' => parts.push(value.to_string()),
            'F' if value == "-" => parts.push(stdin_heredoc(commands, i)),
            'F' => parts.push(message_file(script, i, &locate(value, &git.dir))),
            _ => {}
        }
    }

    // A substitution leaves no text in its word, as in `-m "$(cat <<EOF ...)"`.
    let bodies: Vec<String> = commands
        .iter()
        .filter(|c| c.host == Some(i) && is_cat(c))
        .flat_map(|c| &c.heredocs)
        .map(body)
        .collect();
    if parts.iter().filter(|p| p.is_empty()).count() == bodies.len() {
        let unknown = parts.iter_mut().filter(|p| p.is_empty());
        for (part, body) in unknown.zip(bodies) {
            *part = body;
        }
    }

    let known: Vec<String> = parts.into_iter().take_while(|p| !p.is_empty()).collect();
    (!known.is_empty()).then(|| known.join("\n\n"))
}

/// The `git commit` option in `arg` that takes a value, by its short name,
/// and the value when it is attached, as in `-am`, `-mx` or `--file=x`.
fn value_option(arg: &str) -> Option<(char, Option<&str>)> {
    if let Some(long) = arg.strip_prefix("--") {
        let (name, value) = match long.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (long, None),
        };
        return match name {
            "message" => Some(('m', value)),
            "file" => Some(('F', value)),
            _ => None,
        };
    }
    let cluster = arg.strip_prefix('-')?;
    let at = cluster.find(['m', 'F', 'C', 'c', 't', 'S', 'u'])?;
    let option = cluster[at..].chars().next()?;
    // `-S` and `-u` only take a value attached to them.
    if matches!(option, 'S' | 'u') {
        return None;
    }
    let value = &cluster[at + 1..];
    Some((option, (!value.is_empty()).then_some(value)))
}

/// What `file` holds when command `i` reads it: the heredoc `cat` writes
/// there earlier on the line, or else what is on disk. Empty when another
/// program writes it, or more than one command does, since the text is then
/// not known.
fn message_file(script: &Script, i: usize, file: &Path) -> String {
    let writes = |command: &Command, dir: &Path| {
        let mut words = command.words.iter();
        words.any(|w| w.redirect && !w.input && locate(&w.text, dir) == file)
    };
    let writers: Vec<&Command> = script.commands[..i]
        .iter()
        .zip(&script.dirs)
        .filter(|(command, dir)| writes(command, dir))
        .map(|(command, _)| command)
        .collect();
    match writers[..] {
        [] => read_to_string(file).unwrap_or_default(),
        [writer] if is_cat(writer) => writer.heredocs.first().map(body).unwrap_or_default(),
        _ => String::new(),
    }
}

/// The heredoc command `i` reads, its own or one `cat` pipes into it.
fn stdin_heredoc(commands: &[Command], i: usize) -> String {
    let piped = commands[..i]
        .iter()
        .filter(|c| c.feeds(&commands[i]) && is_cat(c))
        .flat_map(|c| &c.heredocs);
    commands[i]
        .heredocs
        .iter()
        .chain(piped)
        .next()
        .map(body)
        .unwrap_or_default()
}

fn is_cat(command: &Command) -> bool {
    plain(command).first() == Some(&"cat")
}

fn body(heredoc: &Heredoc) -> String {
    heredoc.body.trim_end_matches('\n').to_string()
}

fn validate(message: &str) -> Vec<String> {
    let lines: Vec<&str> = message
        .trim_matches('\n')
        .split('\n')
        .filter(|line| !line.starts_with('#'))
        .collect();
    if lines.is_empty() {
        return Vec::new();
    }

    let mut problems = Vec::new();
    check_session_link(&lines, &mut problems);
    check_subject(lines[0].trim(), &mut problems);

    if lines.len() > 1 && !lines[1].trim().is_empty() {
        problems.push("no blank line between subject and body".to_string());
    }

    // Drop the trailer block so Co-Authored-By and friends are exempt.
    let mut body: Vec<&str> = lines.iter().skip(2).copied().collect();
    while body
        .last()
        .is_some_and(|last| last.trim().is_empty() || TRAILER.is_match(last))
    {
        body.pop();
    }

    let mut blocks: Vec<Vec<&str>> = Vec::new();
    let mut current: Vec<&str> = Vec::new();
    for line in body {
        if !line.trim().is_empty() {
            current.push(line.trim_end());
        } else if !current.is_empty() {
            blocks.push(take(&mut current));
        }
    }
    if !current.is_empty() {
        blocks.push(current);
    }

    if !blocks.is_empty() {
        check_body(&blocks, &mut problems);
    }

    let prose_lines: Vec<&str> = once(lines[0])
        .chain(blocks.iter().flatten().copied())
        .collect();
    check_prose(&prose_lines, &mut problems);

    problems
}

fn check_subject(subject: &str, problems: &mut Vec<String>) {
    let length = subject.chars().count();
    if length > SUBJECT_MAX {
        problems.push(format!(
            "subject is {length} chars, max {SUBJECT_MAX}: {subject:?}"
        ));
    }
    if subject.ends_with('.') {
        problems.push("subject ends with a period".to_string());
    }

    let first_word = subject.split(' ').next().unwrap_or("");
    let first: String = first_word
        .chars()
        .filter(char::is_ascii_alphabetic)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if !first.is_empty() && !IMPERATIVE_EXCEPTIONS.contains(&first.as_str()) {
        let not_imperative = first.ends_with("ed")
            || first.ends_with("ing")
            || THIRD_PERSON.contains(&first.as_str());
        if not_imperative {
            problems.push(format!("subject is not imperative mood: {first_word:?}"));
        }
    }
}

fn check_body(blocks: &[Vec<&str>], problems: &mut Vec<String>) {
    if blocks.len() > 1 {
        problems.push(format!(
            "body has {} paragraphs, max 1 (use '-' bullets for multiple concepts)",
            blocks.len()
        ));
    }

    for block in blocks {
        for line in block {
            let length = line.chars().count();
            if length > BODY_WRAP && line.trim().contains(' ') {
                problems.push(format!(
                    "body line is {length} chars, wrap at {BODY_WRAP}: {line:?}"
                ));
            }
        }

        if !block[0].starts_with("- ") {
            continue;
        }

        let mut length = 0;
        let mut bullet = "";
        for line in block.iter().copied().chain(once("- ")) {
            if line.starts_with("- ") {
                if length > BULLET_MAX_LINES {
                    problems.push(format!(
                        "bullet spans {length} lines, max {BULLET_MAX_LINES}: {bullet:?}"
                    ));
                }
                length = 1;
                bullet = line;
            } else {
                length += 1;
            }
        }
    }
}

/// Flag typography and phrasing tics. Code spans are exempt.
fn check_prose(lines: &[&str], problems: &mut Vec<String>) {
    for (character, name) in DASHES {
        if lines.iter().any(|line| line.contains(*character)) {
            problems.push(format!("contains an {name}, use plain words instead"));
        }
    }

    let prose = lines
        .iter()
        .map(|line| CODE_SPAN.replace_all(line, ""))
        .collect::<Vec<_>>()
        .join(" ");

    if prose.contains(", not ") {
        problems.push("reads as AI phrasing: the \"X, not Y\" construction".to_string());
    }

    let semicolons = prose.matches(';').count();
    if semicolons > MAX_SEMICOLONS {
        problems.push(format!(
            "{semicolons} semicolons, max {MAX_SEMICOLONS}: prefer plain sentences"
        ));
    }

    if let Some(narration) = NARRATION.find(&prose) {
        problems.push(format!(
            "narrates the previous state ({:?}): say what the change does, and leave how \
             things were to the diff",
            narration.as_str().to_lowercase()
        ));
    }
}

/// Deny any Claude-Session trailer or session URL, trailer block included.
fn check_session_link(lines: &[&str], problems: &mut Vec<String>) {
    if lines
        .iter()
        .any(|line| SESSION_TRAILER.is_match(line) || SESSION_URL.is_match(line))
    {
        problems.push(
            "contains a Claude-Session link: session URLs must never appear in a commit message"
                .to_string(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "Retry the upload when the token has expired

The client cached a token past its lifetime, so the first upload after
an idle period always failed. Refresh it once and retry before giving
up.

Co-Authored-By: Someone <s@example.com>";

    #[test]
    fn extracts_heredoc_message_after_a_chained_add() {
        let command =
            format!("git add a.rs && git commit -q -F - <<'EOF'\n{GOOD}\nEOF\ngit log -1");
        assert_eq!(messages(&command, "/w"), [GOOD]);
        let command = format!("cat <<'EOF' | git commit --file=-\n{GOOD}\nEOF");
        assert_eq!(messages(&command, "/w"), [GOOD]);
    }

    #[test]
    fn extracts_inline_messages() {
        assert_eq!(
            messages("git commit -m 'Fix the thing'", "/w"),
            ["Fix the thing"]
        );
        assert_eq!(
            messages("git commit --message=\"Fix it\" -m 'Body here'", "/w"),
            ["Fix it\n\nBody here"]
        );
        assert!(messages("git commit --amend --no-edit", "/w").is_empty());
        assert!(messages("echo 'git commit -m nope'", "/w").is_empty());
        assert!(messages("git status", "/w").is_empty());
    }

    #[test]
    fn extracts_each_commit_and_nothing_else() {
        let command = "git commit -am 'Fix a' && HUSKY=0 git -C /x -c k=v commit -m 'Fix b' \
                       && git tag -a v1 -m 'Release v1.'";
        assert_eq!(messages(command, "/w"), ["Fix a", "Fix b"]);

        let command = "git commit -m 'Fix it' -m \"$(cat <<'EOF'\nWhy.\nEOF\n)\" \
                       && gh pr create --body \"$(cat <<'EOF'\n## Summary\nEOF\n)\"";
        assert_eq!(messages(command, "/w"), ["Fix it\n\nWhy."]);

        let command = "cat > notes.md <<'EOF'\ngit commit -m \"Fixed.\"\nEOF";
        assert!(messages(command, "/w").is_empty());
    }

    #[test]
    fn accepts_a_conforming_message() {
        assert!(validate(GOOD).is_empty());
        assert!(validate("Fix the modal header copy").is_empty());
        assert!(validate("Add retries to the uploader\n\n- Refresh the token once\n- Cap the backoff at ten\n  seconds").is_empty());
    }

    #[test]
    fn flags_subject_problems() {
        let long = "Keep a persistent connection for every background worker";
        assert!(validate(long)[0].contains("chars, max 50"));
        assert!(validate("Fix it.")[0].contains("ends with a period"));
        assert!(validate("Fixed the bug")[0].contains("not imperative"));
        assert!(validate("Fixes the bug")[0].contains("not imperative"));
        assert!(validate("Adding a guard")[0].contains("not imperative"));
        assert!(validate("Embed the widget").is_empty());
        assert!(validate("Bring back the footer").is_empty());
    }

    #[test]
    fn flags_body_problems() {
        assert!(validate("Fix it\nno gap")[0].contains("no blank line"));
        let two_paragraphs = "Fix it\n\nFirst paragraph.\n\nSecond paragraph.";
        assert!(validate(two_paragraphs)[0].contains("2 paragraphs"));
        let wide = format!("Fix it\n\n{} word", "x".repeat(72));
        assert!(validate(&wide)[0].contains("wrap at 72"));
        let long_bullet = "Fix it\n\n- one\n  two\n  three\n- four";
        assert!(validate(long_bullet)[0].contains("bullet spans 3 lines"));
    }

    #[test]
    fn flags_prose_tics_outside_code_spans() {
        assert!(validate("Fix it\n\nA \u{2014} B")
            .iter()
            .any(|p| p.contains("emdash")));
        assert!(validate("Fix it\n\nUse X, not Y")
            .iter()
            .any(|p| p.contains("X, not Y")));
        assert!(validate("Fix it\n\nUse `X, not Y`").is_empty());
        assert!(validate("Fix it\n\nA; B; C")
            .iter()
            .any(|p| p.contains("2 semicolons")));
    }

    #[test]
    fn flags_narration_of_the_previous_state() {
        assert!(validate("Fix it\n\nPreviously the cache never expired.")
            .iter()
            .any(|p| p.contains("\"previously\"")));
        assert!(validate("Fix it\n\nThe loop used to spin forever.")
            .iter()
            .any(|p| p.contains("narrates")));
        assert!(validate("Fix it\n\nCoupon revenue ignored reversal_type.").is_empty());
        assert!(validate("Fix it\n\nRename `used to` in the parser.").is_empty());
        assert!(validate("Reject booking dates in the past").is_empty());
    }

    #[test]
    fn flags_session_links_even_in_trailers() {
        let with_trailer = format!("{GOOD}\nClaude-Session: abc");
        assert!(validate(&with_trailer)
            .iter()
            .any(|p| p.contains("Claude-Session")));
        let with_url = "Fix it\n\nSee https://claude.ai/code/session_123";
        assert!(validate(with_url)
            .iter()
            .any(|p| p.contains("Claude-Session")));
    }
}
