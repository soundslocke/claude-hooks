//! Deny writes to Claude Code's auto memory unless the user's latest message
//! asks for one.
//!
//! The user's rule: no memory without being asked. Prose instructions against
//! it kept losing to the harness's own prompt to save feedback, so Claude
//! filed one-off review decisions as standing memories. This guard reads the
//! session transcript and allows a write under `~/.claude/projects/*/memory/`
//! only when the most recent message the user typed mentions remembering or
//! memory. A denied write is dropped quietly: Claude neither asks to save it
//! nor reports more than "No memory saved." in its reply.
//!
//! Write, Edit and MultiEdit are checked by path. A Bash or Monitor command
//! counts when it redirects output to a memory path, or hands one to a program
//! that can write: `tee`, an in-place edit, a file move or removal, or an
//! interpreter. A variable given a memory path on the line counts as one, and
//! so does a relative path after a `cd` into memory. Reading memory stays
//! allowed, whatever else the line writes. A line the lexer cannot follow
//! counts when anything on it could write.

use std::fs::read_to_string;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{from_str, Value};

use crate::payload::Payload;
use crate::script::{expands, launch, locate, plain, scripts, Script};
use crate::shell::{basename, is_assignment, unversioned};

/// Programs that write to the paths they are given.
const WRITERS: &[&str] = &[
    "tee", "rm", "mv", "cp", "touch", "truncate", "ln", "install", "dd",
];
/// Programs whose arguments and heredocs are code that could write.
const INTERPRETERS: &[&str] = &["python", "perl", "ruby", "node", "php"];
/// `xargs` options that take the next word as their value.
const XARGS_VALUES: &[&str] = &["-I", "-n", "-P", "-L", "-d", "-s", "-a", "-E"];
/// `find` and `fd` options that run the words after them on each path.
const EXEC_OPTIONS: &[&str] = &["-exec", "-execdir", "-x", "-X", "--exec", "--exec-batch"];

static MEMORY_PATH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\.claude/projects/[^/\s'\x22]+/memory(?:[^\w.-]|$)").unwrap());

/// Anything that could write, for a line that does not parse.
static WRITE_HINT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?x)
        > | \btee\b | \bsed\s+(?:-[a-zA-Z]*\s+)*-[a-zA-Z]*i | \bperl\s+-[a-zA-Z]*i
        | \b(?:rm|mv|cp|touch|truncate|ln|install|dd|python3?|perl|ruby|node|php)\b",
    )
    .unwrap()
});

/// Redirects that write nowhere, so `ls memory 2>/dev/null` is not a write.
static HARMLESS_REDIRECT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\d*>\s*/dev/null|\d*>&\d").unwrap());

static ASKS_TO_REMEMBER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:remember|memor(?:y|ies|ize|ise|ized|ised))\b").unwrap());

/// A remember-me login is code vocabulary, not a request to save anything.
static REMEMBER_ME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bremember[- ]me\b").unwrap());

static SYSTEM_REMINDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)<system-reminder>.*?</system-reminder>").unwrap());

pub fn check(payload: &Payload) -> Option<String> {
    if !MEMORY_PATH.is_match(&payload.file_path) {
        return None;
    }
    refuse_unless_asked(payload)
}

pub fn check_bash(payload: &Payload) -> Option<String> {
    // The two parts of a memory path may stand apart, as after a `cd`.
    let named = [".claude/projects/", "memory"]
        .iter()
        .all(|part| payload.command.contains(part));
    if !named || !writes_memory(&payload.command, &payload.cwd) {
        return None;
    }
    refuse_unless_asked(payload)
}

/// Whether a line that could name a memory directory writes to one.
fn writes_memory(line: &str, cwd: &str) -> bool {
    let Ok(found) = scripts(line, cwd) else {
        return MEMORY_PATH.is_match(line)
            && WRITE_HINT.is_match(&HARMLESS_REDIRECT.replace_all(line, ""));
    };
    let mut vars: Vec<String> = Vec::new();
    for script in &found {
        for i in 0..script.commands.len() {
            let given = memory_vars(script, i, &vars);
            vars.extend(given);
            if writes(script, i, &vars) {
                return true;
            }
        }
    }
    false
}

/// The variables command `i` gives a memory path: by assignment, as a loop's
/// variable, or by `read`. `vars` holds those given one before it.
fn memory_vars(script: &Script, i: usize, vars: &[String]) -> Vec<String> {
    let words = plain(&script.commands[i]);
    let named = |word: &str| names_memory(word, &script.dirs[i], vars);
    let from_output = substituted(script, i, vars);
    let mut given: Vec<String> = words
        .iter()
        .filter(|w| is_assignment(w))
        .filter_map(|w| w.split_once('='))
        .filter(|(_, value)| from_output || named(value))
        .map(|(name, _)| name.to_string())
        .collect();
    let Some(run) = launch(&words) else {
        return given;
    };
    if run.name == "for" {
        // Its arguments are the variable, `in`, then the list.
        if from_output || run.args.iter().skip(2).any(|v| named(v)) {
            given.extend(run.args.first().map(|v| v.to_string()));
        }
    } else if run.name == "read" && piped(script, i, vars) {
        given.extend(run.args.iter().map(|v| v.to_string()));
    }
    given
}

/// Whether command `i` writes to a memory path, by a redirect or by the
/// program it runs.
fn writes(script: &Script, i: usize, vars: &[String]) -> bool {
    let command = &script.commands[i];
    let named = |text: &str| names_memory(text, &script.dirs[i], vars);
    if command
        .words
        .iter()
        .any(|w| w.redirect && !w.input && named(&w.text))
    {
        return true;
    }
    let words = plain(command);
    launch(&words).is_some_and(|run| {
        can_write(run.name, run.args)
            && (holds_path(script, i, vars)
                || (run.name == "xargs" && piped(script, i, vars))
                || (is_interpreter(run.name) && command.heredocs.iter().any(|h| named(&h.body))))
    })
}

/// Whether command `i` is given a memory path, in its arguments or by a
/// command substituted into them.
fn holds_path(script: &Script, i: usize, vars: &[String]) -> bool {
    let words = plain(&script.commands[i]);
    let named = |word: &str| names_memory(word, &script.dirs[i], vars);
    launch(&words).is_some_and(|run| run.args.iter().any(|a| named(a)))
        || substituted(script, i, vars)
}

/// Whether a command substituted into command `i` is given a memory path.
fn substituted(script: &Script, i: usize, vars: &[String]) -> bool {
    (0..script.commands.len())
        .any(|j| script.commands[j].host == Some(i) && holds_path(script, j, vars))
}

/// Whether a command that could feed command `i` its stdin is given a memory
/// path.
fn piped(script: &Script, i: usize, vars: &[String]) -> bool {
    let command = &script.commands[i];
    (0..script.commands.len())
        .any(|j| (command.fed || script.commands[j].feeds(command)) && holds_path(script, j, vars))
}

/// Whether running `name` with `args` can write to the paths it is given.
fn can_write(name: &str, args: &[&str]) -> bool {
    // Where the program that `xargs`, `find` or `fd` runs on each path stands.
    let at = match name {
        "xargs" => (0..args.len()).find(|&i| {
            !args[i].starts_with('-') && (i == 0 || !XARGS_VALUES.contains(&args[i - 1]))
        }),
        "find" | "fd" => args
            .iter()
            .position(|a| EXEC_OPTIONS.contains(a))
            .map(|i| i + 1),
        "sed" => return args.iter().any(|a| edits_in_place(a)),
        _ => return WRITERS.contains(&name) || is_interpreter(name),
    };
    at.and_then(|at| args.get(at..)?.split_first())
        .is_some_and(|(program, rest)| can_write(basename(program), rest))
}

/// Whether `name` is an interpreter, with or without a version as in
/// `python3`.
fn is_interpreter(name: &str) -> bool {
    INTERPRETERS.contains(&unversioned(name))
}

/// Whether a `sed` argument edits files in place: `-i`, `-i.bak`, a cluster
/// such as `-Ei`, or `--in-place`.
fn edits_in_place(arg: &str) -> bool {
    arg.starts_with("--in-place")
        || arg.strip_prefix('-').is_some_and(|flags| {
            flags
                .chars()
                .take_while(char::is_ascii_alphabetic)
                .any(|c| c == 'i')
        })
}

/// Whether `text` holds a memory path or a variable given one, or is a path
/// that leads into memory from `dir`.
fn names_memory(text: &str, dir: &Path, vars: &[String]) -> bool {
    let holds = |text: &str| MEMORY_PATH.is_match(text) || vars.iter().any(|v| expands(text, v));
    // An option, a descriptor as in `2>&1`, and an empty word are no paths.
    let path = !text.starts_with('-') && !text.chars().all(|c| c.is_ascii_digit());
    // Outside memory, a bare `memory` is more likely a search pattern.
    let path = path && (text.contains('/') || holds(&dir.to_string_lossy()));
    holds(text) || (path && holds(&locate(text, dir).to_string_lossy()))
}

fn refuse_unless_asked(payload: &Payload) -> Option<String> {
    let transcript = read_to_string(&payload.transcript_path).unwrap_or_default();
    if latest_human_text(&transcript).is_some_and(|text| asks_to_remember(&text)) {
        return None;
    }
    Some(
        "Memory writes need the user's request, and their latest message does not ask you to \
         remember anything. Drop the memory and carry on. Do not ask the user whether to save \
         it. In your reply, say nothing about it, or at most \"No memory saved.\""
            .to_string(),
    )
}

/// The text of the last message the user typed, whether it started a turn or
/// arrived mid-turn. Tool results, subagent hand-backs, task notifications,
/// compaction summaries and injected context are skipped.
fn latest_human_text(transcript: &str) -> Option<String> {
    transcript.lines().rev().find_map(|line| {
        if !line.contains("\"user\"") && !line.contains("queued_command") {
            return None;
        }
        let row: Value = from_str(line).ok()?;
        let flagged = |key: &str| row.get(key) == Some(&Value::Bool(true));
        match row.get("type")?.as_str()? {
            "user"
                if is_human(row.get("origin"))
                    && !flagged("isMeta")
                    && !flagged("isCompactSummary") =>
            {
                message_text(row.get("message")?.get("content")?)
            }
            "attachment" => {
                let attachment = row.get("attachment")?;
                if attachment.get("type")?.as_str()? != "queued_command"
                    || !is_human(attachment.get("origin"))
                {
                    return None;
                }
                Some(attachment.get("prompt")?.as_str()?.to_string())
            }
            _ => None,
        }
    })
}

/// Rows without an origin predate the field and were typed by the user.
fn is_human(origin: Option<&Value>) -> bool {
    origin.is_none_or(|origin| origin.get("kind").and_then(Value::as_str) == Some("human"))
}

fn message_text(content: &Value) -> Option<String> {
    if let Some(text) = content.as_str() {
        return Some(text.to_string());
    }
    let blocks = content.as_array()?;
    if blocks
        .iter()
        .any(|block| block.get("type").and_then(Value::as_str) == Some("tool_result"))
    {
        return None;
    }
    let text: Vec<&str> = blocks
        .iter()
        .filter(|block| block.get("type").and_then(Value::as_str) == Some("text"))
        .filter_map(|block| block.get("text").and_then(Value::as_str))
        .collect();
    (!text.is_empty()).then(|| text.join("\n"))
}

fn asks_to_remember(text: &str) -> bool {
    let text = SYSTEM_REMINDER.replace_all(text, "");
    let text = REMEMBER_ME.replace_all(&text, "");
    ASKS_TO_REMEMBER.is_match(&text)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const MEMORY_FILE: &str = "/home/u/.claude/projects/-home-u-code-app/memory/feedback_x.md";

    fn human(text: &str) -> String {
        json!({"type": "user", "origin": {"kind": "human"}, "message": {"role": "user", "content": text}}).to_string()
    }

    fn queued(text: &str) -> String {
        json!({"type": "attachment", "attachment": {"type": "queued_command", "prompt": text, "origin": {"kind": "human"}}}).to_string()
    }

    fn tool_result() -> String {
        json!({"type": "user", "message": {"role": "user", "content": [{"type": "tool_result", "content": "remember this"}]}}).to_string()
    }

    fn peer(text: &str) -> String {
        json!({"type": "user", "origin": {"kind": "peer"}, "message": {"role": "user", "content": text}}).to_string()
    }

    fn summary(text: &str) -> String {
        json!({"type": "user", "isCompactSummary": true, "message": {"role": "user", "content": text}}).to_string()
    }

    #[test]
    fn matches_memory_paths_only() {
        assert!(MEMORY_PATH.is_match(MEMORY_FILE));
        assert!(MEMORY_PATH.is_match("/home/u/.claude/projects/-home-u-code-app/memory/MEMORY.md"));
        assert!(MEMORY_PATH.is_match("~/.claude/projects/x/memory"));
        assert!(!MEMORY_PATH.is_match("/home/u/.claude/CLAUDE.md"));
        assert!(!MEMORY_PATH.is_match("/home/u/code/app/src/memory/cache.rs"));
    }

    #[test]
    fn reads_the_latest_typed_message() {
        let transcript = [
            human("please remember this"),
            tool_result(),
            human("now fix the bug"),
            peer("I remember"),
            summary("The memory guard was reviewed"),
        ]
        .join("\n");
        assert_eq!(
            latest_human_text(&transcript).as_deref(),
            Some("now fix the bug")
        );
    }

    #[test]
    fn reads_a_message_sent_mid_turn() {
        let transcript = [
            human("fix the bug"),
            tool_result(),
            queued("and remember to use rg"),
        ]
        .join("\n");
        assert_eq!(
            latest_human_text(&transcript).as_deref(),
            Some("and remember to use rg")
        );
    }

    #[test]
    fn tells_a_request_from_code_vocabulary() {
        assert!(asks_to_remember("Remember that the API is frozen"));
        assert!(asks_to_remember("delete that memory"));
        assert!(asks_to_remember("save it to your memories"));
        assert!(!asks_to_remember("fix the remember-me cookie"));
        assert!(!asks_to_remember("the remember_token column"));
        assert!(!asks_to_remember(
            "<system-reminder>your memory index</system-reminder>fix it"
        ));
    }

    #[test]
    fn spots_bash_writes_to_memory() {
        let dir = "/home/u/.claude/projects/-home-u-code-php-app/memory";
        for line in [
            format!("echo '- x' >> {MEMORY_FILE}"),
            format!("sed -i '/x/d' {MEMORY_FILE}"),
            format!("rm {MEMORY_FILE}"),
            format!("python3 - <<'EOF'\nopen('{MEMORY_FILE}','w')\nEOF"),
            format!("M={dir}; echo x > \"$M/a.md\""),
            format!("for f in {dir}/*.md; do sed -i 's/a/b/' \"$f\"; done"),
            format!("cd {dir} && echo x > a.md"),
            format!("rg -l x {dir} | xargs sed -i 's/a/b/'"),
            format!("rg -l x {dir} | while read -r f; do rm \"$f\"; done"),
            format!("find {dir} -name '*.md' -exec rm {{}} \\;"),
        ] {
            assert!(writes_memory(&line, "/w"), "{line}");
        }
        for line in [
            format!("cat {MEMORY_FILE}"),
            format!("ls {MEMORY_FILE} 2>/dev/null"),
            format!("rg -n php {dir}"),
            format!("cat {dir}/MEMORY.md; php artisan about"),
            format!("echo plan > /tmp/plan.md; rg -l x {dir}"),
            format!("S=/tmp/s; cat > $S/plan.md <<'E'\nplan\nE\nrg -l x {dir}"),
            format!("cd {dir} && rg -n x . 2>&1 | head"),
            // A brief for a subagent that names the memory index.
            format!(
                "cat > b.md <<'E'\nES modules\nthe repo's {dir}/MEMORY.md\nE\nsed -i 's/a/b/' b.md"
            ),
            "echo hi > /tmp/x".to_string(),
        ] {
            assert!(!writes_memory(&line, "/w"), "{line}");
        }
    }

    #[test]
    fn denies_without_a_transcript() {
        let payload = Payload {
            tool_name: "Write".to_string(),
            file_path: MEMORY_FILE.to_string(),
            ..Payload::default()
        };
        assert!(check(&payload).is_some());
    }
}
