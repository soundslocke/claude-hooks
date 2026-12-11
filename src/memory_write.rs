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
//! counts when it names a memory directory and carries something that can
//! write: a redirect, `tee`, an in-place edit, a file move or removal, or an
//! interpreter. Reading memory with `cat` or `rg` stays allowed.

use std::fs;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use crate::payload::Payload;

static MEMORY_PATH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\.claude/projects/[^/\s'\x22]+/memory(?:/|\b)").unwrap());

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
    if !MEMORY_PATH.is_match(&payload.command) {
        return None;
    }
    let command = HARMLESS_REDIRECT.replace_all(&payload.command, "");
    if !WRITE_HINT.is_match(&command) {
        return None;
    }
    refuse_unless_asked(payload)
}

fn refuse_unless_asked(payload: &Payload) -> Option<String> {
    let transcript = fs::read_to_string(&payload.transcript_path).unwrap_or_default();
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
/// arrived mid-turn. Tool results, subagent hand-backs, task notifications and
/// injected context are skipped.
fn latest_human_text(transcript: &str) -> Option<String> {
    transcript.lines().rev().find_map(|line| {
        if !line.contains("\"user\"") && !line.contains("queued_command") {
            return None;
        }
        let row: Value = serde_json::from_str(line).ok()?;
        match row.get("type")?.as_str()? {
            "user"
                if is_human(row.get("origin")) && row.get("isMeta") != Some(&Value::Bool(true)) =>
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
    use super::*;

    const MEMORY_FILE: &str = "/home/u/.claude/projects/-home-u-code-app/memory/feedback_x.md";

    fn human(text: &str) -> String {
        serde_json::json!({"type": "user", "origin": {"kind": "human"}, "message": {"role": "user", "content": text}}).to_string()
    }

    fn queued(text: &str) -> String {
        serde_json::json!({"type": "attachment", "attachment": {"type": "queued_command", "prompt": text, "origin": {"kind": "human"}}}).to_string()
    }

    fn tool_result() -> String {
        serde_json::json!({"type": "user", "message": {"role": "user", "content": [{"type": "tool_result", "content": "remember this"}]}}).to_string()
    }

    fn peer(text: &str) -> String {
        serde_json::json!({"type": "user", "origin": {"kind": "peer"}, "message": {"role": "user", "content": text}}).to_string()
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
        let writes = |command: &str| {
            let command = HARMLESS_REDIRECT.replace_all(command, "");
            MEMORY_PATH.is_match(&command) && WRITE_HINT.is_match(&command)
        };
        assert!(writes(&format!("echo '- x' >> {MEMORY_FILE}")));
        assert!(writes(&format!("sed -i '/x/d' {MEMORY_FILE}")));
        assert!(writes(&format!("rm {MEMORY_FILE}")));
        assert!(writes(&format!(
            "python3 - <<'EOF'\nopen('{MEMORY_FILE}','w')\nEOF"
        )));
        assert!(!writes(&format!("cat {MEMORY_FILE}")));
        assert!(!writes(&format!("ls {MEMORY_FILE} 2>/dev/null")));
        assert!(!writes("echo hi > /tmp/x"));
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
