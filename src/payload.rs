//! The hook payload, reduced to the fields the guards read.

use std::iter::once;

use serde_json::{from_str, Value};

#[derive(Default)]
pub struct Payload {
    pub hook_event_name: String,
    /// On Stop, whether a Stop hook has already held this turn open.
    pub stop_hook_active: bool,
    /// On Stop, whether subagents or teammates are still working in the
    /// background.
    pub agents_running: bool,
    pub session_id: String,
    pub tool_name: String,
    pub command: String,
    pub file_path: String,
    /// Text an edit would introduce: Write content, Edit new_string, every
    /// MultiEdit new_string.
    pub new_text: String,
    /// Text an edit would replace: Edit old_string, every MultiEdit
    /// old_string. Empty for a Write.
    pub old_text: String,
    pub cwd: String,
    /// Where the session keeps temporary files. Empty when it has no such
    /// directory, and before Claude Code 2.1.257.
    pub scratchpad_dir: String,
    /// The session's JSONL transcript.
    pub transcript_path: String,
    /// SQL handed to the Boost `database-query` MCP tool.
    pub query: String,
}

impl Payload {
    pub fn parse(raw: &str) -> Option<Payload> {
        let value: Value = from_str(raw).ok()?;
        let input = value.get("tool_input").unwrap_or(&Value::Null);

        // An Edit is one replacement, and a MultiEdit lists several in `edits`.
        let edits = input.get("edits").and_then(Value::as_array);
        let replacements: Vec<&Value> = once(input).chain(edits.into_iter().flatten()).collect();
        let each = |key: &str| -> String {
            replacements
                .iter()
                .filter_map(|edit| edit.get(key)?.as_str())
                .collect::<Vec<_>>()
                .join("\n")
        };

        // Lists only what is still in flight.
        let background = value.get("background_tasks").and_then(Value::as_array);
        let agents_running = background.into_iter().flatten().any(|task| {
            matches!(
                text(task, "type").as_str(),
                "subagent" | "teammate" | "workflow"
            )
        });

        Some(Payload {
            hook_event_name: text(&value, "hook_event_name"),
            stop_hook_active: value
                .get("stop_hook_active")
                .and_then(Value::as_bool)
                .unwrap_or_default(),
            agents_running,
            session_id: text(&value, "session_id"),
            tool_name: text(&value, "tool_name"),
            command: text(input, "command"),
            file_path: text(input, "file_path"),
            // Only a Write has content, and it has no new_string.
            new_text: text(input, "content") + &each("new_string"),
            old_text: each("old_string"),
            cwd: text(&value, "cwd"),
            scratchpad_dir: text(&value, "scratchpad_dir"),
            transcript_path: text(&value, "transcript_path"),
            query: text(input, "query"),
        })
    }
}

/// The string at `key`, empty when there is none.
fn text(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}
