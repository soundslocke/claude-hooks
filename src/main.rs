//! Claude Code hooks. Reads the payload on stdin. On PreToolUse it runs the
//! guards that apply to the tool and prints a deny decision when one objects,
//! or else an ask decision when a confirm guard wants the user's consent.
//! On SessionStart it caps the CPU time of what the session's commands start.
//! On Stop it has Claude deal with processes the session lost track of, then
//! tells the user about shells it has left running and a scratchpad holding
//! gigabytes of RAM-backed /tmp.

mod branch_upstream;
mod bulk_output;
mod command_rules;
mod commit_msg;
mod cpu_limit;
mod detached;
mod emdash;
mod meminfo;
mod memory_headroom;
mod memory_write;
mod payload;
mod query_budget;
mod remote_access;
mod scratch_usage;
mod script;
mod search_budget;
mod shell;
mod stale_shells;
mod stale_vendor;
mod trusted_hosts;
mod vendor_patches;
mod waiter_loop;

use std::env::args;
use std::io::{stdin, Read};

use serde_json::json;

use branch_upstream::check as branch_upstream_check;
use bulk_output::check as bulk_output_check;
use command_rules::check as command_rules_check;
use commit_msg::check as commit_msg_check;
use cpu_limit::install as install_cpu_limit;
use detached::report as detached_report;
use emdash::check as emdash_check;
use memory_headroom::check as memory_headroom_check;
use memory_write::{check as memory_write_check, check_bash as memory_write_check_bash};
use payload::Payload;
use query_budget::{check as query_budget_check, check_mcp_query};
use remote_access::check as remote_access_check;
use scratch_usage::report as scratch_usage_report;
use search_budget::check as search_budget_check;
use stale_shells::report as stale_shells_report;
use stale_vendor::check as stale_vendor_check;
use waiter_loop::check as waiter_loop_check;

type Guard = fn(&Payload) -> Option<String>;
/// Guards, each with the name that selects it.
type NamedGuardList = &'static [(&'static str, Guard)];

const BASH_GUARDS: NamedGuardList = &[
    ("commit-msg", commit_msg_check),
    ("branch-upstream", branch_upstream_check),
    ("waiter-loop", waiter_loop_check),
    ("query-budget", query_budget_check),
    ("search-budget", search_budget_check),
    ("stale-vendor", stale_vendor_check),
    ("bulk-output", bulk_output_check),
    ("memory-headroom", memory_headroom_check),
    ("memory-write", memory_write_check_bash),
    ("command-rules", command_rules_check),
];
/// Guards that ask the user to confirm instead of denying outright.
const BASH_CONFIRM_GUARDS: NamedGuardList = &[("remote-access", remote_access_check)];
const EDIT_GUARDS: NamedGuardList = &[
    ("emdash", emdash_check),
    ("memory-write", memory_write_check),
];
const MCP_QUERY_GUARDS: NamedGuardList = &[("query-budget", check_mcp_query)];

/// For a denial whose fix is plain from its text. Without it Claude ends the
/// batch to tell the user about the denial before it tries again.
const RETRY: &str = "Make the fix below and rerun now. Go straight to the corrected tool call, and
write nothing about the denial before or after it.";

fn main() {
    let mut raw = String::new();
    if stdin().read_to_string(&mut raw).is_err() {
        return;
    }
    let Some(payload) = Payload::parse(&raw) else {
        return;
    };

    if payload.hook_event_name == "SessionStart" {
        if let Some(context) = install_cpu_limit() {
            let out = json!({
                "hookSpecificOutput": {
                    "hookEventName": "SessionStart",
                    "additionalContext": context,
                }
            });
            println!("{out}");
        }
        return;
    }

    if payload.hook_event_name == "Stop" {
        // Blocking hands the reason to Claude. The turn ends with another Stop,
        // and the reports for the user wait for that one.
        if let Some(reason) = detached_report(&payload) {
            println!("{}", json!({ "decision": "block", "reason": reason }));
            return;
        }
        let reports: Vec<String> = [stale_shells_report(), scratch_usage_report(&payload)]
            .into_iter()
            .flatten()
            .collect();
        // Plain text printed on Stop reaches nobody. `systemMessage` is shown
        // to the user and lets the turn end.
        if !reports.is_empty() {
            println!("{}", json!({ "systemMessage": reports.join("\n\n") }));
        }
        return;
    }

    let (guards, confirm_guards): (NamedGuardList, NamedGuardList) =
        match payload.tool_name.as_str() {
            "Bash" | "Monitor" => (BASH_GUARDS, BASH_CONFIRM_GUARDS),
            "Write" | "Edit" | "MultiEdit" => (EDIT_GUARDS, &[]),
            "mcp__laravel-boost__database-query" => (MCP_QUERY_GUARDS, &[]),
            _ => return,
        };
    let only = args().nth(1);
    let run = |guards: NamedGuardList| -> Vec<String> {
        guards
            .iter()
            .filter(|(name, _)| only.as_deref().is_none_or(|o| o == *name))
            .filter_map(|(_, guard)| guard(&payload))
            .collect()
    };

    // A deny outranks a confirmation: there is no point asking about a
    // command that would be refused anyway.
    let mut decision = "deny";
    let mut reasons = run(guards);
    if reasons.is_empty() {
        decision = "ask";
        reasons = run(confirm_guards);
    }
    if reasons.is_empty() {
        return;
    }

    let out = json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": reasons.join("\n\n"),
        }
    });
    println!("{out}");
}
