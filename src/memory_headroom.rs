//! Deny new shell work while the machine is short of memory.
//!
//! A rehearsal's parallel PHP workers, on top of a database and 18 GiB of
//! build output in RAM-backed /tmp, took a machine with no swap to the edge
//! and the kernel killed the user's browser in a meeting. Caps on the work
//! itself (cgroups, `memory_limit`) are the real limit, but they only cover
//! what someone remembered to wrap. This guard covers every session and
//! subagent: past `MAX_USED_PERCENT` it refuses any command except the ones
//! that inspect memory or free it, and names what holds the memory.
//!
//! The common path reads /proc/meminfo once. The process scan runs only when
//! the guard denies.

use std::fs;

use crate::meminfo::{gib, MemInfo, GIB};
use crate::payload::Payload;

pub const MAX_USED_PERCENT: f64 = 80.0;

/// Programs that inspect memory, stop processes or delete files, plus the
/// filters they are piped through. None of them starts heavy work.
const ALLOWED: &[&str] = &[
    "awk",
    "cat",
    "cd",
    "cut",
    "df",
    "du",
    "echo",
    "free",
    "head",
    "kill",
    "killall",
    "ls",
    "pgrep",
    "pkill",
    "ps",
    "pwd",
    "rg",
    "rm",
    "rmdir",
    "sed",
    "sort",
    "systemctl",
    "top",
    "true",
    "uptime",
    "vmstat",
    "wc",
];

const TOP_PROCESSES: usize = 6;

/// x86_64 and aarch64 Linux both default to 4 KiB pages; /proc/<pid>/statm
/// counts in pages.
const PAGE_BYTES: u64 = 4096;

pub fn check(payload: &Payload) -> Option<String> {
    check_with(payload, &MemInfo::read()?)
}

fn check_with(payload: &Payload, info: &MemInfo) -> Option<String> {
    let used = info.used_percent();
    if used < MAX_USED_PERCENT || only_allowed(&payload.command) {
        return None;
    }
    let mut reason = format!(
        "DENIED: memory is {used:.0}% used ({} of {} available), past the \
         {MAX_USED_PERCENT:.0}% headroom limit. The machine has no room for new work, and \
         running out kills the user's browser.\n",
        gib(info.available),
        gib(info.total),
    );
    if info.shmem >= GIB {
        reason.push_str(&format!(
            "\nRAM-backed tmpfs and shared memory hold {}. Session scratchpads under /tmp \
             count here.\n",
            gib(info.shmem)
        ));
    }
    let top = top_processes();
    if !top.is_empty() {
        reason.push_str("\nLargest processes:\n");
        reason.push_str(&top.join("\n"));
        reason.push('\n');
    }
    reason.push_str(&format!(
        "\nFree memory first: stop work you started, or delete bulk files from /tmp. These \
         still run: {}. If the memory is not yours to free, stop and tell the user.",
        ALLOWED.join(", ")
    ));
    Some(reason)
}

/// Whether every simple command in `command` starts with an allowed program.
/// Command substitution could run anything, so it never counts as allowed.
fn only_allowed(command: &str) -> bool {
    if ["$(", "`", "<(", ">("].iter().any(|s| command.contains(s)) {
        return false;
    }
    command
        .split([';', '&', '|', '\n'])
        .filter_map(program)
        .all(|name| ALLOWED.contains(&name))
}

/// The program a simple command runs: its first word after any `VAR=value`
/// assignments and grouping, without a directory. None for an empty segment.
fn program(segment: &str) -> Option<&str> {
    let words = segment.split_whitespace();
    let mut words = words.map(|w| w.trim_start_matches(['(', '{', '!']));
    let first = words.find(|w| !w.is_empty() && !is_assignment(w))?;
    Some(first.rsplit('/').next().unwrap_or(first))
}

fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// The largest processes by resident memory, one formatted line each.
fn top_processes() -> Vec<String> {
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut procs: Vec<(u64, u32)> = entries
        .flatten()
        .filter_map(|entry| {
            let pid: u32 = entry.file_name().to_str()?.parse().ok()?;
            let statm = fs::read_to_string(format!("/proc/{pid}/statm")).ok()?;
            let pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
            Some((pages * PAGE_BYTES, pid))
        })
        .collect();
    procs.sort_unstable_by(|a, b| b.cmp(a));
    procs
        .iter()
        .take(TOP_PROCESSES)
        .map(|(bytes, pid)| {
            let comm = fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
            format!("  {:>9}  pid {pid}  {}", gib(*bytes), comm.trim_end())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(command: &str) -> Payload {
        Payload {
            tool_name: "Bash".to_string(),
            command: command.to_string(),
            ..Payload::default()
        }
    }

    fn info(used_percent: u64) -> MemInfo {
        MemInfo {
            total: 100 * GIB,
            available: (100 - used_percent) * GIB,
            shmem: 19 * GIB,
        }
    }

    #[test]
    fn allows_everything_under_the_limit() {
        assert!(check_with(&payload("php capture.php"), &info(79)).is_none());
        assert!(check_with(&payload("cargo build --release"), &info(50)).is_none());
    }

    #[test]
    fn denies_new_work_past_the_limit() {
        let reason = check_with(&payload("php capture.php"), &info(85)).unwrap();
        assert!(reason.contains("85% used"));
        assert!(reason.contains("19.0 GiB"));
        assert!(check_with(&payload("cargo build --release"), &info(80)).is_some());
        assert!(check_with(&payload("cd x && php artisan test"), &info(90)).is_some());
    }

    #[test]
    fn lets_inspection_and_cleanup_through() {
        for command in [
            "free -m",
            "ps -eo pid,rss,args --sort=-rss | head -15",
            "pgrep -f capture.php | sort",
            "kill 1234",
            "systemctl --user stop rehearsal.slice",
            "rm -rf /tmp/claude-1000/x/scratchpad && du -sh /tmp/claude-1000; df -h /tmp",
            "LC_ALL=C /usr/bin/free -h",
        ] {
            assert!(
                check_with(&payload(command), &info(95)).is_none(),
                "{command}"
            );
        }
    }

    #[test]
    fn command_substitution_is_never_allowed() {
        for command in ["echo $(php capture.php)", "echo `make`", "cat <(cargo run)"] {
            assert!(
                check_with(&payload(command), &info(95)).is_some(),
                "{command}"
            );
        }
    }

    #[test]
    fn an_allowed_program_cannot_launder_a_heavy_one() {
        assert!(check_with(&payload("free -m; php capture.php"), &info(95)).is_some());
        assert!(check_with(&payload("ls | xargs -P8 php"), &info(95)).is_some());
        assert!(check_with(&payload("FOO=1 node build.js"), &info(95)).is_some());
    }
}
