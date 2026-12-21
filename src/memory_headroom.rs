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

use std::fs::{read_dir, read_to_string};

use crate::meminfo::{gib, MemInfo, GIB};
use crate::payload::Payload;
use crate::script::{launch, plain};
use crate::shell::{lex, Command};

pub const MAX_USED_PERCENT: f64 = 80.0;

/// Programs that inspect memory, stop processes or delete files, plus `sleep`
/// and the filters they are piped through. None of them starts heavy work.
const ALLOWED: &[&str] = &[
    "awk",
    "cat",
    "cd",
    "cut",
    "df",
    "du",
    "echo",
    "free",
    "grep",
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
    "sleep",
    "sort",
    "systemctl",
    "tail",
    "top",
    "true",
    "uptime",
    "vmstat",
    "wc",
];

/// What the lexer gives as the program of a loop header or a test, neither of
/// which starts one.
const SYNTAX: &[&str] = &["for", "test", "[", "[["];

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

/// Whether every command on the line, those in substitutions included, runs an
/// allowed program. A line that does not parse is not allowed.
fn only_allowed(line: &str) -> bool {
    lex(line).is_ok_and(|commands| commands.iter().all(is_allowed))
}

fn is_allowed(command: &Command) -> bool {
    let words = plain(command);
    // Nothing to launch means only assignments or a redirect.
    launch(&words).is_none_or(|run| SYNTAX.contains(&run.name) || ALLOWED.contains(&run.name))
}

/// The largest processes by resident memory, one formatted line each.
fn top_processes() -> Vec<String> {
    let Ok(entries) = read_dir("/proc") else {
        return Vec::new();
    };
    let mut procs: Vec<(u64, u32)> = entries
        .flatten()
        .filter_map(|entry| {
            let pid: u32 = entry.file_name().to_str()?.parse().ok()?;
            let statm = read_to_string(format!("/proc/{pid}/statm")).ok()?;
            let pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
            Some((pages * PAGE_BYTES, pid))
        })
        .collect();
    procs.sort_unstable_by(|a, b| b.cmp(a));
    procs
        .iter()
        .take(TOP_PROCESSES)
        .map(|(bytes, pid)| {
            let comm = read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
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
        assert!(check_with(&payload("php capture.php"), &info(85)).is_some());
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
            "free -m 2>&1 | head -5",
            "ps -eo rss,args | rg 'php|node' | awk '{s+=$1; print $2, s}'",
            "# Find what holds the memory\nps aux | grep php",
            "rm -rf /tmp/a \\\n  /tmp/b",
            "for p in 1 2; do kill $p; done; sleep 1; free -m",
            "kill $(pgrep -f capture.php)",
        ] {
            assert!(
                check_with(&payload(command), &info(95)).is_none(),
                "{command}"
            );
        }
    }

    #[test]
    fn checks_the_commands_in_a_substitution() {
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
