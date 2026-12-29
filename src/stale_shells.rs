//! Stop hook: name any shell this session has left running for a long time.
//!
//! Exists because "is anything still running?" was answered wrong once, by
//! grepping process names instead of asking which processes belong to this
//! session. A backgrounded shell that outlives its purpose is invisible unless
//! something looks for it, so this looks every time a turn ends.
//!
//! Advisory only: it reports and never blocks. The shell threshold is
//! deliberately high so a legitimate long job does not nag. A file search is
//! different: it finishes in seconds or is stuck, as a whole-repo `rg` waiting
//! on stdin was for six minutes, so one gets a far shorter threshold. Reads
//! /proc directly, so on a system without it the report is silently empty.

use std::collections::HashMap;
use std::fs::{read, read_dir, read_to_string};
use std::os::unix::process::parent_id;

use crate::shell::basename;

const THRESHOLD_MINUTES: u64 = 30;
const SEARCH_THRESHOLD_MINUTES: u64 = 5;

/// Programs that search files. `git` counts only when running `grep`. Claude
/// Code runs `grep` and `find` as its own binary under the names `ugrep` and
/// `bfs`.
const SEARCHERS: &[&str] = &[
    "rg", "grep", "egrep", "fgrep", "ugrep", "find", "bfs", "fd", "fdfind", "ag", "ack",
];

/// Long-lived children that belong to the harness rather than to a task.
const IGNORED: &[&str] = &["boost:mcp", "laravel-lsp", "mcp-server", "context7"];

/// USER_HZ, the unit of start times in /proc/<pid>/stat. The kernel fixes it
/// at 100 for userspace on every mainstream architecture.
const TICKS_PER_SECOND: f64 = 100.0;

const MAX_COMMAND_CHARS: usize = 160;

pub fn report() -> Option<String> {
    let session = find_session(parent_id())?;
    let uptime = read_uptime()?;

    let processes = read_processes()?;

    let mut shells: Vec<(u32, u64, String)> = Vec::new();
    let mut searches: Vec<(u32, u64, String)> = Vec::new();
    for (&pid, stat) in &processes {
        let running = stat.running(uptime);
        if stat.ppid == session && running > THRESHOLD_MINUTES * 60 {
            let command = read_command(pid);
            if !IGNORED.iter().any(|ignored| command.contains(ignored)) {
                shells.push((pid, running, task(pid, command, &processes)));
            }
        }
        if running > SEARCH_THRESHOLD_MINUTES * 60 && descends_from(pid, session, &processes) {
            let command = read_command(pid);
            if is_search(&stat.comm, &command) {
                searches.push((pid, running, command));
            }
        }
    }

    let mut sections = Vec::new();
    if !searches.is_empty() {
        sections.push(format!(
            "File searches this session started over {SEARCH_THRESHOLD_MINUTES} minutes ago that are still running:\n\
             {}\nA search finishes in seconds, so these are stuck, likely reading a stdin that \
             never closes. Ask Claude to stop each and rerun it with an explicit path.",
            list(&mut searches)
        ));
    }
    if !shells.is_empty() {
        sections.push(format!(
            "Shells this session started over {THRESHOLD_MINUTES} minutes ago and has not stopped:\n\
             {}\nAsk Claude to stop any that is no longer doing work you need.",
            list(&mut shells)
        ));
    }
    if sections.is_empty() {
        return None;
    }
    Some(sections.join("\n\n"))
}

/// One line per process, by pid.
pub fn list(found: &mut [(u32, u64, String)]) -> String {
    found.sort_unstable_by_key(|(pid, _, _)| *pid);
    found
        .iter()
        .map(|(pid, elapsed, command)| {
            let command: String = command.chars().take(MAX_COMMAND_CHARS).collect();
            format!("  pid {pid}, running {} minutes: {command}", elapsed / 60)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// What the shell `pid` is running: the command line of its first child, or
/// its own, `command`, when it has none. Its own names only the harness's
/// wrapper, and so does that of a subshell it forked, which is looked past.
pub fn task(mut pid: u32, command: String, processes: &HashMap<u32, Stat>) -> String {
    // Bounded, in case a pid is reused into a cycle mid-walk.
    for _ in 0..64 {
        let children = processes.iter().filter(|(_, stat)| stat.ppid == pid);
        let Some(child) = children.map(|(&child, _)| child).min() else {
            break;
        };
        let running = read_command(child);
        if !running.is_empty() && running != command {
            return running;
        }
        pid = child;
    }
    command
}

/// Whether `ancestor` is among `pid`'s parents.
pub fn descends_from(mut pid: u32, ancestor: u32, processes: &HashMap<u32, Stat>) -> bool {
    // Bounded, in case a pid is reused into a cycle mid-walk.
    for _ in 0..64 {
        let Some(stat) = processes.get(&pid) else {
            return false;
        };
        if stat.ppid == ancestor {
            return true;
        }
        if stat.ppid <= 1 {
            return false;
        }
        pid = stat.ppid;
    }
    false
}

/// Whether a process is a file search, by its name, the name it was started
/// under, and its command line. One told to flush each line is filtering a
/// live stream, and is meant to wait.
fn is_search(comm: &str, command: &str) -> bool {
    if command.contains("--line-buffered") {
        return false;
    }
    let mut words = command.split(' ');
    let started_as = words.next().map_or("", basename);
    SEARCHERS.contains(&comm)
        || SEARCHERS.contains(&started_as)
        || (comm == "git" && words.any(|w| w == "grep"))
}

/// The nearest ancestor named `claude`, which is the session that ran this hook.
pub fn find_session(mut pid: u32) -> Option<u32> {
    while pid > 1 {
        let comm = read_to_string(format!("/proc/{pid}/comm")).ok()?;
        if comm.trim_end() == "claude" {
            return Some(pid);
        }
        pid = read_stat(pid)?.ppid;
    }
    None
}

/// Every process running now, by pid.
pub fn read_processes() -> Option<HashMap<u32, Stat>> {
    let entries = read_dir("/proc").ok()?.flatten();
    Some(
        entries
            .filter_map(|entry| {
                let pid = entry.file_name().to_str()?.parse().ok()?;
                Some((pid, read_stat(pid)?))
            })
            .collect(),
    )
}

pub fn read_uptime() -> Option<f64> {
    read_to_string("/proc/uptime")
        .ok()?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// The full command line, arguments joined by spaces like `ps -o args`.
pub fn read_command(pid: u32) -> String {
    let raw = read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    String::from_utf8_lossy(&raw)
        .split('\0')
        .filter(|arg| !arg.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

pub struct Stat {
    pub comm: String,
    pub ppid: u32,
    pub start_ticks: u64,
}

impl Stat {
    /// Seconds since the process started, given the system's uptime.
    pub fn running(&self, uptime: f64) -> u64 {
        (uptime - self.start_ticks as f64 / TICKS_PER_SECOND).max(0.0) as u64
    }

    /// Whether the process started after the system's uptime was `uptime`.
    pub fn started_after(&self, uptime: f64) -> bool {
        self.start_ticks as f64 / TICKS_PER_SECOND > uptime
    }
}

fn read_stat(pid: u32) -> Option<Stat> {
    parse_stat(&read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

fn parse_stat(raw: &str) -> Option<Stat> {
    // The command name is parenthesized and may itself hold spaces or parens,
    // so count fields from the last closing paren: state is field 3 of stat(5).
    let (head, tail) = raw.rsplit_once(')')?;
    let comm = head.split_once('(')?.1.to_string();
    let fields: Vec<&str> = tail.split_whitespace().collect();
    Some(Stat {
        comm,
        ppid: fields.get(1)?.parse().ok()?,
        start_ticks: fields.get(19)?.parse().ok()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ppid_and_start_time() {
        let raw = "139497 (cat) R 139495 139497 139495 0 -1 4194304 89 0 0 0 0 0 0 0 20 0 1 0 \
                   32947201 17518592 429";
        let stat = parse_stat(raw).unwrap();
        assert_eq!(stat.comm, "cat");
        assert_eq!(stat.ppid, 139495);
        assert_eq!(stat.start_ticks, 32947201);
    }

    #[test]
    fn survives_a_command_name_with_spaces_and_parens() {
        let raw = "42 (tmux: (server)) S 7 42 42 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 900 0 0";
        let stat = parse_stat(raw).unwrap();
        assert_eq!(stat.comm, "tmux: (server)");
        assert_eq!(stat.ppid, 7);
        assert_eq!(stat.start_ticks, 900);
    }

    #[test]
    fn tells_a_file_search() {
        assert!(is_search("rg", "rg -n foo"));
        assert!(is_search("2.1.354", "ugrep -G --hidden foo"));
        assert!(is_search("git", "git -C repo grep -n foo"));
        assert!(!is_search("git", "git log --grep foo"));
        assert!(!is_search("bash", "bash -c rg foo"));
    }

    #[test]
    fn walks_up_to_the_session() {
        let stat = |ppid| Stat {
            comm: String::new(),
            ppid,
            start_ticks: 0,
        };
        let processes =
            HashMap::from([(30, stat(20)), (20, stat(10)), (10, stat(1)), (40, stat(1))]);
        assert!(descends_from(30, 10, &processes));
        assert!(!descends_from(40, 10, &processes));
    }
}
