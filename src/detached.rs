//! Stop hook: hand back any process the session started and lost track of.
//!
//! A command started with `setsid`, `nohup` or a bare `&` outlives the Bash
//! call that started it. It is adopted by the user's service manager, leaves
//! the session's process tree, and no notification ever comes for it. Two dummy
//! daemons started that way were forgotten because the pid saved for each was
//! that of `setsid`, which had already exited, and both later spun a core.
//!
//! Such a process still carries `CLAUDE_PID`, which Claude Code sets for the
//! commands it runs and not for its MCP servers. One that carries this
//! session's and is outside its tree is a stray. Hooks get it too, but only
//! they get `CLAUDE_PROJECT_DIR`, so what a plugin's hook started is left out.
//!
//! This holds the turn open so Claude deals with each stray, once: a process
//! still there when that turn ends was left running on purpose, and is not
//! raised again. It waits while a subagent or teammate is still working, since
//! the stray may be a server that one is using. The session takes another turn
//! when it is done.

use std::collections::{HashMap, HashSet};
use std::env::{var, var_os};
use std::fs::{read, read_to_string, remove_file, OpenOptions};
use std::io::Write;
use std::os::unix::process::parent_id;
use std::path::PathBuf;

use crate::payload::Payload;
use crate::stale_shells::{
    descends_from, find_session, list, read_command, read_processes, read_uptime, task, Stat,
};

/// What the two forms of the harness's wrapper around a command contain. It
/// passes a long command through the environment.
const WRAPPERS: &[&str] = &["/shell-snapshots/", "__CLAUDE_CC_COMMAND_TEXT"];

pub fn report(payload: &Payload) -> Option<String> {
    let session = find_session(parent_id())?;
    let settled_path = runtime_file("detached");
    let turn_path = runtime_file(&format!("turn-{session}"));
    if !payload.stop_hook_active {
        // The first Stop of a turn.
        let _ = turn_path.as_ref().map(remove_file);
    }
    let uptime = read_uptime()?;
    let processes = read_processes()?;

    // A pid may be reused, but not with the same start time.
    let key = |pid: u32| format!("{pid} {}", processes[&pid].start_ticks);
    let command = |pid: u32| format!("{:?}", name(pid, &processes));
    let settled = read_lines(settled_path.as_ref());
    let raised = read_lines(turn_path.as_ref());
    let mut strays = strays(&processes, session, |pid| started_by(pid, session));
    strays.retain(|&pid| !settled.contains(&key(pid)));
    // Claude has now had its chance at what this turn raised. Settled any
    // sooner, one would be forgotten when the user interrupts the turn.
    let (left, mut strays): (Vec<u32>, Vec<u32>) = strays
        .into_iter()
        .partition(|&pid| raised.contains(&key(pid)));
    append(settled_path, left.iter().map(|&pid| key(pid)));
    // One that is started again each time it is stopped has a new pid, and
    // would hold the turn open forever. One that already ran when its command
    // was raised is no restart, but a worker that outlived its parent.
    strays.retain(|&pid| {
        let command = command(pid);
        !raised.iter().any(|line| {
            line.strip_prefix(&command)
                .and_then(|raised_at| raised_at.trim_start().parse().ok())
                .is_some_and(|raised_at| processes[&pid].started_after(raised_at))
        })
    });
    if strays.is_empty() || payload.agents_running {
        return None;
    }

    let lines = strays
        .iter()
        .flat_map(|&pid| [key(pid), format!("{} {uptime}", command(pid))]);
    let recorded = append(turn_path, lines);
    // Unrecorded, they are raised again next turn, but not in one already held
    // open, which would never end.
    if payload.stop_hook_active && !recorded {
        return None;
    }

    let mut found: Vec<(u32, u64, String)> = strays
        .iter()
        .map(|&pid| (pid, processes[&pid].running(uptime), name(pid, &processes)))
        .collect();
    // A headless run returns only the last message, which would otherwise be
    // about these processes and not the answer that was asked for.
    let repeat = if var("CLAUDE_CODE_SESSION_ATTENDED").is_ok_and(|attended| attended == "0") {
        " Only the last message of this run is returned, so end by giving your previous answer \
         again, word for word. Add a line only for what you left running, not for what you \
         stopped."
    } else {
        ""
    };
    Some(format!(
        "Processes started from this session are still running, detached from it. Nothing \
         tracks them, and no notification will come when they end:\n{}\n\
         Stop every one, its children included, with three exceptions. Leave one that the user \
         started with `!` or asked you to keep running, and tell them how to stop it. Leave one \
         that a background task of yours still needs, and stop it when that task ends. You may not \
         be reminded of it. Leave what a tool started on its own: a daemon for every program to \
         share, such as gpg-agent, or a cleanup that ends by itself, such as `git maintenance`. A \
         process can ignore a plain `kill`, so check that each one you stopped has ended, and use \
         `kill -9` on any that has not.{repeat}",
        list(&mut found)
    ))
}

/// The command line of `pid`. A group or loop sent to the background runs in a
/// subshell, whose own names only the harness's wrapper, so that one goes by
/// what it is running.
fn name(pid: u32, processes: &HashMap<u32, Stat>) -> String {
    let command = read_command(pid);
    if WRAPPERS.iter().any(|wrapper| command.contains(wrapper)) {
        task(pid, command, processes)
    } else {
        command
    }
}

/// Processes `owned` by the session but outside its tree. A child of one is
/// left out, since it goes with its parent.
fn strays(processes: &HashMap<u32, Stat>, session: u32, owned: impl Fn(u32) -> bool) -> Vec<u32> {
    let all: HashSet<u32> = processes
        .keys()
        .copied()
        .filter(|&pid| pid != session && !descends_from(pid, session, processes) && owned(pid))
        .collect();
    all.iter()
        .copied()
        .filter(|pid| !all.contains(&processes[pid].ppid))
        .collect()
}

/// Whether a process was started by a command `session` ran, and not by one of
/// its hooks. Another user's environment is unreadable, and is never the
/// session's.
fn started_by(pid: u32, session: u32) -> bool {
    let marker = format!("CLAUDE_PID={session}");
    read(format!("/proc/{pid}/environ")).is_ok_and(|environ| {
        let mut variables = environ.split(|&byte| byte == 0);
        variables
            .clone()
            .any(|variable| variable == marker.as_bytes())
            && !variables.any(|variable| variable.starts_with(b"CLAUDE_PROJECT_DIR="))
    })
}

/// Where to keep what was already raised: `detached` lists the processes Claude
/// chose to leave, by pid and start time, and `turn-<session>` those raised in
/// the current turn, along with each one's command and the uptime it was raised
/// at. The runtime directory is private to the user, unlike /tmp, and is emptied
/// at logout. None on a system without one.
fn runtime_file(name: &str) -> Option<PathBuf> {
    var_os("XDG_RUNTIME_DIR").map(|dir| PathBuf::from(dir).join(format!("claude-hooks-{name}")))
}

fn read_lines(path: Option<&PathBuf>) -> HashSet<String> {
    path.and_then(|path| read_to_string(path).ok())
        .map(|text| text.lines().map(String::from).collect())
        .unwrap_or_default()
}

/// Adds `lines` to the file. False when they could not be written.
fn append(path: Option<PathBuf>, lines: impl Iterator<Item = String>) -> bool {
    let text: String = lines.map(|line| line + "\n").collect();
    path.is_some_and(|path| {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .and_then(|mut file| file.write_all(text.as_bytes()))
            .is_ok()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_only_what_the_session_lost_track_of() {
        let stat = |ppid| Stat {
            comm: String::new(),
            ppid,
            start_ticks: 0,
        };
        let processes = HashMap::from([
            (10, stat(1)),  // the session
            (20, stat(10)), // a background task, which it tracks
            (30, stat(2)),  // a detached daemon
            (31, stat(30)), // and its worker
            (40, stat(2)),  // another session's daemon
        ]);
        assert_eq!(strays(&processes, 10, |pid| pid != 40), [30]);
    }
}
