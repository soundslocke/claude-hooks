//! SessionStart hook: cap the CPU time of every process a Bash command starts.
//!
//! Runaways are rarely a loop a guard could read in the command. A test suite
//! once called a library that never returned and held a core for 25 hours. The
//! command was an ordinary test run, and no turn ended in all that time, so no
//! hook ran either.
//!
//! The kernel can stop these with nothing watching. A process inherits its CPU
//! limit from whatever started it and keeps it when detached. Only time spent
//! running counts, so one that sleeps or waits is never touched.
//!
//! Claude Code runs the contents of `CLAUDE_ENV_FILE` in the shell before each
//! Bash command, a subagent's included, so the limit is set there.

use std::env::var_os;
use std::fs::{read_to_string, OpenOptions};
use std::io::Write;

/// CPU seconds before a process is sent SIGXCPU, which ends it unless it
/// chooses otherwise. Set well above routine work: a worker of a large parallel
/// test suite needs an estimated 30 to 40.
const LIMIT_SECONDS: u32 = 120;
/// CPU seconds before the kernel kills it outright, and the most a command can
/// raise its own limit to.
const CEILING_SECONDS: u32 = 3600;

/// Sets the limit for the session's commands. Returns what Claude should know
/// about it, or None when the limit could not be set.
pub fn install() -> Option<String> {
    let path = var_os("CLAUDE_ENV_FILE")?;
    // A core limit of one byte tells the kernel to skip the crash handler.
    // Ubuntu's took several seconds more to end a process. `ulimit` counts in
    // kilobytes, so it cannot set that.
    let line = format!(
        "prlimit --pid $$ --core=1: --cpu={LIMIT_SECONDS}:{CEILING_SECONDS} 2>/dev/null \
         || ulimit -St {LIMIT_SECONDS}\n"
    );
    // A session starts again each time it is resumed, cleared or compacted.
    if !read_to_string(&path).is_ok_and(|current| current.contains(&line)) {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .and_then(|mut file| file.write_all(line.as_bytes()))
            .ok()?;
    }
    Some(format!(
        "Every process a Bash command starts is stopped after {LIMIT_SECONDS} seconds of CPU \
         time, detached ones included. Time spent idle does not count. It exits 152 with \"CPU \
         time limit exceeded\". Take that as a runaway loop and find its cause before running it \
         again. Only for work known to need more, such as a dev server, a large build or a full \
         test suite in one process, raise the limit for that one command: \
         `ulimit -St {CEILING_SECONDS}; <command>`."
    ))
}
