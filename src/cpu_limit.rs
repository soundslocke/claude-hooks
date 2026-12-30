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
//!
//! A stopped process must not pass for a crash or, worse, a success. Bash names
//! the signal, but not for a process piped into another: `suite | tail` prints
//! nothing and exits 0. So the shell also explains the limit as it exits,
//! whenever the command used enough CPU to have reached it. A command that sets
//! its own EXIT trap or ends in `exec` drops that note, so Claude is told.

use std::env::var_os;
use std::fs::{metadata, read_to_string, OpenOptions};
use std::io::Write;

/// CPU seconds before a process is sent SIGXCPU, which ends it unless it
/// chooses otherwise, as every Go program does. Set above routine work: a worker
/// of a large parallel test suite used about 70.
const LIMIT_SECONDS: u32 = 120;
/// What a command that needs more is told to raise its limit to. Kept low, since
/// a raise covers every process the command starts: a test worker stuck in a
/// loop once ran on for 20 minutes under a raise to an hour.
const RAISED_SECONDS: u32 = 600;
/// CPU seconds before the kernel kills a process outright. Above the raised
/// limit, since a process that reaches both at once is only reported as
/// `Killed`, which reads as running out of memory.
const CEILING_SECONDS: u32 = RAISED_SECONDS + 60;

/// Sets the limit for the session's commands. Returns what Claude should know
/// about it, or None when the limit could not be set. The note on a stop needs
/// /proc, so on a system without it no limit is set either.
pub fn install() -> Option<String> {
    metadata("/proc/self/stat").ok()?;
    let path = var_os("CLAUDE_ENV_FILE")?;
    let setup = shell_setup();
    // A session starts again each time it is resumed, cleared or compacted.
    if !read_to_string(&path).is_ok_and(|current| current.contains(&setup)) {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .and_then(|mut file| file.write_all(setup.as_bytes()))
            .ok()?;
    }
    Some(format!(
        "Every process a Bash command starts is stopped after {LIMIT_SECONDS} seconds of CPU \
         time, detached ones included. Threads add up, and time spent idle does not count. A Go \
         program ignores this and runs on to {CEILING_SECONDS} seconds. A stop shows as \"CPU \
         time limit exceeded\", exit 152 or signal 24, and the shell prints a [cpu-limit] note. \
         That is this limit, not a crash or a lack of memory. A command that \
         sets its own EXIT trap or ends in `exec` prints no note, so a process stopped inside its \
         pipe passes for a success. Never raise the limit in advance: a parallel test suite \
         stays under it, since each worker has its own. Only when a command was stopped, and one \
         process of it was meant to be that heavy, such as a large build, rerun it as \
         `ulimit -St {RAISED_SECONDS}; <command>`. It goes no higher, not even with `!`. If a job \
         needs more, ask the user to run it in a terminal outside Claude Code. If the work was not \
         meant to be heavy, it is a runaway loop: find its cause before running it again. The same \
         setup turns off core dumps and crash reports. To debug a crash, start the \
         command with `ulimit -Sc unlimited;`."
    ))
}

/// The shell code run before each command.
fn shell_setup() -> String {
    // A core limit of one byte tells the kernel to skip the crash handler.
    // Ubuntu's took several seconds more to end a process. `ulimit` counts in
    // kilobytes, so it cannot set that. `prlimit` fails where dumps are already
    // off for good, so the CPU limits must not depend on it.
    //
    // The trap adds up fields 14 to 17 of stat(5): the CPU time, in hundredths
    // of a second, of the shell and of every child it waited for. A stopped
    // process may be a few hundredths short of its limit. It keeps them in the
    // positional parameters, since it runs in the command's own shell, where a
    // variable may already be readonly or an array. Bash and zsh both read it.
    format!(
        r#"{{ ulimit -St {LIMIT_SECONDS}; ulimit -Ht {CEILING_SECONDS}; prlimit --pid $$ --core=1:; }} 2>/dev/null
trap 'IFS=" "; set -- $(< /proc/$$/stat); set -- $(( ${{14}} + ${{15}} + ${{16}} + ${{17}} )); if (( $1 > 50 )) && set -- $1 $(ulimit -St) && (( $1 > $2 * 100 - 50 )); then echo "[cpu-limit] This command used $(( ($1 + 50) / 100 )) CPU seconds in total. Any one process that reached $2 was stopped by the CPU limit of this session, not by a crash or a lack of memory, and a pipe hides that. If the output is complete, ignore this. If it was cut short and the work is meant to be heavy, rerun it as: ulimit -St {RAISED_SECONDS}; <command>. It goes no higher, so if it needs more, ask the user to run it in a terminal outside Claude Code. Otherwise look for a runaway loop." >&2; fi' EXIT
"#
    )
}

// The note reads /proc.
#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::process::Command;

    use super::*;

    #[test]
    fn explains_a_stop_that_a_pipe_hides() {
        let run = |command: &str| {
            let script = format!("{}ulimit -St 1; {command}", shell_setup());
            let output = Command::new("bash").args(["-c", &script]).output().unwrap();
            String::from_utf8(output.stderr).unwrap()
        };
        assert!(run("yes > /dev/null | tail -n 1").contains("[cpu-limit]"));
        assert_eq!(run("echo done | tail -n 1"), "");
    }
}
