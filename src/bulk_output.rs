//! Deny cargo builds whose target directory lands in RAM or a synced folder.
//!
//! A session's scratchpad in RAM-backed /tmp grew to 18 GiB of cargo target
//! directories from benchmark variants, and that memory stayed taken for days
//! until the machine nearly ran out. Keybase is no better: its FUSE client
//! syncs every byte and holds gigabytes of RAM doing it. Build output is the
//! one thing that reliably writes gigabytes, so this guard checks where it
//! goes.
//!
//! Denied shapes:
//!   - `--target-dir` or `CARGO_TARGET_DIR=` pointing into a bulk-hostile
//!     location (RAM-backed or synced; see `HOSTILE`).
//!   - A cargo build, test, run, bench, check or clippy whose workspace (from
//!     `--manifest-path`, or the directory it runs in) sits in such a
//!     location, with no target directory set elsewhere.
//!
//! A line that cannot be parsed is allowed.

use std::env::var;
use std::path::Path;

use crate::payload::Payload;
use crate::script::{launch, locate, plain, scripts, SHELLS};

/// RAM-backed (tmpfs) and synced locations. Prefix matches on a path.
const HOSTILE: &[&str] = &[
    "/tmp/",
    "/dev/shm/",
    "/run/user/",
    "/keybase/",
    "$TMPDIR",
    "${TMPDIR",
];

/// Cargo subcommands that compile into the target directory.
const BUILDS: &[&str] = &[
    "build", "b", "test", "t", "run", "r", "bench", "check", "c", "clippy", "zigbuild", "rustc",
    "doc", "nextest",
];

const ADVICE: &str = "Build output runs to gigabytes. Put it on local disk instead, for example
`--target-dir ~/code/<name>-out/target` or `CARGO_TARGET_DIR=~/.cache/cargo-target/<name>`.
/tmp here is RAM (tmpfs, no swap), and Keybase syncs every byte through a FUSE
client that holds gigabytes of RAM. Keep only code and small results there.";

pub fn check(payload: &Payload) -> Option<String> {
    check_with(payload, var("CARGO_TARGET_DIR").ok().as_deref())
}

/// Reads the line through the lexer the other guards share, which compiles no
/// regex for an ordinary one. Compiling some here would add 600 us to every
/// command that mentions cargo.
fn check_with(payload: &Payload, env_target: Option<&str>) -> Option<String> {
    let command = &payload.command;
    if !command.contains("cargo") && !command.contains("CARGO_TARGET_DIR") {
        return None;
    }
    let scripts = scripts(command, &payload.cwd).ok()?;
    let mut exported = env_target.map(str::to_string);
    for script in &scripts {
        for (command, dir) in script.commands.iter().zip(&script.dirs) {
            let words = plain(command);
            let Some(launch) = launch(&words) else {
                continue;
            };
            // Assignments stand before the program, or are what `export` is given.
            let assignments = if launch.name == "export" {
                launch.args
            } else {
                &words[..words.len() - launch.args.len() - 1]
            };
            let assigned = assignments
                .iter()
                .find_map(|word| word.strip_prefix("CARGO_TARGET_DIR="));
            // A shell passes its environment on to the string it runs.
            let passed_on = launch.name == "export" || SHELLS.contains(&launch.name);
            if let Some(target) = assigned.filter(|_| passed_on) {
                exported = Some(target.to_string());
            }

            // What follows `--` is for the program cargo runs.
            let args: &[&str] = match launch.args.split(|arg| *arg == "--").next() {
                Some(args) if launch.name == "cargo" => args,
                _ => &[],
            };
            let verb = args.iter().find(|arg| !arg.starts_with(['-', '+']));
            // Cleaning one of these locations is what frees it.
            if verb == Some(&"clean") {
                continue;
            }
            let builds = verb.is_some_and(|verb| BUILDS.contains(verb));

            let target = option(args, "--target-dir")
                .or(assigned)
                .or(exported.as_deref().filter(|_| builds));
            if let Some(target) = target {
                let target = locate(target, dir);
                if hostile(&target) {
                    return Some(format!(
                        "DENIED: cargo target directory `{}` is in RAM or a synced \
                         folder.\n\n{ADVICE}",
                        target.display()
                    ));
                }
                continue;
            }
            let manifest = option(args, "--manifest-path").map(|path| locate(path, dir));
            let workspace = manifest.as_deref().and_then(Path::parent).unwrap_or(dir);
            if builds && hostile(workspace) {
                return Some(format!(
                    "DENIED: this cargo build writes its default `target/` inside `{}`, which \
                     is in RAM or a synced folder.\n\n{ADVICE}",
                    workspace.display()
                ));
            }
        }
    }
    None
}

/// The value of a long option, given as `--name value` or `--name=value`.
fn option<'a>(args: &[&'a str], name: &str) -> Option<&'a str> {
    args.iter()
        .enumerate()
        .find_map(|(i, arg)| match arg.strip_prefix(name)? {
            "" => args.get(i + 1).copied(),
            rest => rest.strip_prefix('='),
        })
}

fn hostile(path: &Path) -> bool {
    let path = path.to_string_lossy();
    HOSTILE
        .iter()
        .any(|prefix| path == prefix.trim_end_matches('/') || path.starts_with(prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(cwd: &str, command: &str) -> Payload {
        Payload {
            tool_name: "Bash".to_string(),
            command: command.to_string(),
            cwd: cwd.to_string(),
            ..Payload::default()
        }
    }

    const REPO: &str = "/home/u/code/repo";

    #[test]
    fn denies_an_explicit_target_dir_in_ram_or_keybase() {
        for command in [
            "cargo build --release --target-dir /tmp/claude-1000/x/scratchpad/variants",
            "cargo test --target-dir=/keybase/private/u/spikes/t",
            "CARGO_TARGET_DIR=/tmp/t cargo bench",
            "export CARGO_TARGET_DIR=\"/dev/shm/t\"",
            "cargo build --target-dir $TMPDIR/t",
        ] {
            assert!(
                check_with(&payload(REPO, command), None).is_some(),
                "{command}"
            );
        }
    }

    #[test]
    fn denies_a_default_target_inside_ram_or_keybase() {
        let reason = check_with(
            &payload("/tmp/claude-1000/x/scratchpad/antipode", "cargo build"),
            None,
        );
        assert!(reason.unwrap().contains("default `target/`"));
        assert!(check_with(
            &payload(REPO, "cd /keybase/private/u/spike && cargo run --release"),
            None
        )
        .is_some());
        assert!(check_with(
            &payload(REPO, "cargo test --manifest-path /tmp/a/Cargo.toml"),
            None
        )
        .is_some());
        assert!(check_with(&payload("/tmp/x", "cd crate && cargo check"), None).is_some());
        for command in [
            "RUSTFLAGS=\"-C target-cpu=native\" cargo build",
            "time cargo build",
            "cargo build --target-dir target-avx",
            "cargo run --manifest-path proto/Cargo.toml",
            "cd /home/u/x && cargo build && cd /tmp/x && cargo build",
        ] {
            assert!(
                check_with(&payload("/tmp/x", command), None).is_some(),
                "{command}"
            );
        }
    }

    #[test]
    fn allows_builds_on_local_disk() {
        for command in [
            "cargo build --release",
            "cargo test -p cobb",
            "cd /home/u/code/other && cargo clippy",
            "cargo build --target-dir ~/code/x-out/target",
            "cd /tmp/x && rg -n 'cargo test' .",
            "(cd /tmp/x && tar xf ../s.tgz) && cargo build",
        ] {
            assert!(
                check_with(&payload(REPO, command), None).is_none(),
                "{command}"
            );
        }
    }

    #[test]
    fn a_safe_target_dir_rescues_a_workspace_in_tmp() {
        let tmp = "/tmp/claude-1000/x/scratchpad/antipode";
        assert!(check_with(
            &payload(tmp, "cargo build --target-dir /home/u/code/x-out/t"),
            None
        )
        .is_none());
        assert!(check_with(
            &payload(tmp, "export CARGO_TARGET_DIR=/home/u/t && cargo build"),
            None
        )
        .is_none());
        assert!(check_with(&payload(tmp, "cargo build"), Some("/home/u/.cache/t")).is_none());
        assert!(check_with(&payload(tmp, "cargo build"), Some("/tmp/t")).is_some());
    }

    #[test]
    fn ignores_commands_that_do_not_build() {
        let tmp = "/tmp/x";
        assert!(check_with(&payload(tmp, "cargo --version"), None).is_none());
        assert!(check_with(&payload(tmp, "cargo install --locked oha"), None).is_none());
        assert!(check_with(&payload(tmp, "ls target"), None).is_none());
        assert!(check_with(&payload(tmp, "rg cargo Cargo.toml"), None).is_none());
    }

    #[test]
    fn reads_a_script_inside_quotes() {
        assert!(check_with(&payload(REPO, "bash -c 'cd /tmp/x && cargo build'"), None).is_some());
        assert!(check_with(
            &payload(REPO, "bash -c 'cd /home/u/x && cargo build'"),
            None
        )
        .is_none());
        assert!(check_with(&payload(REPO, "cargo build --target-dir \"/tmp/t\""), None).is_some());
    }
}
