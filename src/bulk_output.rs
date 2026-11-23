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
//!     `--manifest-path`, the last `cd` before it, or the session's cwd) sits
//!     in such a location, with no target directory set elsewhere.

use crate::payload::Payload;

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
    check_with(payload, std::env::var("CARGO_TARGET_DIR").ok().as_deref())
}

/// Hand-parsed rather than matched with regexes: compiling them cost 600 us on
/// every command that mentions cargo, against a budget of well under 1 ms.
fn check_with(payload: &Payload, env_target: Option<&str>) -> Option<String> {
    let command = &payload.command;
    if !command.contains("cargo") && !command.contains("CARGO_TARGET_DIR") {
        return None;
    }
    let words = words(command);

    let mut explicit: Vec<&str> = Vec::new();
    for (i, word) in words.iter().enumerate() {
        if let Some(dir) = word
            .text
            .strip_prefix("CARGO_TARGET_DIR=")
            .or_else(|| word.text.strip_prefix("--target-dir="))
        {
            // A quoted value (`CARGO_TARGET_DIR="/tmp/t"`) arrives as the next word.
            if dir.is_empty() {
                explicit.extend(words.get(i + 1).map(|next| next.text));
            } else {
                explicit.push(dir);
            }
        } else if word.text == "--target-dir" {
            explicit.extend(words.get(i + 1).map(|next| next.text));
        }
    }
    if let Some(dir) = explicit.iter().find(|dir| hostile(dir)) {
        return Some(format!(
            "DENIED: cargo target directory `{dir}` is in RAM or a synced folder.\n\n{ADVICE}"
        ));
    }
    if !explicit.is_empty() || env_target.is_some_and(|dir| !hostile(dir)) {
        return None;
    }

    let mut workspace = payload.cwd.clone();
    let mut built = false;
    for (i, word) in words.iter().enumerate() {
        if !word.starts_command {
            continue;
        }
        let program = word.text.rsplit('/').next().unwrap_or(word.text);
        let rest = &words[i + 1..];
        let args = || {
            rest.iter()
                .take_while(|w| !w.starts_command)
                .map(|w| w.text)
        };
        if program == "cd" {
            if let Some(dir) = args().next() {
                workspace = resolve(&workspace, dir);
            }
        } else if program == "cargo" {
            let verb = args().find(|w| !w.starts_with('-') && !w.starts_with('+'));
            if verb.is_some_and(|verb| BUILDS.contains(&verb)) {
                if let Some(manifest) = manifest_path(args()) {
                    workspace = manifest;
                }
                built = true;
                break;
            }
        }
    }
    if !built || !hostile(&workspace) {
        return None;
    }
    Some(format!(
        "DENIED: this cargo build writes its default `target/` inside `{workspace}`, which \
         is in RAM or a synced folder.\n\n{ADVICE}"
    ))
}

struct Word<'a> {
    text: &'a str,
    /// Whether this word is where a command starts: after a separator, an
    /// opening quote (`bash -c '...'`), a keyword that begins a command list,
    /// or the `VAR=value` assignments that may precede a program.
    starts_command: bool,
}

/// Whitespace-separated words with quotes dropped and shell separators
/// marking where commands start. Rough by design, like the regex guards.
fn words(command: &str) -> Vec<Word<'_>> {
    let mut out = Vec::new();
    let mut at_command = true;
    let mut start: Option<usize> = None;
    for (i, c) in command.char_indices() {
        let separator = matches!(c, ';' | '&' | '|' | '(' | ')' | '{' | '}' | '`' | '\n');
        let quote = matches!(c, '\'' | '"');
        if separator || quote || c.is_whitespace() {
            if let Some(s) = start.take() {
                push(&mut out, &command[s..i], &mut at_command);
            } else if quote {
                // An opening quote after whitespace or a separator starts a
                // script of its own, as in `bash -c 'cd /tmp && cargo build'`.
                at_command = true;
            }
            if separator {
                at_command = true;
            }
        } else if start.is_none() {
            start = Some(i);
        }
    }
    if let Some(s) = start {
        push(&mut out, &command[s..], &mut at_command);
    }
    out
}

fn push<'a>(out: &mut Vec<Word<'a>>, text: &'a str, at_command: &mut bool) {
    let assignment = is_assignment(text);
    out.push(Word {
        text,
        starts_command: *at_command && !assignment,
    });
    *at_command = (*at_command && assignment) || matches!(text, "do" | "then" | "else" | "elif");
}

fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// The directory of a `--manifest-path` argument.
fn manifest_path<'a>(mut args: impl Iterator<Item = &'a str>) -> Option<String> {
    while let Some(arg) = args.next() {
        let path = match arg.strip_prefix("--manifest-path=") {
            Some(path) => path,
            None if arg == "--manifest-path" => args.next()?,
            None => continue,
        };
        return Some(
            path.rsplit_once('/')
                .map_or(".", |(dir, _)| dir)
                .to_string(),
        );
    }
    None
}

fn hostile(path: &str) -> bool {
    let path = path.trim_end_matches('/');
    HOSTILE.iter().any(|prefix| {
        let bare = prefix.trim_end_matches('/');
        path == bare || path.starts_with(prefix)
    })
}

/// `dir` as an absolute path when it is relative to `cwd`; `~` and variables
/// stay as written, since none of them expand into a hostile location here.
fn resolve(cwd: &str, dir: &str) -> String {
    if dir.starts_with('/') || dir.starts_with('~') || dir.starts_with('$') || cwd.is_empty() {
        dir.to_string()
    } else {
        format!("{}/{dir}", cwd.trim_end_matches('/'))
    }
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
    }

    #[test]
    fn allows_builds_on_local_disk() {
        for command in [
            "cargo build --release",
            "cargo test -p cobb",
            "cd /home/u/code/other && cargo clippy",
            "cargo build --target-dir ~/code/x-out/target",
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
