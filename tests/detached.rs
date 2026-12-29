//! Runs the built hook through the Stops of several turns.

use std::fs::{copy, create_dir_all, remove_file};
use std::path::Path;
use std::process::Command;

/// The hook takes its nearest ancestor named `claude` as the session, so this
/// runs as a copy of bash with that name. It must not call the hook from a
/// subshell, which would be named `claude` too.
const SESSION: &str = r#"
export CLAUDE_PID=$$
bash -c 'sleep 60 > /dev/null 2>&1 & echo $! > pid'
stop() {
    echo "{\"hook_event_name\":\"Stop\",\"stop_hook_active\":$1}" > in
    "$HOOK" < in > out
    if [[ $(< out) == *'"decision":"block"'* ]]; then echo raised; else echo silent; fi
}
stop false # the user interrupts the turn this holds open
stop false
stop true # Claude leaves the process running
stop false
kill "$(< pid)"
"#;

#[test]
fn raises_a_process_until_a_turn_has_dealt_with_it() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("detached");
    create_dir_all(&dir).unwrap();
    let _ = remove_file(dir.join("claude-hooks-detached"));
    let claude = dir.join("claude");
    copy("/bin/bash", &claude).unwrap();

    let output = Command::new(claude)
        .args(["-c", SESSION])
        .current_dir(&dir)
        .env("HOOK", env!("CARGO_BIN_EXE_claude-hooks"))
        .env("XDG_RUNTIME_DIR", &dir)
        .env_remove("CLAUDE_PROJECT_DIR")
        .output()
        .unwrap();
    let stops = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        stops.split_whitespace().collect::<Vec<_>>(),
        ["raised", "raised", "silent", "silent"]
    );
}
