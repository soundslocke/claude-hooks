//! Runs the built hook through the Stops of several turns.

use std::fs::{copy, create_dir_all, remove_file};
use std::path::Path;
use std::process::Command;

/// The hook takes its nearest ancestor named `claude` as the session, so this
/// runs as a copy of bash with that name. It must not call the hook from a
/// subshell, which would be named `claude` too.
const SESSION: &str = r#"
export CLAUDE_PID=$$
# The marker makes this pass for the harness's wrapper, so the loop goes by the
# command it is running.
bash -c 'bash -c ": /shell-snapshots/; for i in 60 61; do sleep \$i; done; :" > /dev/null 2>&1 &
    echo $! > loop'
stop() {
    echo "{\"hook_event_name\":\"Stop\",\"stop_hook_active\":$1,\"background_tasks\":[$2]}" > in
    "$HOOK" < in > out
    if [[ $(< out) == *'"decision":"block"'* ]]; then echo raised; else echo silent; fi
}
stop false # the user interrupts the turn this holds open
stop false
pkill -P "$(< loop)" # the loop moves on to its next command
stop true # Claude leaves the loop running
bash -c 'sleep 62 > /dev/null 2>&1 & echo $! > sleep'
stop false
stop true '{"type":"subagent"}' # Claude leaves that one for a subagent
stop false
pkill -P "$(< loop)"
kill "$(< loop)" "$(< sleep)"
# A server whose worker has the same command line.
export SERVER='(sleep 63; :) & echo $! > ready; wait'
[ -p ready ] || mkfifo ready
serve() {
    bash -c 'bash -c "$SERVER" > /dev/null 2>&1 & echo $! > server'
    read -r worker < ready
}
serve
stop false
kill "$(< server)" # Claude stops the server, but not its worker
sleep 0.1
stop true
pkill -P "$worker"
serve # the server is started again
stop true
kill "$(< server)"
pkill -P "$worker"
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
        [
            "raised", "raised", "silent", "raised", "silent", "silent", // left on purpose
            "raised", "raised", "silent", // a worker, then a restart
        ]
    );
}
