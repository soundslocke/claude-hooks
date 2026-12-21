//! Stop hook: flag a scratchpad in RAM-backed /tmp that holds gigabytes.
//!
//! Benchmark variants left 18 GiB of build output in one session's scratchpad.
//! /tmp is tmpfs, so that was 18 GiB of RAM, held for days, until the machine
//! nearly ran out. Nothing looked, so this looks each time a turn ends.
//!
//! Claude Code names the scratchpad in the payload. Versions before 2.1.257 do
//! not, and the session's directory is looked up under /tmp instead.
//!
//! Advisory only. Cheap by construction: tmpfs pages count in /proc/meminfo's
//! Shmem, so while Shmem is under the threshold no scratchpad can be over it,
//! and the directory walk is skipped. The walk itself stops after
//! `MAX_ENTRIES`.

use std::collections::HashSet;
use std::fs::{metadata, read_dir};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::meminfo::{gib, MemInfo, GIB};
use crate::payload::Payload;

pub const THRESHOLD_BYTES: u64 = 2 * GIB;

const MAX_ENTRIES: usize = 200_000;

pub fn report(payload: &Payload) -> Option<String> {
    let info = MemInfo::read()?;
    if info.shmem < THRESHOLD_BYTES {
        return None;
    }
    let dir = if !payload.scratchpad_dir.is_empty() {
        PathBuf::from(&payload.scratchpad_dir)
    } else if !payload.session_id.is_empty() {
        let uid = metadata("/proc/self").ok()?.uid();
        session_dir(
            Path::new(&format!("/tmp/claude-{uid}")),
            &payload.session_id,
        )?
    } else {
        return None;
    };
    let (bytes, complete) = allocated(&dir);
    if bytes < THRESHOLD_BYTES {
        return None;
    }
    let size = if complete {
        gib(bytes)
    } else {
        format!("over {}", gib(bytes))
    };
    Some(format!(
        "This session's files in {} hold {size} of RAM, because /tmp is tmpfs here. Ask \
         Claude to delete what the work no longer needs, such as build output, and to put \
         bulk output on local disk instead.",
        dir.display()
    ))
}

/// `<root>/<project>/<session_id>`, where the project directory is named
/// after the session's cwd.
fn session_dir(root: &Path, session_id: &str) -> Option<PathBuf> {
    read_dir(root)
        .ok()?
        .flatten()
        .map(|project| project.path().join(session_id))
        .find(|dir| dir.is_dir())
}

/// Bytes allocated under `dir` without following symlinks, and whether the
/// walk finished inside `MAX_ENTRIES`.
fn allocated(dir: &Path) -> (u64, bool) {
    let mut bytes = 0;
    let mut seen = 0;
    // Files with several hard links, which take their space once.
    let mut linked: HashSet<(u64, u64)> = HashSet::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            seen += 1;
            if seen > MAX_ENTRIES {
                return (bytes, false);
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.nlink() > 1 && !linked.insert((meta.dev(), meta.ino())) {
                continue;
            }
            bytes += meta.blocks() * 512;
            if meta.is_dir() {
                stack.push(entry.path());
            }
        }
    }
    (bytes, true)
}

#[cfg(test)]
mod tests {
    use std::env::temp_dir;
    use std::fs::{create_dir_all, hard_link, remove_dir_all, write};
    use std::process::id;

    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let root = temp_dir().join(format!("claude-hooks-test-{name}-{}", id()));
        let _ = remove_dir_all(&root);
        create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn finds_the_session_under_any_project() {
        let root = scratch("find");
        create_dir_all(root.join("-home-u-code-a/other-session")).unwrap();
        create_dir_all(root.join("-home-u-code-b/abc-123/scratchpad")).unwrap();
        assert_eq!(
            session_dir(&root, "abc-123"),
            Some(root.join("-home-u-code-b/abc-123"))
        );
        assert_eq!(session_dir(&root, "missing"), None);
        remove_dir_all(&root).unwrap();
    }

    #[test]
    fn sums_allocated_bytes_recursively() {
        let root = scratch("sum");
        create_dir_all(root.join("a/b")).unwrap();
        write(root.join("a/b/data"), vec![1u8; 64 * 1024]).unwrap();
        write(root.join("top"), vec![1u8; 64 * 1024]).unwrap();
        let (bytes, complete) = allocated(&root);
        assert!(complete);
        assert!(bytes >= 128 * 1024, "{bytes}");

        hard_link(root.join("top"), root.join("again")).unwrap();
        assert_eq!(allocated(&root).0, bytes);
        remove_dir_all(&root).unwrap();
    }
}
