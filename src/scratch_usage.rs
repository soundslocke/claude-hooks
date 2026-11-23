//! Stop hook: flag a session directory in RAM-backed /tmp that holds gigabytes.
//!
//! Benchmark variants left 18 GiB of build output in one session's scratchpad.
//! /tmp is tmpfs, so that was 18 GiB of RAM, held for days, until the machine
//! nearly ran out. Nothing looked, so this looks each time a turn ends.
//!
//! Advisory only. Cheap by construction: tmpfs pages count in /proc/meminfo's
//! Shmem, so while Shmem is under the threshold no session directory can be
//! over it, and the directory walk is skipped. The walk itself stops after
//! `MAX_ENTRIES`.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::meminfo::{gib, MemInfo, GIB};

pub const THRESHOLD_BYTES: u64 = 2 * GIB;

const MAX_ENTRIES: usize = 200_000;

pub fn report(session_id: &str) -> Option<String> {
    let info = MemInfo::read()?;
    if info.shmem < THRESHOLD_BYTES || session_id.is_empty() {
        return None;
    }
    let uid = fs::metadata("/proc/self").ok()?.uid();
    let dir = session_dir(Path::new(&format!("/tmp/claude-{uid}")), session_id)?;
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
        "This session's directory {} holds {size} in /tmp, which is RAM here (tmpfs, no \
         swap). Delete what the work no longer needs, such as build output and captures \
         already recorded, and put bulk output on local disk instead (for example \
         ~/code/<name>-out).",
        dir.display()
    ))
}

/// `<root>/<project>/<session_id>`, where the project directory is named
/// after the session's cwd.
fn session_dir(root: &Path, session_id: &str) -> Option<PathBuf> {
    fs::read_dir(root)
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
    let mut stack = vec![dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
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
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("claude-hooks-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn finds_the_session_under_any_project() {
        let root = scratch("find");
        fs::create_dir_all(root.join("-home-u-code-a/other-session")).unwrap();
        fs::create_dir_all(root.join("-home-u-code-b/abc-123/scratchpad")).unwrap();
        assert_eq!(
            session_dir(&root, "abc-123"),
            Some(root.join("-home-u-code-b/abc-123"))
        );
        assert_eq!(session_dir(&root, "missing"), None);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn sums_allocated_bytes_recursively() {
        let root = scratch("sum");
        fs::create_dir_all(root.join("a/b")).unwrap();
        fs::write(root.join("a/b/data"), vec![1u8; 64 * 1024]).unwrap();
        fs::write(root.join("top"), vec![1u8; 64 * 1024]).unwrap();
        let (bytes, complete) = allocated(&root);
        assert!(complete);
        assert!(bytes >= 128 * 1024, "{bytes}");
        fs::remove_dir_all(&root).unwrap();
    }
}
