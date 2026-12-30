//! Find Composer patches that vendor/ does not hold.
//!
//! composer-patches 2 patches a package only while Composer installs or updates
//! it. A patch added or edited later is skipped by `composer install`, since the
//! package's version already matches, and nothing records that. A missing patch
//! once left a test suite in the infinite loop it was written to fix.
//!
//! So each hunk of each patch in patches.lock.json is looked up in the file it
//! changes. Finding the result means it was applied, finding the original means
//! it was not. Finding neither means another edition of the patch was applied,
//! unless a second patch also changes the file and may have rewritten the lines.
//! Patches fetched from a URL are not checked.

use std::collections::HashMap;
use std::fs::read;
use std::path::{Path, PathBuf};

use serde_json::{from_slice, Value};

/// The lines of one hunk before and after it is applied.
#[derive(Default)]
struct Hunk {
    before: Vec<String>,
    after: Vec<String>,
}

/// One file a patch changes. A missing path means the patch creates or deletes
/// the file.
struct Change {
    from: Option<PathBuf>,
    to: Option<PathBuf>,
    hunks: Vec<Hunk>,
}

#[derive(PartialEq)]
enum State {
    Applied,
    Missing,
    Unclear,
}

/// One line per locked patch that vendor/ lacks. Packages in `skip` are left
/// out, as are those not installed.
pub fn unpatched(project: &Path, skip: &[String]) -> Vec<String> {
    let Some(lock) = read(project.join("patches.lock.json"))
        .ok()
        .and_then(|bytes| from_slice::<Value>(&bytes).ok())
    else {
        return Vec::new();
    };
    let Some(packages) = lock.get("patches").and_then(Value::as_object) else {
        return Vec::new();
    };

    let mut lines = Vec::new();
    for (package, patches) in packages {
        let root = project.join("vendor").join(package);
        if skip.contains(package) || !root.is_dir() {
            continue;
        }
        let patches: Vec<(&str, Vec<Change>)> = patches
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|patch| {
                let url = patch.get("url")?.as_str()?;
                let depth = patch.get("depth").and_then(Value::as_u64).unwrap_or(1);
                let text = read(project.join(url)).ok()?;
                let text = String::from_utf8_lossy(&text);
                Some((url, parse(&text, usize::try_from(depth).ok()?)))
            })
            .collect();

        let mut touched: HashMap<&Path, usize> = HashMap::new();
        for change in patches.iter().flat_map(|(_, changes)| changes) {
            if let Some(path) = change.path() {
                *touched.entry(path).or_default() += 1;
            }
        }
        for (url, changes) in &patches {
            let states: Vec<State> = changes
                .iter()
                .map(|change| match change.state(&root) {
                    State::Unclear if change.path().is_some_and(|p| touched[p] > 1) => {
                        State::Applied
                    }
                    state => state,
                })
                .collect();
            if states.contains(&State::Missing) {
                lines.push(format!("{package}: {url} is not applied"));
            } else if states.contains(&State::Unclear) {
                lines.push(format!("{package}: {url} is applied in another edition"));
            }
        }
    }
    lines
}

impl Change {
    fn path(&self) -> Option<&Path> {
        self.to.as_deref().or(self.from.as_deref())
    }

    fn state(&self, root: &Path) -> State {
        let Some(path) = self.path() else {
            return State::Applied;
        };
        let Ok(bytes) = read(root.join(path)) else {
            return match (&self.from, &self.to) {
                (_, None) => State::Applied,
                (None, _) => State::Missing,
                _ => State::Unclear,
            };
        };
        if self.to.is_none() {
            return State::Missing;
        }
        let text = String::from_utf8_lossy(&bytes);
        let lines: Vec<&str> = text.lines().collect();
        let holds = |part: &[String]| {
            part.is_empty() || lines.windows(part.len()).any(|window| window == part)
        };
        let mut state = State::Applied;
        for hunk in &self.hunks {
            if holds(&hunk.after) {
                continue;
            }
            if !hunk.before.is_empty() && holds(&hunk.before) {
                return State::Missing;
            }
            state = State::Unclear;
        }
        state
    }
}

/// The changes in a unified diff, with `depth` leading directories dropped from
/// its paths.
fn parse(text: &str, depth: usize) -> Vec<Change> {
    let mut changes: Vec<Change> = Vec::new();
    let mut from = None;
    // Lines the current hunk still has to come, before and after. They tell a
    // removed line that starts with `--` from the header of the next file.
    let (mut before, mut after) = (0, 0);
    for line in text.lines() {
        if before > 0 || after > 0 {
            let Some(hunk) = changes.last_mut().and_then(|c| c.hunks.last_mut()) else {
                break;
            };
            let mut rest = line.chars();
            let mark = rest.next();
            let rest = rest.as_str();
            if mark == Some('\\') {
                continue;
            }
            if mark != Some('+') {
                hunk.before.push(rest.to_string());
                before = usize::saturating_sub(before, 1);
            }
            if mark != Some('-') {
                hunk.after.push(rest.to_string());
                after = usize::saturating_sub(after, 1);
            }
        } else if let Some(path) = line.strip_prefix("--- ") {
            from = target(path, depth);
        } else if let Some(path) = line.strip_prefix("+++ ") {
            changes.push(Change {
                from: from.take(),
                to: target(path, depth),
                hunks: Vec::new(),
            });
        } else if let Some((old, new)) = hunk_sizes(line) {
            let Some(change) = changes.last_mut() else {
                continue;
            };
            change.hunks.push(Hunk::default());
            (before, after) = (old, new);
        }
    }
    changes
}

/// The path in a file header, or None for /dev/null.
fn target(header: &str, depth: usize) -> Option<PathBuf> {
    // `diff` puts a timestamp after a tab.
    let path = header.split('\t').next()?.trim_end();
    (path != "/dev/null").then(|| Path::new(path).components().skip(depth).collect())
}

/// The line counts in `@@ -1,7 +1,8 @@`. A count left out is 1.
fn hunk_sizes(line: &str) -> Option<(usize, usize)> {
    let mut ranges = line.strip_prefix("@@ -")?.split(' ');
    let size = |range: &str| match range.split_once(',') {
        Some((_, count)) => count.parse().ok(),
        None => Some(1),
    };
    Some((
        size(ranges.next()?)?,
        size(ranges.next()?.strip_prefix('+')?)?,
    ))
}
