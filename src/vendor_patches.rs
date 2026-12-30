//! Find Composer patches that vendor/ does not hold.
//!
//! composer-patches 2 patches a package only while Composer installs or updates
//! it. A patch added or edited later is skipped by `composer install`, since the
//! package's version already matches, and nothing records that. A missing patch
//! once left a test suite in the infinite loop it was written to fix.
//!
//! So the patches in patches.lock.json are undone in memory, last to first, which
//! shows each one the files as it left them. One whose result is not there was
//! never applied, or was applied in another edition. Patches fetched from a URL
//! are not checked.

use std::collections::HashMap;
use std::fs::read;
use std::path::{Path, PathBuf};

use serde_json::{from_slice, Value};

/// The lines of one hunk before and after it is applied, and the line it is at
/// afterwards.
struct Hunk {
    line: usize,
    before: Vec<String>,
    after: Vec<String>,
    /// Whether no unchanged line follows its last change.
    at_end: bool,
}

/// The lines of the files the patches change, or None for one that is absent.
type Files = HashMap<PathBuf, Option<Vec<String>>>;

/// One file a patch changes. A missing path means the patch creates or deletes
/// the file.
struct Change {
    from: Option<PathBuf>,
    to: Option<PathBuf>,
    hunks: Vec<Hunk>,
}

/// One line per locked patch that vendor/ lacks. Packages in `skip` are left
/// out, as are those not installed, which without installed.json is all of them.
pub fn unpatched(project: &Path, skip: &[String]) -> Vec<String> {
    if !project.join("vendor/composer/installed.json").is_file() {
        return Vec::new();
    }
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

        let mut files = Files::new();
        let mut missing: Vec<String> = patches
            .iter()
            .rev()
            .filter(|(_, changes)| !changes.iter().rev().all(|c| c.undo(&root, &mut files)))
            .map(|(url, _)| format!("{package}: {url} is not applied"))
            .collect();
        missing.reverse();
        lines.append(&mut missing);
    }
    lines
}

impl Change {
    /// Takes the change back out of `files`, which are read from `root` when
    /// first needed. Returns false, leaving them alone, if it is not in them.
    fn undo(&self, root: &Path, files: &mut Files) -> bool {
        for path in [&self.from, &self.to].into_iter().flatten() {
            if !files.contains_key(path) {
                let lines = read(root.join(path)).ok().map(|bytes| {
                    let text = String::from_utf8_lossy(&bytes);
                    text.lines().map(str::to_string).collect()
                });
                files.insert(path.clone(), lines);
            }
        }
        let mut lines = match (&self.from, &self.to) {
            (_, Some(to)) => match &files[to] {
                Some(lines) => lines.clone(),
                None => return false,
            },
            (Some(from), None) if files[from].is_some() => return false,
            _ => Vec::new(),
        };
        for hunk in self.hunks.iter().rev() {
            // The closest match, as `git apply` picks. Like it, hold a hunk at
            // either end of the file to that end. Else one that only deletes
            // lines there would match a file that still has them.
            let found = (0..=lines.len())
                .filter(|&at| lines[at..].starts_with(&hunk.after))
                .filter(|&at| hunk.line > 1 || at == 0)
                .filter(|&at| !hunk.at_end || at + hunk.after.len() == lines.len())
                .min_by_key(|at| hunk.line.abs_diff(at + 1));
            let Some(at) = found else {
                return false;
            };
            lines.splice(at..at + hunk.after.len(), hunk.before.iter().cloned());
        }
        if let Some(to) = &self.to {
            files.insert(to.clone(), None);
        }
        if let Some(from) = &self.from {
            files.insert(from.clone(), Some(lines));
        }
        true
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
            hunk.at_end = matches!(mark, Some('+' | '-'));
        } else if let Some(path) = line.strip_prefix("--- ") {
            from = target(path, depth);
        } else if let Some(path) = line.strip_prefix("+++ ") {
            changes.push(Change {
                from: from.take(),
                to: target(path, depth),
                hunks: Vec::new(),
            });
        } else if let Some((start, old, new)) = hunk_header(line) {
            let Some(change) = changes.last_mut() else {
                continue;
            };
            change.hunks.push(Hunk {
                line: start,
                before: Vec::new(),
                after: Vec::new(),
                at_end: false,
            });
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

/// The line a hunk is at once applied, and its line counts before and after:
/// 9, 7 and 8 in `@@ -5,7 +9,8 @@`. A count left out is 1.
fn hunk_header(line: &str) -> Option<(usize, usize, usize)> {
    let mut ranges = line.strip_prefix("@@ -")?.split(' ');
    let range = |text: &str| {
        let (start, count) = text.split_once(',').unwrap_or((text, "1"));
        Some((start.parse().ok()?, count.parse().ok()?))
    };
    let (_, before): (usize, usize) = range(ranges.next()?)?;
    let (start, after) = range(ranges.next()?.strip_prefix('+')?)?;
    Some((start, before, after))
}
