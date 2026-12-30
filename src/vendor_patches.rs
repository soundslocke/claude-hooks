//! Find Composer patches that vendor/ does not hold.
//!
//! composer-patches 2 patches a package only while Composer installs or updates
//! it. A patch added or edited later is skipped by `composer install`, since the
//! package's version already matches, and nothing records that. A missing patch
//! once left a test suite in the infinite loop it was written to fix.
//!
//! So the patches in patches.lock.json are undone in memory, last to first, which
//! shows each one the files as it left them. One whose result is not there was
//! never applied, or was applied in another edition. Some patches cannot be
//! undone here: one fetched from a URL, one that renames or copies a file, changes
//! a symlink or a submodule, or has a quoted file name, and one with a patch tool
//! of its own, which may apply it loosely. Such a patch is not checked, nor are
//! those before it. A change to a binary file, a file's mode or an empty file is
//! not looked for either, as it has no lines, but the rest of its patch is.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs::read;
use std::ops::Range;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::slice::from_ref;

use serde_json::{from_slice, Value};

/// Packages that composer-patches never patches: itself and what it is built on.
const EXEMPT: &[&str] = &[
    "cweagans/composer-patches",
    "cweagans/composer-configurable-plugin",
];

/// What starts a line of git's own headers if the patch renames or copies a file,
/// and what ends one, its file mode, if it changes a symlink or a submodule.
const MOVES: &[&str] = &["rename from ", "copy from "];
const LINKS: &[&str] = &[" 120000", " 160000"];

/// How many ways to undo a change are tried, and how many that fit are followed.
/// There is more than one only where lines repeat.
const TRIES: usize = 64;
const TEXTS: usize = 8;

/// The lines of one hunk before and after it is applied.
#[derive(Default)]
struct Hunk {
    before: Vec<String>,
    after: Vec<String>,
    /// The index of the line it is at once applied.
    place: usize,
    /// Whether no unchanged line follows its last change.
    at_end: bool,
}

/// What a patch does to one file.
struct Change {
    path: PathBuf,
    hunks: Vec<Hunk>,
    deletes: bool,
}

/// The texts that the files the patches change may have had. That of an absent
/// file is empty.
type Files = HashMap<PathBuf, Vec<String>>;

/// One line per locked patch that is missing from its package. `roots` holds the
/// directories of the packages to check, by name.
pub fn unpatched(project: &Path, roots: &HashMap<String, PathBuf>) -> Vec<String> {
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
        let Some(root) = roots.get(package) else {
            continue;
        };
        if EXEMPT.contains(&package.as_str()) {
            continue;
        }
        // composer-patches drops a patch that repeats the URL or the content of an
        // earlier one.
        let mut seen = HashSet::new();
        let applied: Vec<&Value> = patches
            .as_array()
            .into_iter()
            .flatten()
            .filter(|patch| {
                let keys = ["url", "sha256"].map(|key| patch.get(key).and_then(Value::as_str));
                let new = !keys.iter().flatten().any(|key| seen.contains(key));
                if new {
                    seen.extend(keys.into_iter().flatten());
                }
                new
            })
            .collect();
        let mut files = Files::new();
        let mut missing: Vec<String> = applied
            .into_iter()
            .rev()
            .map_while(|patch| {
                if patch.pointer("/extra/freeform").is_some() {
                    return None;
                }
                let url = patch.get("url")?.as_str()?;
                let depth = patch.get("depth").and_then(Value::as_u64).unwrap_or(1);
                let text = decode(&read(project.join(url)).ok()?);
                Some((url, parse(&text, usize::try_from(depth).ok()?)?))
            })
            .filter(|(_, changes)| !changes.iter().rev().all(|c| c.undo(root, &mut files)))
            .map(|(url, _)| format!("{package}: {url} is not applied"))
            .collect();
        missing.reverse();
        lines.append(&mut missing);
    }
    lines
}

impl Change {
    /// Takes the change back out of `files`, which are read from `root` when
    /// first needed. Returns false, and leaves them alone, if it is not in them.
    fn undo(&self, root: &Path, files: &mut Files) -> bool {
        let texts = files
            .entry(self.path.clone())
            .or_insert_with(|| vec![decode(&read(root.join(&self.path)).unwrap_or_default())]);
        let mut undone: Vec<String> = texts.iter().flat_map(|t| self.originals(t)).collect();
        undone.truncate(TEXTS);
        let applied = !undone.is_empty();
        if applied {
            *texts = undone;
        }
        applied
    }

    /// The texts that `git apply` would have made `text` of. There are several if
    /// the lines that the change leaves also stand elsewhere.
    fn originals(&self, text: &str) -> Vec<String> {
        // If .gitattributes gives the file CRLF, `git apply` fits a patch without
        // it all the same, and writes every line back with it.
        let crlf = text.contains('\n')
            && text.matches("\r\n").count() == text.matches('\n').count()
            && !self.has_crlf();
        let end = if crlf { "\r\n" } else { "\n" };
        let ended = text.is_empty() || text.ends_with('\n');
        let lines: Vec<String> = text.split_terminator(end).map(str::to_string).collect();

        // The lines each hunk may have left. `git apply` never changes a line twice,
        // so no two hunks share one. Lines added or removed above the hunks move them
        // all alike, so the tries that put them most evenly off their places are kept.
        let mut tries: Vec<(usize, Vec<Range<usize>>)> = vec![(0, Vec::new())];
        let mut previous = 0;
        for hunk in &self.hunks {
            let spots = hunk.spots(&hunk.after, &lines);
            let mut longer = Vec::new();
            for (uneven, taken) in &tries {
                for spot in &spots {
                    let apart = |t: &Range<usize>| spot.end <= t.start || t.end <= spot.start;
                    if taken.iter().all(apart) {
                        let more = taken.last().map_or(0, |last| {
                            (last.start + hunk.place).abs_diff(spot.start + previous)
                        });
                        longer.push((uneven + more, taken, spot));
                    }
                }
            }
            longer.sort_by_key(|(uneven, ..)| *uneven);
            tries = longer
                .into_iter()
                .take(TRIES)
                .map(|(uneven, taken, spot)| (uneven, [taken, from_ref(spot)].concat()))
                .collect();
            previous = hunk.place;
        }

        let mut originals: Vec<String> = Vec::new();
        for (_, spots) in tries {
            if originals.len() == TEXTS {
                break;
            }
            let mut found: Vec<(Range<usize>, &Hunk)> =
                spots.into_iter().zip(&self.hunks).collect();
            found.sort_by_key(|(spot, _)| Reverse(spot.start));
            let mut undone = lines.clone();
            for (spot, hunk) in found {
                undone.splice(spot, hunk.before.iter().cloned());
            }
            // They are only a copy if `git apply` would have changed other lines.
            if self.redo(undone.clone()).as_ref() != Some(&lines) {
                continue;
            }
            let mut original = undone.join(end);
            // A blank last line would be lost without it.
            if undone.last().is_some_and(|last| ended || last.is_empty()) {
                original.push_str(end);
            }
            if !originals.contains(&original) {
                originals.push(original);
            }
        }
        originals
    }

    fn has_crlf(&self) -> bool {
        self.hunks
            .iter()
            .flat_map(|hunk| hunk.before.iter().chain(&hunk.after))
            .any(|line| line.ends_with('\r'))
    }

    /// `lines` with the change made where `git apply` would make it, or None if
    /// it does not fit.
    fn redo(&self, mut lines: Vec<String>) -> Option<Vec<String>> {
        // In the copy that hunks are looked up in, a line that is changed becomes
        // one that no hunk can hold, since none is changed twice.
        let mut open = lines.clone();
        for hunk in &self.hunks {
            let spot = hunk.spots(&hunk.before, &open).into_iter().next()?;
            open.splice(spot.clone(), hunk.after.iter().map(|_| "\n".to_string()));
            lines.splice(spot, hunk.after.iter().cloned());
        }
        Some(lines)
    }
}

impl Hunk {
    /// Where `part`, its lines before or after, stands in `lines`. The spot closest
    /// to its place, which `git apply` picks, comes first, and of two as close the
    /// later one.
    fn spots(&self, part: &[String], lines: &[String]) -> Vec<Range<usize>> {
        let mut spots: Vec<usize> = (0..=lines.len())
            .filter(|&at| self.fits(part, lines, at))
            .collect();
        spots.sort_by_key(|&at| (at.abs_diff(self.place), Reverse(at)));
        spots.into_iter().map(|at| at..at + part.len()).collect()
    }

    /// Whether `part`, the hunk's lines before or after, stands at index `at`
    /// of `lines`. Like `git apply`, holds a hunk at either end of the file to
    /// that end. Else one that only deletes lines there would match a file that
    /// still has them.
    fn fits(&self, part: &[String], lines: &[String], at: usize) -> bool {
        lines.get(at..).is_some_and(|rest| {
            rest.starts_with(part)
                && (self.place > 0 || at == 0)
                && (!self.at_end || rest.len() == part.len())
        })
    }
}

/// `bytes` as text with one character for each. Read as UTF-8, all bytes that are
/// not valid would look alike, and so would a file with and without a patch to them.
fn decode(bytes: &[u8]) -> String {
    bytes.iter().copied().map(char::from).collect()
}

/// The path whose bytes `decode` made `text` of.
fn encode(text: &str) -> PathBuf {
    let bytes = text.chars().filter_map(|c| u8::try_from(c).ok()).collect();
    PathBuf::from(OsString::from_vec(bytes))
}

/// The lines of `text`, which keep any carriage return. A patch may be there
/// only to remove those, and `git apply` compares them too.
fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.split_terminator('\n')
}

/// The changes in a unified diff, with `depth` leading directories dropped from
/// its paths, or None if it cannot be undone.
fn parse(text: &str, depth: usize) -> Option<Vec<Change>> {
    let text: Vec<&str> = lines(text).collect();
    let mut changes: Vec<Change> = Vec::new();
    // Whether the line is one of git's own headers, from `diff --git` to `+++`, or to
    // a blank line if no hunk follows. A commit message or a hunk header may hold
    // text that looks like one.
    let mut header = false;
    // Lines the current hunk still has to come, before and after. They tell a
    // removed line that starts with `--` from the header of the next file.
    let (mut before, mut after) = (0, 0);
    for (i, &line) in text.iter().enumerate() {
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
        } else if line.starts_with("diff --git ") {
            header = true;
        } else if line.is_empty() {
            header = false;
        } else if header
            && (LINKS.iter().any(|end| line.ends_with(end))
                || MOVES.iter().any(|start| line.starts_with(start)))
        {
            return None;
        } else if let Some((old, new)) = file_header(&text[i..]) {
            header = false;
            // Git quotes a file name that is not plain ASCII, and escapes it.
            if old.starts_with('"') || new.starts_with('"') {
                return None;
            }
            let (old, new) = (target(old, depth), target(new, depth));
            let deletes = new.is_none();
            let path = match (old, new) {
                // `git apply` takes `W.php` to `W.php.new` as a change to `W.php`.
                (Some(old), Some(new)) if new.starts_with(old) => old,
                (old, new) => new.or(old)?,
            };
            changes.push(Change {
                path: encode(path),
                hunks: Vec::new(),
                deletes,
            });
        } else if let Some((start, old, new)) = hunk_header(line) {
            let Some(change) = changes.last_mut() else {
                continue;
            };
            change.hunks.push(Hunk {
                place: start.saturating_sub(1),
                ..Hunk::default()
            });
            (before, after) = (old, new);
        }
    }
    // `git apply` deletes files before it writes the others, so one that a patch
    // changes and then deletes stays as the change has it.
    let void: Vec<bool> = changes
        .iter()
        .enumerate()
        .map(|(i, change)| {
            let same = |other: &Change| other.path == change.path;
            change.deletes && changes[..i].iter().any(same) && !changes[i + 1..].iter().any(same)
        })
        .collect();
    let mut void = void.into_iter();
    changes.retain(|_| void.next() == Some(false));
    Some(changes)
}

/// The old and new names in the file header that `lines` start with, if any. Like
/// `git apply`, takes one only with a hunk right after it, since a commit message
/// may hold a line that looks like either half.
fn file_header<'a>(lines: &[&'a str]) -> Option<(&'a str, &'a str)> {
    let [old, new, hunk, ..] = lines else {
        return None;
    };
    hunk_header(hunk)?;
    Some((old.strip_prefix("--- ")?, new.strip_prefix("+++ ")?))
}

/// The path in a file header, or None for /dev/null.
fn target(header: &str, depth: usize) -> Option<&str> {
    // `diff` puts a timestamp after a tab.
    let path = header.split('\t').next()?.trim_ascii_end();
    if path == "/dev/null" {
        return None;
    }
    path.splitn(depth + 1, '/').nth(depth)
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
