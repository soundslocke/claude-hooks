//! Never let a branch track a remote branch of another name.
//!
//! `git checkout -b feature origin/main` (and the switch, branch and
//! `worktree add` equivalents) sets branch.feature.merge to origin/main, so
//! the prompt shows `feature:main`, a bare `git push` targets main, and
//! `git status` reports ahead/behind against main. The same mistake arrives
//! via --track, --set-upstream-to and `git push -u` with a mismatched refspec.
//!
//! Remote names and the current branch are read straight from the .git
//! directory so no git process is spawned. A line that cannot be parsed is
//! allowed, and so is a push or upstream change on a branch not known.

use std::collections::{HashMap, HashSet};
use std::env::current_dir;
use std::fs::read_to_string;
use std::path::{Path, PathBuf};

use crate::payload::Payload;
use crate::script::{launch, locate, plain, scripts, takes_next};

/// The subcommands that can set an upstream or change the current branch.
const SUBCOMMANDS: &[&str] = &["checkout", "switch", "branch", "push", "worktree"];

/// Git's own options that take the next word as their value.
const GLOBAL_VALUES: &[&str] = &["-C", "-c", "--git-dir", "--work-tree", "--namespace"];

/// `git branch` options that leave it creating a branch. Any other makes it
/// list, delete, move or copy.
const BRANCH_CREATES: &[&str] = &[
    "-f",
    "-t",
    "-q",
    "--force",
    "--track",
    "--no-track",
    "--quiet",
    "--create-reflog",
];

pub fn check(payload: &Payload) -> Option<String> {
    let command = &payload.command;
    if !command.contains("git") || !SUBCOMMANDS.iter().any(|s| command.contains(s)) {
        return None;
    }
    let problems = find_problems(command, &payload.cwd, HashMap::new());
    if problems.is_empty() {
        return None;
    }
    Some(format!(
        "Branch would track the wrong upstream:\n{}",
        problems
            .iter()
            .map(|p| format!("  - {p}"))
            .collect::<Vec<_>>()
            .join("\n")
    ))
}

/// A git command past its global options.
pub struct Git<'a> {
    pub subcommand: &'a str,
    pub args: &'a [&'a str],
    /// The directory it runs in.
    pub dir: PathBuf,
}

/// `words`, run from `dir`, as a git command if that is what they launch.
pub fn git<'a>(words: &'a [&'a str], dir: &Path) -> Option<Git<'a>> {
    let args = launch(words).filter(|l| l.name == "git")?.args;
    let mut dir = dir.to_path_buf();
    let mut at = 0;
    while args.get(at)?.starts_with('-') {
        if args[at] == "-C" {
            dir = locate(args.get(at + 1)?, &dir);
        }
        at += if GLOBAL_VALUES.contains(&args[at]) {
            2
        } else {
            1
        };
    }
    Some(Git {
        subcommand: args[at],
        args: &args[at + 1..],
        dir,
    })
}

/// Whether `git` only creates a branch where the checkout already is.
pub fn stays(git: &Git) -> bool {
    created(git).is_some_and(|created| created.start_point.is_none())
}

/// What the guard needs to know about the repository a command runs in.
struct Repo {
    remotes: HashSet<String>,
    /// Empty when it is not known.
    current_branch: String,
}

impl Repo {
    fn discover(cwd: &Path) -> Repo {
        let fallback = Repo {
            remotes: HashSet::from(["origin".to_string()]),
            current_branch: String::new(),
        };
        let Some(git_dir) = find_git_dir(cwd) else {
            return fallback;
        };

        // A worktree's gitdir holds HEAD; its config lives in the common dir.
        let common_dir = read_to_string(git_dir.join("commondir"))
            .map(|rel| git_dir.join(rel.trim()))
            .unwrap_or_else(|_| git_dir.clone());

        let remotes: HashSet<String> = read_to_string(common_dir.join("config"))
            .unwrap_or_default()
            .lines()
            .filter_map(|line| {
                line.trim()
                    .strip_prefix("[remote \"")
                    .and_then(|rest| rest.strip_suffix("\"]"))
                    .map(str::to_string)
            })
            .collect();

        let current_branch = read_to_string(git_dir.join("HEAD"))
            .ok()
            .and_then(|head| {
                head.trim()
                    .strip_prefix("ref: refs/heads/")
                    .map(str::to_string)
            })
            .unwrap_or_default();

        Repo {
            remotes: if remotes.is_empty() {
                fallback.remotes
            } else {
                remotes
            },
            current_branch,
        }
    }
}

fn find_git_dir(start: &Path) -> Option<PathBuf> {
    let mut dir = if start.as_os_str().is_empty() {
        current_dir().ok()?
    } else if start.is_dir() {
        start.to_path_buf()
    } else {
        // Named by a variable, or made by this command line.
        return None;
    };
    loop {
        let candidate = dir.join(".git");
        if candidate.is_dir() {
            return Some(candidate);
        }
        if candidate.is_file() {
            let pointer = read_to_string(&candidate).ok()?;
            let target = pointer.trim().strip_prefix("gitdir:")?.trim();
            let path = Path::new(target);
            return Some(if path.is_absolute() {
                path.to_path_buf()
            } else {
                dir.join(path)
            });
        }
        dir = dir.parent()?.to_path_buf();
    }
}

/// Whether `branch` is a branch's name, rather than a commit reached from one,
/// as in `main~1`, or a name known only at runtime.
fn is_known(branch: &str) -> bool {
    !branch.is_empty() && !branch.contains(['~', '^', '$']) && !branch.contains("@{")
}

fn split_remote_ref<'a>(
    reference: &'a str,
    remotes: &HashSet<String>,
) -> Option<(&'a str, &'a str)> {
    let reference = reference.strip_prefix("refs/remotes/").unwrap_or(reference);
    let (remote, branch) = reference.split_once('/')?;
    (remotes.contains(remote) && is_known(branch)).then_some((remote, branch))
}

/// What is wrong with each git command in `command`. `repos` holds the
/// repository of each directory seen so far, and one not in it is read from
/// disk.
fn find_problems(command: &str, cwd: &str, mut repos: HashMap<PathBuf, Repo>) -> Vec<String> {
    let Ok(scripts) = scripts(command, cwd) else {
        return Vec::new();
    };
    let mut problems = Vec::new();
    for script in &scripts {
        for (command, dir) in script.commands.iter().zip(&script.dirs) {
            let words = plain(command);
            let Some(git) = git(&words, dir).filter(|g| SUBCOMMANDS.contains(&g.subcommand)) else {
                continue;
            };
            let repo = repos
                .entry(git.dir.clone())
                .or_insert_with(|| Repo::discover(&git.dir));
            let created = created(&git);
            problems.extend(match git.subcommand {
                "push" => check_push(git.args, repo),
                "branch" if git.args.iter().any(|a| is_set_upstream_flag(a)) => {
                    check_set_upstream(git.args, repo)
                }
                _ => created
                    .as_ref()
                    .and_then(|branch| check_create(branch, &repo.remotes)),
            });
            // What a plain `checkout x` names may be a file, so the branch
            // after one is not known.
            if matches!(git.subcommand, "checkout" | "switch") {
                repo.current_branch = created.map_or_else(String::new, |b| b.name.to_string());
            }
        }
    }
    problems
}

fn is_set_upstream_flag(arg: &str) -> bool {
    arg == "-u" || arg == "--set-upstream-to" || arg.starts_with("--set-upstream-to=")
}

/// A branch a command creates.
struct Created<'a> {
    name: &'a str,
    /// The command up to the name, such as `checkout -b `.
    creates: String,
    /// The path `worktree add` takes before the start point.
    path: Option<&'a str>,
    start_point: Option<&'a str>,
    no_track: bool,
}

/// checkout -b / switch -c / worktree add -b / branch <name>, each with an
/// optional start point.
fn created<'a>(git: &Git<'a>) -> Option<Created<'a>> {
    let flags: &[&str] = match git.subcommand {
        "checkout" | "worktree" => &["-b", "-B"],
        "switch" => &["-c", "-C", "--create", "--force-create"],
        "branch" => &[],
        _ => return None,
    };

    let mut positional: Vec<&str> = Vec::new();
    let mut named: Option<(&str, &str)> = None;
    let mut no_track = false;
    let mut args = git.args.iter().copied();
    while let Some(arg) = args.next() {
        if arg == "--no-track" {
            no_track = true;
        } else if takes_next(arg, flags) {
            named = args.next().map(|name| (arg, name));
        } else if !arg.starts_with('-') {
            positional.push(arg);
        } else if git.subcommand == "branch"
            && !BRANCH_CREATES.contains(&arg.split('=').next().unwrap_or(arg))
        {
            return None;
        }
    }

    let mut positional = positional.into_iter();
    let (name, creates) = match (git.subcommand, named) {
        ("branch", _) => (positional.next()?, "branch ".to_string()),
        ("worktree", Some((flag, name))) => {
            positional.next().filter(|sub| *sub == "add")?;
            (name, format!("worktree add {flag} "))
        }
        (subcommand, Some((flag, name))) => (name, format!("{subcommand} {flag} ")),
        (_, None) => return None,
    };
    let path = if git.subcommand == "worktree" {
        positional.next()
    } else {
        None
    };
    Some(Created {
        name,
        creates,
        path,
        start_point: positional.next(),
        no_track,
    })
}

fn check_create(created: &Created, remotes: &HashSet<String>) -> Option<String> {
    let Created { name, creates, .. } = created;
    let start_point = created.start_point.filter(|_| !created.no_track)?;
    let (remote, branch) = split_remote_ref(start_point, remotes)?;
    if branch == *name {
        return None;
    }
    let path = created.path.map(|p| format!("{p} ")).unwrap_or_default();
    Some(format!(
        "`{name}` would track {remote}/{branch}: git sets the upstream whenever a\n  \
         branch starts from a remote-tracking ref. Use:\n    \
         git {creates}{name} --no-track {path}{start_point}"
    ))
}

/// branch --set-upstream-to=<ref> / -u <ref> [<branch>].
fn check_set_upstream(args: &[&str], repo: &Repo) -> Option<String> {
    let mut target: Option<&str> = None;
    let mut positional: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i];
        if let Some(value) = arg.strip_prefix("--set-upstream-to=") {
            target = Some(value);
        } else if arg == "-u" || arg == "--set-upstream-to" {
            i += 1;
            target = args.get(i).copied();
        } else if !arg.starts_with('-') {
            positional.push(arg);
        }
        i += 1;
    }

    let (remote, branch) = split_remote_ref(target?, &repo.remotes)?;
    let local = positional.first().copied().unwrap_or(&repo.current_branch);
    if local.is_empty() || branch == local {
        return None;
    }
    Some(format!(
        "`{local}` would track {remote}/{branch}. A branch's upstream must be its own\n  \
         remote counterpart ({remote}/{local}), or nothing until it is first pushed."
    ))
}

fn branch_name(reference: &str) -> &str {
    reference.strip_prefix("refs/heads/").unwrap_or(reference)
}

/// push -u/--set-upstream <remote> <refspec> with a mismatched destination.
fn check_push(args: &[&str], repo: &Repo) -> Option<String> {
    if !args.iter().any(|a| *a == "-u" || *a == "--set-upstream") {
        return None;
    }
    let positional: Vec<&str> = args
        .iter()
        .copied()
        .filter(|a| !a.starts_with('-'))
        .collect();
    if positional.len() < 2 || !repo.remotes.contains(positional[0]) {
        return None;
    }
    let remote = positional[0];
    let local = repo.current_branch.as_str();
    if local.is_empty() {
        return None;
    }
    for refspec in &positional[1..] {
        let (src, dst) = match refspec.split_once(':') {
            Some((src, dst)) => (branch_name(src), Some(branch_name(dst))),
            None => (*refspec, None),
        };
        let src = if src.is_empty() || src == "HEAD" {
            local
        } else {
            src
        };
        let dst = dst.unwrap_or(src);
        if dst != src && is_known(dst) && is_known(src) {
            return Some(format!(
                "`push -u` would make `{local}` track {remote}/{dst}. Push a branch to\n  \
                 its own name: git push -u {remote} {local}"
            ));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo() -> Repo {
        Repo {
            remotes: HashSet::from(["origin".to_string()]),
            current_branch: "fix-widget".to_string(),
        }
    }

    /// The problems with `command` run in `repo`.
    fn problems(command: &str, repo: Repo) -> Vec<String> {
        find_problems(command, "/w", HashMap::from([(PathBuf::from("/w"), repo)]))
    }

    fn denied(command: &str) -> bool {
        !problems(command, repo()).is_empty()
    }

    #[test]
    fn denies_branches_created_from_another_remote_branch() {
        assert!(denied("git checkout -b fix-x origin/main"));
        assert!(denied(
            "git fetch origin -q && git checkout -b fix-x origin/main 2>&1 | tail -2"
        ));
        assert!(denied("git switch -c fix-x origin/main"));
        assert!(denied("git branch fix-x origin/main"));
        assert!(denied("git checkout --track origin/main -b fix-x"));
        assert!(denied("git checkout -b fix-x refs/remotes/origin/main"));
        assert!(denied("git switch --create fix-x origin/main"));
        assert!(denied("git -C /w -c k=v checkout -b fix-x origin/main"));
        assert!(denied("git worktree add -b fix-x ../dir origin/main"));
    }

    #[test]
    fn allows_branch_commands_that_create_nothing() {
        assert!(!denied("git branch -r --contains abc123 origin/main"));
        assert!(!denied("git branch -dr origin/a origin/b"));
    }

    #[test]
    fn allows_no_track_local_start_points_and_same_name() {
        assert!(!denied("git checkout -b fix-x --no-track origin/main"));
        assert!(!denied("git switch -c fix-x --no-track origin/main"));
        assert!(!denied("git branch --no-track fix-x origin/main"));
        assert!(!denied("git checkout -b fix-x origin/fix-x"));
        assert!(!denied("git checkout -b fix-x"));
        assert!(!denied("git checkout -b fix-x main"));
        assert!(!denied("git checkout main"));
        assert!(!denied("git status"));
    }

    #[test]
    fn denies_set_upstream_to_another_branch() {
        assert!(denied("git branch --set-upstream-to=origin/main"));
        assert!(denied("git branch -u origin/main fix-x"));
        assert!(!denied("git branch -u origin/fix-widget"));
        assert!(!denied("git branch --unset-upstream"));
    }

    #[test]
    fn denies_push_u_with_mismatched_destination() {
        assert!(denied("git push -u origin HEAD:main"));
        assert!(denied("git push --set-upstream origin fix-widget:main"));
        assert!(!denied("git push -u origin fix-widget"));
        assert!(!denied("git push -u origin HEAD"));
        assert!(!denied("git push -u origin main"));
        assert!(!denied("git push origin fix-widget"));
        assert!(!denied("git push -u origin HEAD:refs/heads/fix-widget"));
    }

    #[test]
    fn follows_the_branch_through_the_line() {
        assert!(!denied("git checkout -b x && git push -u origin HEAD:x"));
        assert!(denied("git checkout -b x && git push -u origin HEAD:y"));
        assert!(!denied("git checkout x && git branch -u origin/x"));
    }

    #[test]
    fn ignores_git_inside_quoted_strings() {
        assert!(!denied("echo \"git checkout -b foo origin/main\""));
    }

    #[test]
    fn suggests_the_no_track_form() {
        let found = problems("git checkout -b fix-x origin/main", repo());
        assert!(found[0].contains("git checkout -b fix-x --no-track origin/main"));
        let found = problems("git worktree add -b x ../dir origin/main", repo());
        assert!(found[0].contains("git worktree add -b x --no-track ../dir origin/main"));
    }

    #[test]
    fn unknown_remote_is_not_a_remote_ref() {
        let repo = || Repo {
            remotes: HashSet::from(["upstream".to_string()]),
            current_branch: String::new(),
        };
        assert!(problems("git checkout -b x origin/main", repo()).is_empty());
        assert!(!problems("git checkout -b x upstream/main", repo()).is_empty());
    }
}
