//! Deny PHP test and migration runs while vendor/ lags composer.lock.
//!
//! A pull or merge that changes composer.lock leaves vendor/ on the old
//! versions, and tests or migrations that need the new ones fail in ways that
//! hide the cause. Comparing the lock with vendor/composer/installed.json names
//! it before the run starts. So does looking for the project's Composer patches,
//! which an install leaves out of a package it has no reason to touch. The command
//! that restores them succeeds even when it fails, so it may not share a line with
//! the run. Nor may a git command before it that changes the checkout, since the
//! files are compared as they are before the line starts.
//!
//! The project is the nearest directory holding composer.lock, looking up from
//! where the run starts or from the `artisan` it names. A missing
//! installed.json counts as nothing installed. A lock that cannot be read, an
//! installed.json that is not valid, a line the lexer cannot follow and a
//! directory only known at runtime all pass silently.

use std::collections::HashMap;
use std::fs::read;
use std::path::{Path, PathBuf};

use serde_json::{from_slice, Value};

use crate::branch_upstream::{created, git, Git};
use crate::payload::Payload;
use crate::script::{in_order, is_partial, launch, locate, plain, scripts, takes_next, Launch};
use crate::shell::{basename, unversioned, Command};
use crate::vendor_patches::unpatched;

/// Drifted packages listed in the reason before the rest are summarized.
const SHOWN: usize = 5;

/// Composer subcommands that bring vendor/ in line with the lock.
const INSTALLS: &[&str] = &["install", "i", "update", "u"];
/// The plugin that applies the project's patches.
const PATCHER: &str = "cweagans/composer-patches";
/// Short names of composer-patches' `patches-relock` and `patches-repatch`.
const PATCH_ALIASES: &[&str] = &["prl", "prp"];

/// The files that a run is judged by.
const LOCKS: &[&str] = &["composer.lock", "patches.lock.json"];

const DENY: &str = "DENIED: vendor/ is out of sync with composer.lock.";
const DENY_UNPATCHED: &str = "DENIED: vendor/ lacks patches this project applies to its packages.";

const DENY_CHAINED: &str =
    "DENIED: a Composer patch command and a test or migration run on one line.

Run them as two commands, the patch command first. `composer patches-repatch`
exits 0 even when it fails, so `&&` does not stop the run after it. As a command
of its own, that run is checked against what the patch command left in vendor/.";

const DENY_MOVED: &str =
    "DENIED: a test or migration run after a git command that changes the checkout, on
one line.

Run them as separate commands, the git command first. A pull, merge or checkout can
bring in another composer.lock or a new patch, which vendor/ does not have yet.
This guard looks at the files before the line starts, so it cannot see that. As a
command of its own, the run is checked against the new files. If vendor/ is behind
them, the denial then says what to run.";

const ADVICE: &str = "Run `composer install` in that directory first. It installs exactly what the
lock pins and changes no dependency. A merge, pull or checkout that changes
composer.lock leaves vendor/ behind, and code or migrations that expect the new
versions then fail. A test suite that rebuilds its database per test retries the
failing migration every time, so the run looks hung rather than failing fast.";

const REPATCH_ADVICE: &str =
    "Run `composer patches-repatch` in that directory first, as a command of its own.
It reinstalls the patched packages with every patch in patches.lock.json, then
runs `composer install`. An install alone is not enough: it patches only a
package it installs or updates, so it skips a patch that is newer than the
package. Code that relies on the patch then fails, or hangs if the patch fixes a
loop.

If a patch file was edited and patches.lock.json was not updated since, run
`composer patches-relock` before it, or the old edition is applied again. If the
patch was written for a newer version of its package, run
`composer update <package>` instead, also as a command of its own: a repatch puts
back the locked version, which the patch does not fit. If Composer does not know
the `patches-` commands, run `composer install` first: it installs the plugin
that adds them.";

pub fn check(payload: &Payload) -> Option<String> {
    let command = &payload.command;
    // Cheap substring test first; nearly every command skips the parsing.
    if !["artisan", "pest", "phpunit", "paratest"]
        .iter()
        .any(|word| command.contains(word))
    {
        return None;
    }

    // The installs and updates on the line so far: the directory of each, if it is
    // known, and whether it covers dev packages.
    let mut installs: Vec<(Option<PathBuf>, bool)> = Vec::new();
    // What git commands on the line may have changed so far, each with the
    // repository it is in.
    let mut moved: Vec<(PathBuf, PathBuf)> = Vec::new();
    let scripts = scripts(command, &payload.cwd).ok()?;
    let repatches = scripts
        .iter()
        .flat_map(|s| &s.commands)
        .any(is_patch_command);
    for (command, dir) in in_order(&scripts) {
        let words = plain(command);
        if let Some(git) = git(&words, dir) {
            if let Some(repository) = repository_of(&git.dir) {
                let paths = changed(&git, &repository).into_iter();
                moved.extend(paths.map(|path| (repository.clone(), path)));
            }
        }
        let Some(run) = launch(&words) else {
            continue;
        };
        if let Some(args) = composer_args(&run) {
            if args.iter().any(|a| INSTALLS.contains(a)) {
                let no_dev = args.contains(&"--no-dev") || words.contains(&"COMPOSER_NO_DEV=1");
                let dir = working_dir(command, args, dir);
                // Without plugins, composer-patches does not patch what the
                // install adds. The run has to wait for one that does.
                let bare = args.contains(&"--no-plugins")
                    && dir
                        .as_deref()
                        .and_then(project_of)
                        .is_some_and(|p| patches(&p, !no_dev));
                if !bare {
                    installs.push((dir, !no_dev));
                }
            }
        }
        // From the program as written, which holds its directory.
        let run = &words[words.len() - run.args.len() - 1..];
        let Some(project) = runner_base(run, dir).and_then(|base| project_of(&base)) else {
            continue;
        };
        if repatches {
            return Some(DENY_CHAINED.to_string());
        }
        let repository = repository_of(&project);
        let judged_by = |(changed, path): &(PathBuf, PathBuf)| {
            repository.as_ref() == Some(changed)
                && LOCKS
                    .iter()
                    .any(|lock| project.join(lock).starts_with(path))
        };
        if moved.iter().any(judged_by) {
            return Some(DENY_MOVED.to_string());
        }
        // One in a directory only known at runtime may be for this project.
        let install = installs
            .iter()
            .rev()
            .find(|(dir, _)| match dir {
                Some(dir) => project_of(dir).as_ref() == Some(&project),
                None => true,
            })
            .map(|&(_, dev)| dev);
        let Some((drifted, current)) = drift(&project, install) else {
            continue;
        };
        // An install patches the packages it changes, so only the others
        // can be left without a patch. One the line deletes or reinstalls
        // is not excused: it gets the old edition of a patch that was
        // edited and not relocked.
        let missing = unpatched(&project, &current);
        let drifted = if install.is_some() {
            Vec::new()
        } else {
            drifted
        };
        if !drifted.is_empty() || !missing.is_empty() {
            return Some(denial(&project, missing, drifted));
        }
    }
    None
}

/// What `git` may change in the checkout of `repository`: all of it, or the paths
/// that a `git checkout` of files names.
fn changed(git: &Git, repository: &Path) -> Vec<PathBuf> {
    let modes = ["--hard", "--keep", "--merge"];
    let restored = match git.subcommand {
        "pull" | "merge" | "rebase" => Vec::new(),
        "reset" if modes.iter().any(|mode| git.args.contains(mode)) => Vec::new(),
        "checkout" | "switch" => match created(git) {
            // The new branch starts where the checkout already is.
            Some(branch) if branch.start_point.is_none() => return Vec::new(),
            None if git.subcommand == "checkout" => restored(git, repository),
            _ => Vec::new(),
        },
        _ => return Vec::new(),
    };
    if restored.is_empty() {
        return vec![repository.to_path_buf()];
    }
    restored
}

/// The paths that a `git checkout` names, past any symlinks. None if it names only
/// a branch or a commit.
fn restored(git: &Git, repository: &Path) -> Vec<PathBuf> {
    let dashes = git.args.iter().position(|a| *a == "--");
    let names = match dashes {
        Some(at) => git.args[at + 1..].to_vec(),
        None => git
            .args
            .iter()
            .copied()
            .filter(|a| !a.starts_with('-'))
            .collect(),
    };
    // Without `--`, a lone name is a branch or a commit unless it is a file or can
    // only be a path. A directory gives way to a branch of the same name.
    if let (None, [name]) = (dashes, names.as_slice()) {
        if !name.ends_with(['/', '.']) && !locate(name, &git.dir).is_file() {
            return Vec::new();
        }
    }
    // The first of several may be the commit to take the files from. As a path that
    // is not there, it does no harm. It is empty if a substitution names it.
    names
        .into_iter()
        .filter(|name| dashes.is_some() || !name.is_empty())
        .map(|name| {
            // `:/` is the top of the repository.
            if name.starts_with(':') {
                return repository.to_path_buf();
            }
            // A pattern may match anything in the directory it starts in.
            let plain = match name.find(['*', '?', '[', '{']) {
                Some(at) => &name[..name[..at].rfind('/').map_or(0, |slash| slash + 1)],
                None => name,
            };
            let path = locate(plain, &git.dir);
            path.canonicalize().unwrap_or(path)
        })
        .collect()
}

/// Whether `command` is one that composer-patches adds to Composer.
fn is_patch_command(command: &Command) -> bool {
    launch(&plain(command))
        .and_then(|run| composer_args(&run))
        .is_some_and(|args| {
            args.iter()
                .any(|a| a.starts_with("patches-") || PATCH_ALIASES.contains(a))
        })
}

/// The arguments of `run` if it is Composer, which `php` may start. Those from
/// `exec` on are left out, as they are for the program it runs.
fn composer_args<'a>(run: &Launch<'a>) -> Option<&'a [&'a str]> {
    let (mut name, mut args) = (run.name, run.args);
    if unversioned(name) == "php" {
        let (program, rest) = past_options(args).split_first()?;
        (name, args) = (basename(program), rest);
    }
    let end = args.iter().position(|a| *a == "exec");
    matches!(name, "composer" | "composer.phar").then(|| &args[..end.unwrap_or(args.len())])
}

/// The directory that Composer works in, run by `command` in `dir` with `args`.
/// None if it is only known at runtime.
fn working_dir(command: &Command, args: &[&str], dir: &Path) -> Option<PathBuf> {
    let named = args.iter().enumerate().find_map(|(i, arg)| {
        if takes_next(arg, &["-d", "--working-dir"]) {
            return args.get(i + 1).map(|path| (path, *path));
        }
        arg.strip_prefix("--working-dir=")
            .or_else(|| arg.strip_prefix("-d"))
            .map(|path| (arg, path))
    });
    let path = match named {
        Some((word, _)) if is_partial(command, word) => return None,
        Some((_, path)) => locate(path, dir),
        None => dir.to_path_buf(),
    };
    let known = path.is_absolute() && !path.to_string_lossy().contains('$');
    known.then_some(path)
}

/// Where a test or migration run finds its project: the directory of the
/// `artisan` it names, or `dir`, the one it runs in. None for any other
/// command. `run` is a program and its arguments.
fn runner_base(run: &[&str], dir: &Path) -> Option<PathBuf> {
    let (program, args) = run.split_first()?;
    let name = basename(program);
    if unversioned(name) == "php" {
        return runner_base(past_options(args), dir);
    }
    match name {
        "composer" => {
            let exec = args.iter().position(|a| *a == "exec")?;
            runner_base(past_options(&args[exec + 1..]), dir)
        }
        "pest" | "phpunit" | "paratest" => Some(dir.to_path_buf()),
        "artisan" => {
            let task = args.iter().find(|a| !a.starts_with('-'))?;
            if !matches!(*task, "test" | "dusk") && !task.starts_with("migrate") {
                return None;
            }
            locate(program, dir).parent().map(Path::to_path_buf)
        }
        _ => None,
    }
}

/// `args` from the first that is not an option of `php` or `composer exec`.
fn past_options<'a>(args: &'a [&'a str]) -> &'a [&'a str] {
    let mut at = 0;
    while args.get(at).is_some_and(|a| a.starts_with('-')) {
        // `php -d x=y` and `php -c file` take the next word.
        at += if matches!(args[at], "-d" | "-c") {
            2
        } else {
            1
        };
    }
    args.get(at..).unwrap_or_default()
}

/// Whether an install in `project`, with or without dev packages, has patches to
/// apply. Removing the plugin leaves patches.lock.json behind.
fn patches(project: &Path, dev: bool) -> bool {
    let lock = read(project.join("composer.lock"))
        .ok()
        .and_then(|bytes| from_slice::<Value>(&bytes).ok());
    project.join("patches.lock.json").is_file()
        && lock.is_some_and(|lock| locked(&lock, dev).any(|(name, _)| name == PATCHER))
}

/// The packages in composer.lock by name, with or without the dev ones.
fn locked<'a>(lock: &'a Value, dev: bool) -> impl Iterator<Item = (&'a str, &'a Value)> + 'a {
    let sections: &[&str] = if dev {
        &["packages", "packages-dev"]
    } else {
        &["packages"]
    };
    sections
        .iter()
        .filter_map(|section| lock.get(*section)?.as_array())
        .flatten()
        .filter_map(|package| Some((package.get("name")?.as_str()?, package)))
}

fn project_of(base: &Path) -> Option<PathBuf> {
    holder_of("composer.lock", base)
}

fn repository_of(base: &Path) -> Option<PathBuf> {
    holder_of(".git", base)
}

/// The nearest directory at or above `base` holding `file`, past any symlinks. None
/// if `base` is not there: it holds a variable, or the line has yet to make it, as
/// `git worktree add` does.
fn holder_of(file: &str, base: &Path) -> Option<PathBuf> {
    let real = base.canonicalize().ok().filter(|_| base.is_absolute())?;
    real.ancestors()
        .find(|dir| dir.join(file).exists())
        .map(Path::to_path_buf)
}

fn denial(project: &Path, missing: Vec<String>, drifted: Vec<String>) -> String {
    let (deny, advice) = if missing.is_empty() {
        (DENY, ADVICE)
    } else {
        (DENY_UNPATCHED, REPATCH_ADVICE)
    };
    let mut lines = missing;
    lines.extend(drifted);
    let shown: Vec<String> = lines.iter().take(SHOWN).map(|l| format!("  {l}")).collect();
    let more = match lines.len().saturating_sub(SHOWN) {
        0 => String::new(),
        n => format!("\n  and {n} more"),
    };
    format!(
        "{deny}\n\nIn {}:\n{}{more}\n\n{advice}",
        project.display(),
        shown.join("\n")
    )
}

/// How vendor/ differs from the lock, and the directories of the packages that do
/// not, by name in lowercase, as patches.lock.json has it. The latter is empty
/// unless composer-patches is meant to be among them, since removing the plugin
/// leaves patches.lock.json behind. `dev` is whether an install about to run
/// covers dev packages, or None to go by the last one. None when the lock cannot
/// be read or installed.json is not valid.
fn drift(project: &Path, dev: Option<bool>) -> Option<(Vec<String>, HashMap<String, PathBuf>)> {
    let lock: Value = from_slice(&read(project.join("composer.lock")).ok()?).ok()?;
    let Ok(bytes) = read(project.join("vendor/composer/installed.json")) else {
        // An install then installs every package, and patches it.
        return Some((vec!["vendor/ is not installed".to_string()], HashMap::new()));
    };
    let installed: Value = from_slice(&bytes).ok()?;
    let with_dev = dev
        .or_else(|| installed.get("dev")?.as_bool())
        .unwrap_or(true);

    let mut have: HashMap<&str, &Value> = HashMap::new();
    for package in installed.get("packages")?.as_array()? {
        // `patches-repatch` deletes the directory first, and if its install then
        // fails, installed.json still lists the package.
        if directory(project, package).is_none_or(|dir| dir.is_dir()) {
            have.insert(package.get("name")?.as_str()?, package);
        }
    }

    let mut drifted: Vec<String> = Vec::new();
    let mut current: HashMap<String, PathBuf> = HashMap::new();
    let mut names: Vec<&str> = Vec::new();
    for (name, want) in locked(&lock, with_dev) {
        names.push(name);
        let wanted = version(want);
        match have.get(name) {
            None => drifted.push(format!("{name}: locked {wanted}, not installed")),
            Some(got) if version(got) != wanted => {
                let got = version(got);
                drifted.push(format!("{name}: locked {wanted}, installed {got}"));
            }
            Some(got) if reference(got) != reference(want) => drifted.push(format!(
                "{name}: locked {wanted} at a different commit than installed"
            )),
            Some(got) => {
                current.extend(directory(project, got).map(|dir| (name.to_lowercase(), dir)));
            }
        }
    }
    let mut extra: Vec<&str> = have
        .keys()
        .copied()
        .filter(|n| !names.contains(n))
        .collect();
    extra.sort_unstable();
    for name in extra {
        let got = version(have[name]);
        drifted.push(format!("{name}: installed {got}, no longer locked"));
    }
    if !names.contains(&PATCHER) {
        current.clear();
    }

    Some((drifted, current))
}

/// The directory of an installed package, which an installer plugin may put
/// outside vendor/. A metapackage has none.
fn directory(project: &Path, package: &Value) -> Option<PathBuf> {
    let path = package.get("install-path")?.as_str()?;
    Some(project.join("vendor/composer").join(path))
}

fn version(package: &Value) -> &str {
    package
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or("?")
}

/// The commit or dist hash a package was installed from, which tells two
/// installs of one dev branch apart.
fn reference(package: &Value) -> Option<&str> {
    ["source", "dist"]
        .iter()
        .find_map(|key| package.get(*key)?.get("reference")?.as_str())
}

#[cfg(test)]
mod tests {
    use std::env::temp_dir;
    use std::ffi::OsStr;
    use std::fs::{create_dir_all, read_to_string, remove_dir_all, remove_file, rename, write};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;
    use std::process::id;

    use super::*;

    /// A package as installed.json lists it.
    const WIDGETS: &str = r#"{"name": "acme/widgets", "version": "v2.0.0",
        "source": {"reference": "aaa"}, "install-path": "../acme/widgets"}"#;

    fn bash_in(cwd: &Path, command: &str) -> Option<String> {
        check(&Payload {
            tool_name: "Bash".to_string(),
            command: command.to_string(),
            cwd: cwd.to_string_lossy().to_string(),
            ..Payload::default()
        })
    }

    /// A scratch project unique to one test, removed when dropped.
    struct Project(PathBuf);

    impl Project {
        fn new(name: &str) -> Project {
            let dir = temp_dir().join(format!("claude-hooks-vendor-{name}-{}", id()));
            let _ = remove_dir_all(&dir);
            create_dir_all(dir.join("app/vendor/composer")).unwrap();
            Project(dir)
        }

        fn app(&self) -> PathBuf {
            self.0.join("app")
        }

        fn lock(&self, packages: &str, dev: &str) {
            let json = format!(r#"{{"packages": [{packages}], "packages-dev": [{dev}]}}"#);
            write(self.app().join("composer.lock"), json).unwrap();
        }

        fn installed(&self, packages: &str, dev: bool) {
            let json = format!(r#"{{"packages": [{packages}], "dev": {dev}}}"#);
            write(self.app().join("vendor/composer/installed.json"), json).unwrap();
        }

        /// Locks acme/widgets at the installed version, with `patches` for its
        /// one source file, which holds `source`.
        fn patched(&self, patches: &[&str], source: &str) {
            let packages = format!("{WIDGETS}, {}", package(PATCHER, "2.0.0", "bbb"));
            self.lock(&packages, "");
            self.installed(&packages, true);
            let mut locked = Vec::new();
            for (i, hunk) in patches.iter().enumerate() {
                let diff = format!("--- a/src/W.php\n+++ b/src/W.php\n{hunk}");
                write(self.app().join(format!("{i}.patch")), diff).unwrap();
                locked.push(format!(r#"{{"url": "{i}.patch", "depth": 1}}"#));
            }
            let json = format!(
                r#"{{"patches": {{"acme/widgets": [{}]}}}}"#,
                locked.join(", ")
            );
            write(self.app().join("patches.lock.json"), json).unwrap();
            let src = self.app().join("vendor/acme/widgets/src");
            create_dir_all(&src).unwrap();
            write(src.join("W.php"), source).unwrap();
        }
    }

    impl Drop for Project {
        fn drop(&mut self) {
            let _ = remove_dir_all(&self.0);
        }
    }

    fn package(name: &str, version: &str, reference: &str) -> String {
        format!(
            r#"{{"name": "{name}", "version": "{version}", "source": {{"reference": "{reference}"}}}}"#
        )
    }

    #[test]
    fn passes_when_vendor_matches_the_lock() {
        let project = Project::new("match");
        let widgets = package("acme/widgets", "v2.0.0", "aaa");
        let faker = package("acme/faker", "v1.0.0", "bbb");
        project.lock(&widgets, &faker);
        project.installed(&format!("{widgets}, {faker}"), true);
        assert!(bash_in(&project.app(), "php artisan test --parallel").is_none());
    }

    #[test]
    fn denies_a_test_run_on_a_stale_package() {
        let project = Project::new("stale");
        project.lock(&package("acme/widgets", "v2.0.0", "aaa"), "");
        project.installed(&package("acme/widgets", "v1.4.0", "zzz"), true);
        let reason = bash_in(&project.app(), "php artisan test --compact").unwrap();
        assert!(reason.contains("acme/widgets: locked v2.0.0, installed v1.4.0"));
    }

    #[test]
    fn covers_migrations_and_the_other_runners() {
        let project = Project::new("runners");
        project.lock(&package("acme/widgets", "v2.0.0", "aaa"), "");
        project.installed(&package("acme/widgets", "v1.4.0", "zzz"), true);
        for command in [
            "php artisan migrate",
            "php artisan migrate:status",
            "vendor/bin/pest tests/Feature",
            "./vendor/bin/phpunit",
            "vendor/bin/paratest -p8",
            "timeout 100 php -d memory_limit=-1 artisan test",
            "./artisan test; composer install",
            "composer exec pest",
            "composer exec pest -- --filter update",
            "(cd .. && composer install) && php artisan test",
        ] {
            assert!(bash_in(&project.app(), command).is_some(), "{command}");
        }
        for command in [
            "php artisan route:list",
            "git diff composer.lock",
            "cat test.php",
            "composer install && php artisan test",
            "bash -c 'composer install' && php artisan test",
            "composer install --no-plugins && php artisan test",
            "composer install -d \"$PWD\" && php artisan test",
            "composer install -d ../$dir && php artisan test",
            "composer install --working-dir=\"$(git rev-parse --show-toplevel)/app\" && php artisan test",
            "cd .. && composer install -nd app && cd app && php artisan test",
            "cd .. && composer --working-dir=app install && php app/artisan test",
            "composer show phpunit/phpunit",
            "rg -n phpunit composer.json",
            "git commit -m 'Run pest in CI'",
        ] {
            assert!(bash_in(&project.app(), command).is_none(), "{command}");
        }
    }

    #[test]
    fn finds_the_project_from_cd_artisan_paths_and_subdirectories() {
        let project = Project::new("locate");
        project.lock(&package("acme/widgets", "v2.0.0", "aaa"), "");
        project.installed(&package("acme/widgets", "v1.4.0", "zzz"), true);
        let app = project.app().to_string_lossy().to_string();
        assert!(bash_in(&project.0, &format!("cd {app} && php artisan test")).is_some());
        assert!(bash_in(&project.0, "cd app && php artisan test").is_some());
        assert!(bash_in(&project.0, "php app/artisan test").is_some());
        create_dir_all(project.app().join("tests")).unwrap();
        assert!(bash_in(&project.app().join("tests"), "php ../artisan test").is_some());
        assert!(bash_in(&project.0, "php artisan test").is_none());
        let line = "git worktree add app/x && cd app/x && vendor/bin/pest";
        assert!(bash_in(&project.0, line).is_none());
        symlink(project.app(), project.0.join("link")).unwrap();
        let line = "composer install -d link && php app/artisan test";
        assert!(bash_in(&project.0, line).is_none());

        let fresh = Project::new("locate-fresh");
        let widgets = package("acme/widgets", "v2.0.0", "aaa");
        fresh.lock(&widgets, "");
        fresh.installed(&widgets, true);
        let line = format!("cd {} && php artisan test", fresh.app().display());
        assert!(bash_in(&project.app(), &line).is_none());
    }

    #[test]
    fn reports_missing_extra_and_moved_packages() {
        let project = Project::new("kinds");
        project.lock(
            &format!(
                "{}, {}",
                package("acme/widgets", "dev-main", "aaa"),
                package("acme/new", "v1.0.0", "ccc")
            ),
            "",
        );
        project.installed(
            &format!(
                "{}, {}",
                package("acme/widgets", "dev-main", "bbb"),
                package("acme/old", "v3.0.0", "ddd")
            ),
            true,
        );
        let reason = bash_in(&project.app(), "php artisan test").unwrap();
        assert!(
            reason.contains("acme/widgets: locked dev-main at a different commit than installed")
        );
        assert!(reason.contains("acme/new: locked v1.0.0, not installed"));
        assert!(reason.contains("acme/old: installed v3.0.0, no longer locked"));
    }

    #[test]
    fn denies_a_test_run_without_a_patch_that_an_install_would_skip() {
        let project = Project::new("unpatched");
        let patch = "@@ -2,3 +2,3 @@\n a\n-loop\n+stop\n z\n";
        project.patched(&[patch], "top\na\nloop\nz\n");
        for command in ["vendor/bin/pest", "composer install && vendor/bin/pest"] {
            let reason = bash_in(&project.app(), command).unwrap();
            assert!(reason.contains("composer patches-repatch"), "{command}");
        }

        project.patched(&[patch], "top\na\nstop\nz\n");
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_none());

        // The patch was edited after it was applied. Until it is relocked, a
        // reinstall applies the old edition again.
        project.patched(&[patch], "top\na\nhalt\nz\n");
        let reinstall = "rm -rf vendor/acme/widgets && composer install && vendor/bin/pest";
        for command in ["vendor/bin/pest", reinstall] {
            assert!(bash_in(&project.app(), command).is_some(), "{command}");
        }

        // A repatch would delete the package, then fail on the broken lock.
        project.patched(&[patch], "top\na\nloop\nz\n");
        write(project.app().join("composer.lock"), "<<<<<<< HEAD").unwrap();
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_none());

        // composer-patches was removed, so nothing is meant to apply it.
        project.patched(&[patch], "top\na\nloop\nz\n");
        project.lock(WIDGETS, "");
        project.installed(WIDGETS, true);
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_none());
        project.installed("", true);
        let bare = "composer install --no-plugins && vendor/bin/pest";
        assert!(bash_in(&project.app(), bare).is_none());

        // It is a dev package, which this install left out.
        project.lock(WIDGETS, &package(PATCHER, "2.0.0", "bbb"));
        project.installed(WIDGETS, false);
        assert!(bash_in(&project.app(), "php artisan migrate").is_none());
        // This install adds it, but skips the package it should patch.
        let install = "composer install && vendor/bin/pest";
        for command in [
            install,
            &format!("php artisan migrate && {install}"),
            &format!("COMPOSER_NO_DEV=0 {install}"),
        ] {
            assert!(bash_in(&project.app(), command).is_some(), "{command}");
        }
        for command in [
            "composer install --no-dev && php artisan migrate",
            "COMPOSER_NO_DEV=1 composer install && php artisan migrate",
        ] {
            assert!(bash_in(&project.app(), command).is_none(), "{command}");
        }

        // Without installed.json an install reinstalls every package.
        project.patched(&[patch], "top\na\nloop\nz\n");
        remove_file(project.app().join("vendor/composer/installed.json")).unwrap();
        assert!(bash_in(&project.app(), install).is_none());
        assert!(bash_in(&project.app(), bare).is_some());

        // An installer plugin put the package outside vendor/, and its author
        // spells it with a capital.
        project.patched(&[patch], "top\na\nloop\nz\n");
        let app = project.app();
        rename(app.join("vendor/acme/widgets"), app.join("widgets")).unwrap();
        let moved = WIDGETS
            .replace("../acme/widgets", "../../widgets")
            .replace("acme/widgets", "Acme/widgets");
        let packages = format!("{moved}, {}", package(PATCHER, "2.0.0", "bbb"));
        project.lock(&packages, "");
        project.installed(&packages, true);
        let reason = bash_in(&app, "vendor/bin/pest").unwrap();
        assert!(reason.contains("acme/widgets: 0.patch"));
    }

    #[test]
    fn denies_a_test_run_on_the_same_line_as_a_patch_command() {
        let project = Project::new("chained");
        project.patched(&["@@ -1,2 +1,2 @@\n-loop\n+stop\n z\n"], "stop\nz\n");
        for command in [
            "composer patches-relock && composer patches-repatch && vendor/bin/pest",
            "composer run patches-sync && php artisan test",
            "composer prp; vendor/bin/pest",
            "bash -c 'composer patches-repatch' && vendor/bin/pest",
            "php -d memory_limit=-1 composer.phar patches-repatch && vendor/bin/pest",
        ] {
            assert!(bash_in(&project.app(), command).is_some(), "{command}");
        }
        for command in [
            "composer patches-repatch",
            "vendor/bin/pest",
            "composer exec pest -- --filter patches-list",
        ] {
            assert!(bash_in(&project.app(), command).is_none(), "{command}");
        }
    }

    #[test]
    fn denies_a_test_run_after_a_change_of_checkout() {
        let project = Project::new("moved");
        let widgets = package("acme/widgets", "v2.0.0", "aaa");
        project.lock(&widgets, "");
        project.installed(&widgets, true);
        create_dir_all(project.0.join(".git")).unwrap();
        create_dir_all(project.0.join("other/.git")).unwrap();
        create_dir_all(project.app().join("docs")).unwrap();
        for command in [
            "git pull && php artisan migrate",
            "git checkout main && composer install && vendor/bin/pest",
            "git checkout -b fix origin/main && vendor/bin/pest",
            "git checkout main composer.lock && vendor/bin/pest",
            "git checkout main -- . && vendor/bin/pest",
            "git checkout main -- composer.* && vendor/bin/pest",
            "git switch docs && vendor/bin/pest",
            "git checkout docs && vendor/bin/pest",
            "cd docs && git checkout $(git merge-base HEAD main) && ../vendor/bin/pest",
            "git -C .. reset --hard origin/main; vendor/bin/pest",
        ] {
            assert!(bash_in(&project.app(), command).is_some(), "{command}");
        }
        for command in [
            "vendor/bin/pest && git checkout main",
            "git checkout -b fix && vendor/bin/pest",
            "git checkout main src/W.php && vendor/bin/pest",
            "git checkout docs/ && vendor/bin/pest",
            "git reset HEAD~1 && vendor/bin/pest",
            "git -C ../other pull && vendor/bin/pest",
        ] {
            assert!(bash_in(&project.app(), command).is_none(), "{command}");
        }
    }

    #[test]
    fn denies_a_test_run_without_a_patch_that_deletes_the_last_lines() {
        let project = Project::new("tail");
        let patch = "@@ -2,4 +2,3 @@\n a\n b\n c\n-loop\n";
        project.patched(&[patch], "top\na\nb\nc\nloop\n");
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_some());
        project.patched(&[patch], "top\na\nb\nc\n");
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_none());
    }

    #[test]
    fn denies_a_test_run_without_a_patch_to_line_endings() {
        let project = Project::new("endings");
        let patch = "@@ -1,2 +1,2 @@\n-a\r\n+a\n z\n";
        project.patched(&[patch], "a\r\nz\n");
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_some());
        project.patched(&[patch], "a\nz\n");
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_none());

        // .gitattributes gives the file CRLF, which its patch does not have.
        let patch = "@@ -1,2 +1,2 @@\n-loop\n+stop\n z\n";
        project.patched(&[patch], "stop\r\nz\r\n");
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_none());
        project.patched(&[patch], "loop\r\nz\r\n");
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_some());

        // Another patch to that file does have it.
        let other = "@@ -3,2 +3,2 @@\n c\r\n-x\r\n+y\r\n";
        project.patched(&[other, patch], "stop\r\nz\r\nc\r\ny\r\n");
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_none());
    }

    #[test]
    fn denies_a_test_run_without_a_patch_to_latin_1_text() {
        let project = Project::new("latin");
        project.patched(&[""], "");
        let patch = b"--- a/src/\xe9.php\n+++ b/src/\xe9.php\n@@ -1 +1 @@\n-\xe9\n+\xe8\n";
        write(project.app().join("0.patch"), patch).unwrap();
        let src = project.app().join("vendor/acme/widgets/src");
        let file = src.join(OsStr::from_bytes(b"\xe9.php"));
        write(&file, b"\xe9\n").unwrap();
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_some());
        write(&file, b"\xe8\n").unwrap();
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_none());
    }

    #[test]
    fn denies_a_test_run_without_a_patch_whose_result_stands_elsewhere() {
        let project = Project::new("twins");
        let patch = "@@ -1,3 +1,3 @@\n a\n-loop\n+stop\n z\n";
        project.patched(&[patch], "a\nloop\nz\na\nstop\nz\n");
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_some());
        project.patched(&[patch], "a\nstop\nz\na\nloop\nz\n");
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_none());

        // Its place is a line off, so `git apply` would change the first block.
        let patch = "@@ -2,3 +2,3 @@\n a\n-loop\n+stop\n z\n";
        project.patched(&[patch], "a\nloop\nz\na\nstop\nz\n");
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_some());

        // Applied two lines above its place. What it deleted drew the twin
        // block below it nearer.
        let patch = "@@ -5,5 +5,2 @@\n a\n-x\n-y\n-loop\n z\n";
        project.patched(&[patch], "1\n2\na\nz\n3\na\nx\ny\nloop\nz\n");
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_none());

        // The same, with the twin block drawn right into its place.
        project.patched(&[patch], "1\n2\na\nz\na\nx\ny\nloop\nz\n");
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_none());
    }

    #[test]
    fn passes_a_patch_to_twin_blocks_applied_at_an_offset() {
        let project = Project::new("offset");
        let patch = |first: usize, second: usize| {
            format!(
                "@@ -{first},3 +{first},3 @@\n a\n-loop\n+stop\n z\n\
                 @@ -{second},3 +{second},3 @@\n a\n-loop\n+stop\n z\n"
            )
        };
        let source = "a\nstop\nz\n1\n2\na\nstop\nz\n";
        // The file gained four lines, or lost five. `git apply` then makes the
        // second change in the first block.
        for (patch, top) in [(patch(2, 7), "1\n2\n3\n4\n5\n"), (patch(7, 12), "1\n")] {
            project.patched(&[&patch], &format!("{top}{source}"));
            assert!(bash_in(&project.app(), "vendor/bin/pest").is_none());
            let half = source.replacen("stop", "loop", 1);
            project.patched(&[&patch], &format!("{top}{half}"));
            assert!(bash_in(&project.app(), "vendor/bin/pest").is_some());
        }

        // `git apply` never changes a line twice. The block nearer to the second
        // change overlaps the first, so it is passed over, whether it holds the
        // lines to replace or, from the start, those that replace them.
        let patch = |line: usize| {
            format!(
                "@@ -2,3 +2,3 @@\n a\n-x\n+s\n y\n\
                 @@ -{line},4 +{line},4 @@\n y\n b\n-c\n+d\n z\n"
            )
        };
        for (line, source) in [
            (9, "1\n2\n3\n4\nt\na\ns\ny\nb\nc\nz\nq\ny\nb\nd\nz\n"),
            (8, "1\n2\n3\n4\nt\na\ns\ny\nb\nc\nz\nq\ny\nb\nd\nz\n"),
            (5, "t\na\ns\ny\nb\nd\nz\nq\ny\nb\nd\nz\n"),
        ] {
            project.patched(&[&patch(line)], source);
            assert!(bash_in(&project.app(), "vendor/bin/pest").is_none());
        }

        // Applied eight lines above its place, where the second change's result
        // stands closer to the first one's place than its own.
        let patch = "@@ -9,3 +9,3 @@\n a\n-r\n+s\n z\n\
                     @@ -13,5 +13,5 @@\n a\n-q\n+s\n z\n-o\n+n\n y\n";
        project.patched(&[patch], "a\ns\nz\n1\na\ns\nz\nn\ny\n");
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_none());

        // Applied below eight blocks that each look like the second change's result.
        let patch = "@@ -5,3 +5,3 @@\n rb\n-}\n+ra\n {\n\
                     @@ -10,3 +10,3 @@\n {\n-rb\n+ra\n }\n";
        let alike = "{\nra\n}\n";
        let source = format!("{}{{\nrb\nra\n{{\nrb\n}}\n{alike}", alike.repeat(8));
        project.patched(&[patch], &source);
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_none());

        // Applied two lines above its place, where what it adds ends in the lines
        // that it goes between.
        let patch = "@@ -4,2 +4,4 @@\n end\n+b\n+end\n c\n";
        project.patched(&[patch], "1\nend\nb\nend\nc\n");
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_none());
    }

    #[test]
    fn finds_the_file_of_a_patch_whose_headers_name_two() {
        let project = Project::new("names");
        let hunk = "@@ -1,3 +1,3 @@\n a\n-loop\n+stop\n z\n";
        project.patched(&[hunk], "a\nstop\nz\n");
        for (old, new) in [
            ("W.php", "W.php.new"),
            ("W.php.orig", "W.php"),
            ("W.old", "W.php"),
        ] {
            let diff = format!("--- a/src/{old}\n+++ b/src/{new}\n{hunk}");
            write(project.app().join("0.patch"), diff).unwrap();
            let run = bash_in(&project.app(), "vendor/bin/pest");
            assert!(run.is_none(), "{old} to {new}");
        }
    }

    #[test]
    fn passes_a_patch_that_cannot_be_undone() {
        let project = Project::new("opaque");
        let hunk = "@@ -1,2 +1,2 @@\n-loop\n+stop\n z\n";
        project.patched(&[hunk], "loop\nz\n");
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_some());
        for headers in [
            "--- \"a/src/Caf\\303\\251.php\"\n+++ \"b/src/Caf\\303\\251.php\"\n",
            "diff --git a/src/W.php b/src/W.php\nindex 1..2 120000\n\
             --- a/src/W.php\n+++ b/src/W.php\n",
            "diff --git a/lib b/lib\nindex 1..2 160000\n--- a/lib\n+++ b/lib\n",
        ] {
            write(project.app().join("0.patch"), format!("{headers}{hunk}")).unwrap();
            let run = bash_in(&project.app(), "vendor/bin/pest");
            assert!(run.is_none(), "{headers}");
        }

        // Only git's own headers count, not the message of a second commit or the
        // line of code in a hunk header.
        let patch = "diff --git a/src/E.php b/src/E.php\nnew file mode 100644\n\
                     index 0000000..e69de29\n\n\
                     copy from upstream, with a timeout of 120000\n+++ faster\n\n\
                     diff --git a/src/W.php b/src/W.php\n--- a/src/W.php\n+++ b/src/W.php\n\
                     @@ -1,2 +1,2 @@ timeout: 120000\n-loop\n+stop\n z\n";
        write(project.app().join("0.patch"), patch).unwrap();
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_some());

        // GNU patch may apply it where its context differs.
        project.patched(&[hunk], "loop\nz\n");
        let lock = project.app().join("patches.lock.json");
        let json = read_to_string(&lock).unwrap();
        let freeform = r#""extra": {"freeform": {"executable": "patch"}}, "url""#;
        write(&lock, json.replace("\"url\"", freeform)).unwrap();
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_none());
    }

    #[test]
    fn passes_a_patch_whose_lines_a_later_patch_changed() {
        let project = Project::new("stacked");
        let first = "@@ -1,3 +1,3 @@\n a\n-b\n+c\n z\n";
        let second = "@@ -1,3 +1,3 @@\n a\n-c\n+d\n z\n";
        project.patched(&[first, second], "a\nd\nz\n");
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_none());
        project.patched(&[first, second], "a\nc\nz\n");
        let reason = bash_in(&project.app(), "vendor/bin/pest").unwrap();
        assert!(reason.contains("1.patch") && !reason.contains("0.patch"));

        // The second patch was edited after it was applied.
        project.patched(&[first, second], "a\ne\nz\n");
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_some());

        // The lines the first patch replaced also stand elsewhere in the file.
        project.patched(&[first, second], "a\nd\nz\na\nb\nz\n");
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_none());

        // The second patch cannot be read, so what it changed is unknown.
        project.patched(&[first, second], "a\nd\nz\n");
        remove_file(project.app().join("1.patch")).unwrap();
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_none());

        // The second patch deleted a line from between others that are all alike, so
        // where it stood is only clear from the first.
        let first = "@@ -8,2 +8,4 @@\n a\n+c\n+a\n a\n";
        let second = "@@ -8,3 +8,2 @@\n a\n-c\n a\n";
        project.patched(&[first, second], "u\na\na\na\na\na\na\n");
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_none());

        // The second patch took the final newline, and a blank line before it.
        let first = "@@ -1,2 +1,3 @@\n a\n b\n+\n";
        let second = "@@ -1,3 +1,2 @@\n a\n-b\n-\n+c\n\\ No newline at end of file\n";
        project.patched(&[first, second], "a\nc");
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_none());
    }

    #[test]
    fn passes_a_patch_that_deletes_a_file_it_changed() {
        let project = Project::new("void");
        // `git apply` leaves the file there, with the change.
        let patch = "@@ -1,2 +1,2 @@\n-loop\n+stop\n z\n\
                     --- a/src/W.php\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-stop\n-z\n";
        project.patched(&[patch], "stop\nz\n");
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_none());
        project.patched(&[patch], "loop\nz\n");
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_some());
    }

    #[test]
    fn passes_a_patch_listed_twice_but_applied_once() {
        let project = Project::new("twice");
        let hunk = "@@ -1,2 +1,2 @@\n-loop\n+stop\n z\n";
        project.patched(&[hunk, hunk], "stop\nz\n");
        let lock = project.app().join("patches.lock.json");
        let json = read_to_string(&lock).unwrap();
        write(&lock, json.replace("\"url\"", r#""sha256": "abc", "url""#)).unwrap();
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_none());
        write(
            project.app().join("vendor/acme/widgets/src/W.php"),
            "loop\nz\n",
        )
        .unwrap();
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_some());
    }

    #[test]
    fn passes_a_patch_that_a_merge_listed_with_two_hashes() {
        let project = Project::new("merged");
        project.patched(&["@@ -1,2 +1,2 @@\n-loop\n+stop\n z\n"], "stop\nz\n");
        let json = r#"{"patches": {"acme/widgets": [
            {"url": "0.patch", "sha256": "abc", "depth": 1},
            {"url": "0.patch", "sha256": "def", "depth": 1}]}}"#;
        write(project.app().join("patches.lock.json"), json).unwrap();
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_none());
    }

    #[test]
    fn denies_a_test_run_when_a_failed_repatch_deleted_a_package() {
        let project = Project::new("deleted");
        project.lock(WIDGETS, "");
        project.installed(WIDGETS, true);
        let reason = bash_in(&project.app(), "vendor/bin/pest").unwrap();
        assert!(reason.contains("acme/widgets: locked v2.0.0, not installed"));
        create_dir_all(project.app().join("vendor/acme/widgets")).unwrap();
        assert!(bash_in(&project.app(), "vendor/bin/pest").is_none());
    }

    #[test]
    fn ignores_dev_packages_on_a_no_dev_install() {
        let project = Project::new("nodev");
        let widgets = package("acme/widgets", "v2.0.0", "aaa");
        project.lock(&widgets, &package("acme/faker", "v1.0.0", "bbb"));
        project.installed(&widgets, false);
        assert!(bash_in(&project.app(), "php artisan test").is_none());
    }

    #[test]
    fn denies_when_vendor_is_missing_and_summarizes_long_lists() {
        let project = Project::new("missing");
        project.lock(&package("acme/widgets", "v2.0.0", "aaa"), "");
        let reason = bash_in(&project.app(), "php artisan test").unwrap();
        assert!(reason.contains("vendor/ is not installed"));

        let many: Vec<String> = (0..8)
            .map(|i| package(&format!("acme/p{i}"), "v2.0.0", "aaa"))
            .collect();
        project.lock(&many.join(", "), "");
        project.installed("", true);
        let reason = bash_in(&project.app(), "php artisan test").unwrap();
        assert!(reason.contains("and 3 more"));
    }
}
