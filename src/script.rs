//! What a command line runs once `bash -c` strings, wrappers and `cd` are
//! followed: the part of reading a command that the guards share.

use std::collections::HashMap;
use std::env::var;
use std::path::{Component, Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;

use crate::remote_access::{only_reads, program_index, KEYWORDS};
use crate::shell::{assigned, basename, is_assignment, lex, unquote, Command, Unlexable, Word};

/// Shells, whose input, heredocs and `-c` strings are commands. `su` hands
/// its own to one.
pub const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "fish", "nu", "su"];
/// Programs that run their arguments, joined, as a command line.
const EVALUATORS: &[&str] = &["eval", "watch"];
/// How deep command strings inside command strings are followed.
const MAX_DEPTH: usize = 4;

/// Programs that run the rest of their words as a command, each with the
/// options that take the next word as their value. `timeout` also takes a
/// duration before the command.
const WRAPPERS: &[(&str, &[&str])] = &[
    ("env", &["-u", "-C", "--unset", "--chdir"]),
    ("nice", &["-n", "--adjustment"]),
    ("ionice", &["-c", "-n", "-p", "--class", "--classdata"]),
    (
        "sudo",
        &["-u", "-g", "-C", "-h", "-p", "-U", "--user", "--group"],
    ),
    ("stdbuf", &["-i", "-o", "-e"]),
    ("time", &["-f", "-o", "--format", "--output"]),
    ("timeout", &["-k", "-s", "--kill-after", "--signal"]),
    ("command", &[]),
    (
        "systemd-run",
        &[
            "-p",
            "-u",
            "-E",
            "-H",
            "-M",
            "--property",
            "--unit",
            "--setenv",
            "--host",
            "--machine",
            "--slice",
            "--description",
            "--service-type",
            "--uid",
            "--gid",
            "--nice",
            "--working-directory",
            "--on-active",
            "--on-calendar",
        ],
    ),
    ("nohup", &[]),
    ("setsid", &[]),
    ("exec", &["-a"]),
];

/// Separators between simple commands, for a line read as plain text.
static SEPARATORS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[;&|()`\n]+").unwrap());

/// One command line: the one given, or a string a shell in it runs.
pub struct Script {
    /// Which command of the line given runs it, then which command of that one's
    /// string, and so on. Empty for the line itself.
    pub origin: Vec<usize>,
    pub commands: Vec<Command>,
    /// The directory each command runs in.
    pub dirs: Vec<PathBuf>,
    /// Seconds allowed by a `timeout` around the shell that runs it.
    pub timeout: Option<f64>,
    /// The shell that runs it is given stdin, which its commands share.
    pub fed: bool,
    /// The strings its shells run that the lexer cannot follow.
    pub unread: Vec<PlainText>,
}

/// `text` as a script, then every command string a shell in it runs.
pub fn scripts(text: &str, cwd: &str) -> Result<Vec<Script>, Unlexable> {
    let mut found = Vec::new();
    let vars = HashMap::new();
    collect(text, Path::new(cwd), None, false, vars, &[], &mut found)?;
    Ok(found)
}

/// Every command of `scripts` and the directory it runs in, in the order they run.
pub fn in_order(scripts: &[Script]) -> Vec<(&Command, &Path)> {
    let mut commands: Vec<(Vec<usize>, &Command, &Path)> = Vec::new();
    for script in scripts {
        for (i, (command, dir)) in script.commands.iter().zip(&script.dirs).enumerate() {
            commands.push(([script.origin.as_slice(), &[i]].concat(), command, dir));
        }
    }
    commands.sort_by(|a, b| a.0.cmp(&b.0));
    commands.into_iter().map(|(_, c, dir)| (c, dir)).collect()
}

fn collect(
    text: &str,
    cwd: &Path,
    timeout: Option<f64>,
    fed: bool,
    mut vars: HashMap<String, String>,
    origin: &[usize],
    found: &mut Vec<Script>,
) -> Result<(), Unlexable> {
    let mut commands = lex(text)?;
    fill_in(&mut commands, &mut vars);
    let dirs = directories(&commands, cwd);
    let mut inner = Vec::new();
    if origin.len() < MAX_DEPTH {
        for (i, command) in commands.iter().enumerate() {
            // A shell's name given to one of these is only text.
            if only_reads(&command.words) {
                continue;
            }
            let words = plain(command);
            let limit = tighter(timeout, launch(&words).and_then(|l| l.timeout));
            let fed = fed || has_stdin(&commands, i);
            for line in shell_input(&commands, i, &words) {
                inner.push((i, line, limit, fed));
            }
        }
    }
    let at = found.len();
    found.push(Script {
        origin: origin.to_vec(),
        commands,
        dirs,
        timeout,
        fed,
        unread: Vec::new(),
    });
    for (i, line, timeout, fed) in inner {
        let dir = found[at].dirs[i].clone();
        let origin = [origin, &[i]].concat();
        if collect(&line, &dir, timeout, fed, vars.clone(), &origin, found).is_err() {
            found[at].unread.push(plain_text(&line, &dir));
        }
    }
    Ok(())
}

/// Replaces each variable the line itself gives a plain value, as in
/// `S=/tmp/x; cd $S`, by that value. One set to a command's output, by a loop
/// or by `read`, stays as written. `vars` holds those set around the line,
/// and gains the ones it sets.
fn fill_in(commands: &mut [Command], vars: &mut HashMap<String, String>) {
    for command in commands {
        let words = plain(command);
        let sets = words.iter().all(|w| is_assignment(w))
            || matches!(words[0], "export" | "local" | "declare" | "readonly");
        match launch(&words) {
            Some(run) if run.name == "for" => {
                vars.remove(run.args.first().copied().unwrap_or_default());
            }
            Some(run) if matches!(run.name, "read" | "unset") => {
                vars.retain(|name, _| !run.args.contains(&name.as_str()));
            }
            _ => {}
        }
        let mut filled: Vec<Word> = Vec::with_capacity(command.words.len());
        for mut word in command.words.drain(..) {
            // Quoted or escaped, a `$` is only text. One in a string another
            // shell runs is filled in when that string is read.
            let single = word.raw.starts_with('\'') && word.raw.matches('\'').count() == 2;
            let literal = single || word.raw.starts_with("$'") || word.raw.contains("\\$");
            if !vars.is_empty() && word.text.contains('$') && !literal {
                word.text = expand(&word.text, vars);
                // Unquoted, its value is split into words.
                let bare = word.raw.starts_with('$') && !word.raw.contains(['"', '\'']);
                if bare && word.text.contains(char::is_whitespace) {
                    let parts = word.text.split_whitespace().map(|part| Word {
                        text: part.to_string(),
                        ..word.clone()
                    });
                    filled.extend(parts);
                    continue;
                }
            }
            if let Some(name) = assigned(&word.text).filter(|_| sets) {
                let set = &word.text[name.len()..];
                let value = match (set.strip_prefix("+="), vars.get(name)) {
                    (Some(more), Some(value)) => Some(format!("{value}{more}")),
                    _ => set.strip_prefix('=').map(str::to_string),
                };
                // A command line known only in part still names its program.
                let known = |value: &String| {
                    let program = value.split(char::is_whitespace).next();
                    !word.partial || program.is_some_and(|p| !p.is_empty() && p != value)
                };
                // A `$` of its own stands for the part not known.
                let rest = if word.partial { " $" } else { "" };
                match value.filter(known).map(|value| value + rest) {
                    Some(value) => vars.insert(name.to_string(), value),
                    None => vars.remove(name),
                };
            }
            filled.push(word);
        }
        command.words = filled;
    }
}

/// `text` with each `$name` and `${name}` in `vars` replaced by its value.
fn expand(text: &str, vars: &HashMap<String, String>) -> String {
    let mut parts = text.split('$');
    let mut out = parts.next().unwrap_or_default().to_string();
    for part in parts {
        let braced = part.strip_prefix('{').and_then(|p| p.split_once('}'));
        let (name, rest) = braced.unwrap_or_else(|| {
            let end = part.find(|c: char| !c.is_ascii_alphanumeric() && c != '_');
            part.split_at(end.unwrap_or(part.len()))
        });
        match vars.get(name) {
            Some(value) => out.extend([value, rest]),
            None => out.extend(["$", part]),
        }
    }
    out
}

/// Whether `text` expands the variable `name`.
pub fn expands(text: &str, name: &str) -> bool {
    text.split('$').skip(1).any(|rest| {
        rest.strip_prefix('{')
            .unwrap_or(rest)
            .strip_prefix(name)
            .is_some_and(|after| {
                !after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
            })
    })
}

/// A line the lexer cannot follow, read as plain text.
pub struct PlainText {
    /// The words of each simple command, less quotes and redirect signs.
    pub commands: Vec<Vec<String>>,
    /// The directory it starts in, then each one it could move to.
    pub dirs: Vec<PathBuf>,
}

pub fn plain_text(text: &str, cwd: &Path) -> PlainText {
    let bare = unquote(&text.replace("\\\n", ""));
    let mut dirs = vec![cwd.to_path_buf()];
    let mut commands = Vec::new();
    for segment in SEPARATORS.split(&bare) {
        let words: Vec<String> = segment
            .split(|c: char| c.is_whitespace() || matches!(c, '<' | '>'))
            .filter(|w| !w.is_empty())
            .map(str::to_string)
            .collect();
        for pair in words.windows(2).filter(|pair| pair[0] == "cd") {
            let dir = locate(&pair[1], &dirs[dirs.len() - 1]);
            dirs.push(dir);
        }
        commands.push(words);
    }
    PlainText { commands, dirs }
}

/// The smaller of two limits.
pub fn tighter(a: Option<f64>, b: Option<f64>) -> Option<f64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Whether command `i` is given stdin by a pipe, a redirect, a heredoc, or
/// something around it.
pub fn has_stdin(commands: &[Command], i: usize) -> bool {
    let command = &commands[i];
    command.fed
        || !command.heredocs.is_empty()
        || command.words.iter().any(|w| w.input)
        || commands[..i].iter().any(|c| c.feeds(command))
}

/// A command's words, less redirect targets.
pub fn plain(command: &Command) -> Vec<&str> {
    command
        .words
        .iter()
        .filter(|w| !w.redirect)
        .map(|w| w.text.as_str())
        .collect()
}

/// Whether `text` is a word of `command` that a substitution was left out of,
/// so the path it names is not known.
pub fn is_partial(command: &Command, text: &str) -> bool {
    command.words.iter().any(|w| w.partial && w.text == text)
}

/// The program a command runs once wrappers are passed.
pub struct Launch<'a> {
    /// The program without its directory.
    pub name: &'a str,
    pub args: &'a [&'a str],
    /// Seconds allowed by a `timeout` it runs under, if one can be read.
    pub timeout: Option<f64>,
}

/// What `words` runs, past assignments, keywords and any wrapper such as
/// `sudo` or `timeout 60`. None for `command -v x`, which only looks `x` up.
pub fn launch<'a>(words: &'a [&'a str]) -> Option<Launch<'a>> {
    let mut at = words
        .iter()
        .position(|w| !KEYWORDS.contains(w) && !is_assignment(w))?;
    let mut timeout = None;
    loop {
        let name = basename(words.get(at)?);
        if name == "command" && matches!(words.get(at + 1), Some(&("-v" | "-V"))) {
            return None;
        }
        let Some(values) = value_options(name) else {
            return Some(Launch {
                name,
                args: &words[at + 1..],
                timeout,
            });
        };
        at = skip_options(words, at + 1, values);
        if name == "timeout" {
            timeout = tighter(timeout, seconds(words.get(at)?));
            at += 1;
        }
    }
}

/// The options of the wrapper `name` that take the next word as their value.
/// None when it is not a wrapper.
pub fn value_options(name: &str) -> Option<&'static [&'static str]> {
    WRAPPERS
        .iter()
        .find(|(wrapper, _)| *wrapper == name)
        .map(|(_, values)| *values)
}

/// Where a command's own words start, past the options from `at` on and any
/// `VAR=value` assignments.
pub fn skip_options(words: &[&str], mut at: usize, values: &[&str]) -> usize {
    while let Some(word) = words.get(at) {
        if *word == "--" {
            return at + 1;
        }
        if word.starts_with('-') && *word != "-" {
            at += if takes_next(word, values) { 2 } else { 1 };
        } else if is_assignment(word) {
            at += 1;
        } else {
            break;
        }
    }
    at
}

/// Whether an option takes the next word as its value: it is one of `values`,
/// or a cluster such as `-euo` that ends in the first of them it holds.
pub fn takes_next(option: &str, values: &[&str]) -> bool {
    let cluster = option.strip_prefix('-').unwrap_or_default();
    if cluster.starts_with('-') {
        return values.contains(&option);
    }
    let takes_value = |flag: char| values.iter().any(|v| v.len() == 2 && v.ends_with(flag));
    cluster
        .find(takes_value)
        .is_some_and(|at| at + 1 == cluster.len())
}

/// A `timeout` duration such as `90`, `1.5m` or `2h`, in seconds.
pub fn seconds(duration: &str) -> Option<f64> {
    let (number, scale) = match duration.char_indices().last()? {
        (i, 's') => (&duration[..i], 1.0),
        (i, 'm') => (&duration[..i], 60.0),
        (i, 'h') => (&duration[..i], 3_600.0),
        (i, 'd') => (&duration[..i], 86_400.0),
        _ => (duration, 1.0),
    };
    number.parse::<f64>().ok().map(|n| n * scale)
}

/// The command lines a shell would run from command `i`, whose words are
/// `words`: the arguments `eval` or `watch` runs, and, when a shell is among
/// its words, its `-c` string, its heredocs, its here-string, and the text
/// piped into it.
fn shell_input(commands: &[Command], i: usize, words: &[&str]) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(run) = launch(words).filter(|run| EVALUATORS.contains(&run.name)) {
        lines.push(run.args.join(" "));
    }
    let Some(shell) = words.iter().position(|w| SHELLS.contains(&basename(w))) else {
        return lines;
    };
    for pair in words[shell..].windows(2) {
        if is_command_option(pair[0]) {
            lines.push(pair[1].to_string());
        }
        if let Some(value) = pair[1].strip_prefix("--command=") {
            lines.push(value.to_string());
        }
    }
    let command = &commands[i];
    lines.extend(command.heredocs.iter().map(|h| h.body.clone()));
    let inputs = command.words.iter().filter(|w| w.input);
    lines.extend(inputs.map(|w| w.text.clone()));
    for feeder in commands[..i].iter().filter(|c| c.feeds(command)) {
        lines.extend(feeder.heredocs.iter().map(|h| h.body.clone()));
        if let Some(at) = program_index(&feeder.words) {
            let args: Vec<&str> = feeder.words[at + 1..]
                .iter()
                .filter(|w| !w.redirect)
                .map(|w| w.text.as_str())
                .collect();
            lines.push(args.join(" "));
        }
    }
    lines
}

/// Whether an option hands the next word to a shell: `-c`, or a cluster
/// ending in it such as `-lc`, or `--command`.
fn is_command_option(word: &str) -> bool {
    word == "--command"
        || word.strip_prefix('-').is_some_and(|flags| {
            flags.ends_with('c') && flags.chars().all(|c| c.is_ascii_alphabetic())
        })
}

/// The directory each command runs in, following every `cd` before it that
/// is not confined to a subshell it is outside of. A `cd` to somewhere only
/// known at runtime, such as `$(pwd)`, is taken to stay put.
fn directories(commands: &[Command], cwd: &Path) -> Vec<PathBuf> {
    let mut moves: Vec<(&[usize], PathBuf)> = Vec::new();
    let mut previous = cwd.to_path_buf();
    let mut dirs = Vec::new();
    for command in commands {
        let dir = moves
            .iter()
            .rev()
            .find(|(scopes, _)| command.scopes.starts_with(scopes))
            .map_or_else(|| cwd.to_path_buf(), |(_, dir)| dir.clone());
        let words = plain(command);
        if let Some(launch) = launch(&words).filter(|l| l.name == "cd") {
            let mut targets = launch.args.iter().copied();
            let to = match targets.find(|a| *a == "-" || !a.starts_with('-')) {
                Some("-") => previous,
                Some(target) if is_partial(command, target) => dir.clone(),
                Some(target) => locate(target, &dir),
                None => locate("~", &dir),
            };
            previous = dir.clone();
            moves.push((&command.scopes, to));
        }
        dirs.push(dir);
    }
    dirs
}

/// `path` as an absolute path: resolved against `dir`, with `~` and `$HOME`
/// read as home and `..` folded. One that starts with another variable stays
/// as written.
pub fn locate(path: &str, dir: &Path) -> PathBuf {
    for name in ["~", "$HOME", "${HOME}"] {
        let Some(rest) = path.strip_prefix(name) else {
            continue;
        };
        if rest.is_empty() || rest.starts_with('/') {
            if let Some(home) = home() {
                return normalize(&home.join(rest.trim_start_matches('/')));
            }
        }
    }
    if path.starts_with('$') {
        return PathBuf::from(path);
    }
    normalize(&dir.join(path))
}

pub fn home() -> Option<PathBuf> {
    var("HOME")
        .ok()
        .filter(|h| !h.is_empty())
        .map(|h| normalize(Path::new(&h)))
}

/// `path` with `.` and `..` folded away, without touching the filesystem.
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each command `text` runs from `/w`, with its directory and limit.
    fn runs(text: &str) -> Vec<(String, String, Option<f64>)> {
        let mut found = Vec::new();
        for script in scripts(text, "/w").unwrap() {
            for (command, dir) in script.commands.iter().zip(&script.dirs) {
                let words = plain(command);
                let Some(launch) = launch(&words) else {
                    continue;
                };
                let limit = tighter(script.timeout, launch.timeout);
                let run = format!("{} {}", launch.name, launch.args.join(" "));
                found.push((run, dir.display().to_string(), limit));
            }
        }
        found
    }

    fn run(command: &str, dir: &str, limit: Option<f64>) -> (String, String, Option<f64>) {
        (command.to_string(), dir.to_string(), limit)
    }

    #[test]
    fn follows_wrappers_and_command_strings() {
        assert!(
            runs("sudo -nu x nice timeout -k 5 2m /bin/rg a").contains(&run(
                "rg a",
                "/w",
                Some(120.0)
            ))
        );
        assert!(runs("timeout 60 bash -c 'cd a && rg b'").contains(&run(
            "rg b",
            "/w/a",
            Some(60.0)
        )));
        assert!(runs("cat <<'EOF' | bash\nrg a\nEOF").contains(&run("rg a", "/w", None)));
        assert!(runs("command -v rg").is_empty());
    }

    #[test]
    fn follows_cd_until_its_subshell_ends() {
        let dir = |text: &str| runs(text).pop().unwrap().1;
        assert_eq!(dir("cd a && cd ../b && ls"), "/w/b");
        assert_eq!(dir("cd \"/x y\" && ls"), "/x y");
        assert_eq!(dir("(cd /x && make); ls"), "/w");
        assert_eq!(dir("if true; then cd /x; ls; fi"), "/x");
        assert_eq!(dir("cd a && cd - && ls"), "/w");
        // A target known only in part is taken to stay put.
        let scripts = scripts("cd \"$(dirname x)/..\" && ls", "/w").unwrap();
        assert!(scripts[0].dirs.iter().all(|dir| dir == Path::new("/w")));
    }
}
