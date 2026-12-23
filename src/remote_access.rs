//! Ask before any command that could reach another machine over ssh, rsync,
//! or a similar remote shell, tunnel or file transfer.
//!
//! The user's rule: Claude never connects to a server on its own, not even for
//! a read-only probe. It once ran three `ssh` probes against a live host to
//! look for files the user had not asked it to fetch. This guard answers `ask`
//! rather than `deny`, so every such command waits on a yes/no prompt and a
//! connection the user did ask for still goes through with their consent.
//!
//! Matching is deliberately broad. A program name counts wherever it stands as
//! a whole word once quotes and backslashes are removed, so `sudo ssh`,
//! `/usr/bin/ssh`, `bash -c "ssh ..."`, `X=ssh` and `s''sh` all ask, and so
//! does prose that merely mentions one. A comment never runs and is skipped.
//! Two kinds of text are data and are skipped too: the arguments of a program
//! that only reads, such as the pattern in `rg -e '(zip|ftp)'`, and a heredoc
//! that `cat` or `tee` writes out. Both count again when the line could run
//! what they hold: when their output reaches anything but a reader or text
//! filter, or the line also runs a script, an interpreter, or a program named
//! by a variable. A line the lexer cannot follow is read whole. A script the
//! command runs, as its program or through a launcher such as `bash`, `nu` or
//! `sudo`, is read and checked the same way, which catches a `fetch.nu` that
//! runs `scp`. A file the command only reads, as `grep` or `wc` would, is data
//! and is not checked. A false positive costs one prompt; a miss costs a
//! connection nobody approved.
//!
//! A connection only to hosts the settings file trusts does not ask, when it
//! is on the command line itself and not in a script (see `trusted_hosts`).

use std::cell::RefCell;
use std::fs::{metadata, read};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::slice::from_ref;
use std::sync::LazyLock;

use regex::Regex;

use crate::payload::Payload;
use crate::script::{
    launch, locate, plain, plain_text, scripts, seconds, takes_next, value_options, SHELLS,
};
use crate::shell::{assigned, basename, lex, unquote, unversioned, Command, Heredoc, Word};
use crate::trusted_hosts::{trusted_program, TRUSTED_HOSTS};

const PROGRAMS: &[&str] = &[
    "ssh",
    "scp",
    "sftp",
    "rsync",
    "sshfs",
    "sshpass",
    "ssh-copy-id",
    "autossh",
    "mosh",
    "telnet",
    "rsh",
    "rlogin",
    "rcp",
    "ftp",
    "lftp",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "pssh",
    "parallel-ssh",
    "pdsh",
    "ansible",
    "ansible-playbook",
];

/// Bash opens a raw socket for a redirect to one of these, with no program.
const DEVICES: &[&str] = &["/dev/tcp/", "/dev/udp/"];

/// Commands that run the word after them as a program or script. A version
/// suffix is ignored, so `python3` and `php8.3` count.
const LAUNCHERS: &[&str] = &[
    "sudo",
    "systemd-run",
    "doas",
    "env",
    "nohup",
    "time",
    "nice",
    "ionice",
    "exec",
    "command",
    "builtin",
    "timeout",
    "xargs",
    "stdbuf",
    "watch",
    "setsid",
    "source",
    ".",
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "fish",
    "nu",
    "python",
    "php",
    "perl",
    "ruby",
    "node",
    "deno",
    "bun",
    "npx",
    "tsx",
    "ts-node",
];
/// Shell keywords that can stand before a segment's program.
pub(crate) const KEYWORDS: &[&str] = &[
    "if", "then", "elif", "else", "while", "until", "do", "!", "{",
];
/// Programs that only read and print, so their arguments are data, each with
/// the options that would make it run a command. A long option also matches
/// its abbreviations, which getopt_long and git accept.
const READERS: &[(&str, &[&str])] = &[
    ("rg", &["--pre", "--hostname-bin"]),
    ("grep", &[]),
    ("egrep", &[]),
    ("fgrep", &[]),
    ("ag", &["--pager"]),
    ("ack", &["--pager", "--output"]),
    ("cat", &[]),
    ("head", &[]),
    ("tail", &[]),
    ("wc", &[]),
    ("ls", &[]),
    ("jq", &[]),
];
/// git subcommands that only read, as `READERS` lists them.
const GIT_READERS: &[(&str, &[&str])] = &[
    ("grep", &["-O", "--open-files-in-pager"]),
    ("log", &[]),
    ("show", &[]),
    ("diff", &[]),
    ("blame", &[]),
];
/// Programs whose arguments are only printed or compared.
pub(crate) const INERT: &[&str] = &["echo", "printf", "test", "[", "[["];
/// Programs that take text, on stdin or as arguments, without running it.
const PASSIVE: &[&str] = &[
    "sort", "uniq", "cut", "tr", "column", "nl", "tac", "rev", "paste", "fold", "fmt", "expand",
    "tee",
];
/// The options that take the next word as their value, as in `xargs -n 1`, for
/// each launcher that is not one of the wrappers `value_options` knows.
const VALUE_OPTIONS: &[(&str, &[&str])] = &[
    ("doas", &["-u", "-C"]),
    ("xargs", &["-I", "-L", "-n", "-P", "-s", "-d", "-a", "-E"]),
    ("watch", &["-n"]),
    ("sh", &["-o"]),
    ("bash", &["-o", "-O", "--rcfile", "--init-file"]),
    ("zsh", &["-o"]),
    ("dash", &["-o"]),
    ("ksh", &["-o"]),
    ("python", &["-m", "-W", "-X"]),
    ("php", &["-c", "-d"]),
    ("perl", &["-I"]),
    ("ruby", &["-I", "-r"]),
    ("node", &["-r", "--require", "--import"]),
    ("npx", &["-p", "--package"]),
];
const MAX_SCRIPT_BYTES: u64 = 256 * 1024;
/// Matches listed in full; any more are only named.
const MAX_HITS: usize = 6;
/// The most of a matched line a prompt quotes.
const EXCERPT_CHARS: usize = 120;

/// A whole word as a program name is spelled; `-` and `.` stay inside it so
/// `ssh-keygen` and `~/.ssh` are not mistaken for `ssh`.
static WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[A-Za-z0-9_.+-]+").unwrap());
static IDENTIFIER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*$").unwrap());

const ASK: &str = "CONFIRM: this command may connect to another machine.

Claude must never ssh, rsync, scp or otherwise reach a server on its own, not
even to read a file or list a directory. Approve only if you asked for this
exact connection. Otherwise decline, and Claude should write the command out
for you to run with the `!` prefix.";

/// A remote program or socket device found, where, and the whole line it is
/// on, so the prompt shows why it asks.
struct Hit {
    name: String,
    place: String,
    line: String,
}

/// Text that could run as code, and where it came from.
enum Live<'a> {
    Word(&'a Word),
    /// A heredoc's body and the program that reads it.
    Heredoc(&'a str, Option<&'a str>),
}

pub fn check(payload: &Payload) -> Option<String> {
    check_hosts(payload, TRUSTED_HOSTS)
}

fn check_hosts(payload: &Payload, trusted: &[&str]) -> Option<String> {
    let mut hits = command_hits(&payload.command, trusted);
    for script in script_files(&payload.command, &payload.cwd) {
        let Ok(bytes) = read(&script) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        for (name, n) in matches(&text) {
            let place = format!("{} line {}", script.display(), n + 1);
            add(&mut hits, name, place, text.lines().nth(n));
        }
    }
    if hits.is_empty() {
        return None;
    }
    Some(format!("{ASK}\n\nMatched:\n{}", report(&hits)))
}

/// Each remote program or socket device the command could run, skipping
/// text that is only data and connections only to `trusted` hosts. A command
/// the lexer cannot follow is read whole.
fn command_hits(command: &str, trusted: &[&str]) -> Vec<Hit> {
    let source = |n: usize| command.lines().nth(n);
    let mut hits = Vec::new();
    let Ok(commands) = lex(command) else {
        for (name, n) in matches(command) {
            add(&mut hits, name, "the command".to_string(), source(n));
        }
        return hits;
    };
    for live in Flow::new(&commands).live(trusted) {
        match live {
            Live::Word(word) => {
                for (name, n) in matches(&word.text) {
                    let line = source(word.line + n);
                    add(&mut hits, name, "the command".to_string(), line);
                }
            }
            Live::Heredoc(body, reader) => {
                let place = match reader {
                    Some(writer @ ("cat" | "tee")) => {
                        format!("the heredoc {writer} writes out, on a line that runs a script")
                    }
                    Some(reader) => format!("the heredoc {reader} reads"),
                    None => "a heredoc".to_string(),
                };
                for (name, n) in matches(body) {
                    add(&mut hits, name, place.clone(), body.lines().nth(n));
                }
            }
        }
    }
    hits
}

/// Records a match unless the same program was already found there.
fn add(hits: &mut Vec<Hit>, name: String, place: String, line: Option<&str>) {
    if hits.iter().any(|h| h.name == name && h.place == place) {
        return;
    }
    let line = line.unwrap_or_default().to_string();
    hits.push(Hit { name, place, line });
}

/// One line per place and line matched, naming the programs found there.
fn report(hits: &[Hit]) -> String {
    let mut groups: Vec<(Vec<&str>, &Hit)> = Vec::new();
    for hit in hits {
        match groups
            .iter_mut()
            .find(|(_, h)| h.place == hit.place && h.line == hit.line)
        {
            Some((names, _)) => names.push(&hit.name),
            None => groups.push((vec![&hit.name], hit)),
        }
    }
    let mut lines: Vec<String> = Vec::new();
    let mut shown: Vec<&str> = Vec::new();
    for (names, hit) in groups.iter().take(MAX_HITS) {
        shown.extend(names);
        let line = excerpt(&hit.line, names[0]);
        let names = names.join(", ");
        lines.push(match line.as_str() {
            "" => format!("- {names}, in {}", hit.place),
            line => format!("- {names}, in {}: {line}", hit.place),
        });
    }
    let mut rest: Vec<&str> = Vec::new();
    for (names, _) in groups.iter().skip(MAX_HITS) {
        for name in names {
            if !shown.contains(name) && !rest.contains(name) {
                rest.push(name);
            }
        }
    }
    if !rest.is_empty() {
        lines.push(format!("- and more: {}", rest.join(", ")));
    }
    lines.join("\n")
}

/// `line` trimmed, cut to a window around `name` when it is long.
fn excerpt(line: &str, name: &str) -> String {
    let line = line.trim();
    let chars: Vec<char> = line.chars().collect();
    if chars.len() <= EXCERPT_CHARS {
        return line.to_string();
    }
    let byte = WORD
        .find_iter(line)
        .find(|m| m.as_str() == name)
        .map(|m| m.start())
        .or_else(|| line.find(name))
        .unwrap_or(0);
    let at = line[..byte].chars().count();
    let start = at
        .saturating_sub(EXCERPT_CHARS / 3)
        .min(chars.len() - EXCERPT_CHARS);
    let end = start + EXCERPT_CHARS;
    let mut out = String::new();
    if start > 0 {
        out.push_str("...");
    }
    out.extend(&chars[start..end]);
    if end < chars.len() {
        out.push_str("...");
    }
    out
}

/// Each remote program or socket device in `text`, once, with the line it
/// is first on.
fn matches(text: &str) -> Vec<(String, usize)> {
    let mut found: Vec<(String, usize)> = Vec::new();
    for (n, line) in text.lines().enumerate() {
        for name in remote_programs(line) {
            if !found.iter().any(|(f, _)| *f == name) {
                found.push((name, n));
            }
        }
    }
    found
}

/// Follows where text goes on one command line: into a program that could
/// run it, or only into readers, printers and variables that are data too.
struct Flow<'a> {
    commands: &'a [Command],
    /// Nothing on the line runs a script, an interpreter or a variable.
    quiet: bool,
    /// Variables being checked, so a cycle between them reads as code.
    visiting: RefCell<Vec<&'a str>>,
}

impl<'a> Flow<'a> {
    fn new(commands: &'a [Command]) -> Self {
        Flow {
            commands,
            quiet: !commands.iter().any(runs_code),
            visiting: RefCell::new(Vec::new()),
        }
    }

    /// The words and heredoc bodies that could run as code: all of them,
    /// less a reader's arguments, a `for` loop's list, and a heredoc that
    /// `cat` or `tee` writes out, when nothing on the line could run those.
    /// A program that connects only to `trusted` hosts is left out too.
    fn live(&self, trusted: &[&str]) -> Vec<Live<'a>> {
        let mut live = Vec::new();
        for (i, command) in self.commands.iter().enumerate() {
            let data = self.data_from(i);
            let approved = trusted_program(self.commands, i, trusted);
            for (j, word) in command.words.iter().enumerate() {
                if approved == Some(j) {
                    continue;
                }
                if data.is_none_or(|start| j < start || word.redirect) {
                    live.push(Live::Word(word));
                }
            }
            let reader = program(&command.words);
            for heredoc in &command.heredocs {
                if !self.written_out(i, heredoc) {
                    live.push(Live::Heredoc(&heredoc.body, reader));
                }
            }
        }
        live
    }

    /// Whether command `i` only writes a heredoc out, and bash runs nothing
    /// in it.
    fn written_out(&self, i: usize, heredoc: &Heredoc) -> bool {
        heredoc.is_literal()
            && matches!(program(&self.commands[i].words), Some("cat" | "tee"))
            && self.output_is_data(i)
    }

    /// Where a command's data arguments start: a reader's arguments whose
    /// output stays data, or the list of a `for` loop whose variable does.
    fn data_from(&self, i: usize) -> Option<usize> {
        if !self.quiet {
            return None;
        }
        let words = &self.commands[i].words;
        if let Some((at, var)) = loop_var(words) {
            return self.inert(var).then_some(at + 3);
        }
        reader_args(words).filter(|_| self.output_is_data(i))
    }

    /// Whether a command's output stays data: it reaches the terminal, a
    /// file, or only programs and variables that take text without running
    /// it.
    fn output_is_data(&self, i: usize) -> bool {
        let command = &self.commands[i];
        let mut piped_on = self
            .commands
            .iter()
            .enumerate()
            .filter(|(_, c)| command.feeds(c));
        self.quiet
            && piped_on.all(|(k, c)| c.words.is_empty() || self.passive(k))
            && command
                .host
                .is_none_or(|host| self.passive(host) && self.output_is_data(host))
    }

    /// Whether a command takes text without running it, so a reader may
    /// feed it.
    fn passive(&self, i: usize) -> bool {
        let words = &self.commands[i].words;
        let Some(at) = program_index(words) else {
            // Only assignments, as in `h=$(rg x | wc -l)`.
            let mut names = words.iter().filter_map(|w| assigned(&w.text)).peekable();
            return names.peek().is_some() && names.all(|name| self.inert(name));
        };
        let name = words[at].text.as_str();
        let next = words.get(at + 1).map(|w| w.text.as_str());
        let git = || git_subcommand(words).map(|(_, sub)| sub);
        only_reads(words)
            || PASSIVE.contains(&name)
            || loop_var(words).is_some_and(|(_, var)| self.inert(var))
            || (name == "git" && matches!(git(), Some("commit" | "tag")))
            || (name == "gh" && matches!(next, Some("pr" | "issue")))
    }

    /// Whether a variable only ever holds data: every use of it is searched
    /// for, printed, compared, or assigned to a variable that is data too.
    fn inert(&self, var: &'a str) -> bool {
        if self.visiting.borrow().contains(&var) {
            return false;
        }
        self.visiting.borrow_mut().push(var);
        // Any `$` followed by the name counts, so `$lib` is a use of `l`:
        // the lexer drops backslashes, and too many uses only costs a prompt.
        let used = Regex::new(&format!(r"\$\{{?[#!]?{var}")).unwrap();
        let inert = self.commands.iter().enumerate().all(|(k, command)| {
            command.heredocs.iter().all(|h| !used.is_match(&h.body))
                && command.words.iter().enumerate().all(|(j, word)| {
                    !(word.text == var || used.is_match(&word.text)) || self.holds_data(k, j, var)
                })
        });
        self.visiting.borrow_mut().pop();
        inert
    }

    /// Whether word `j` of command `k` is only data, so `var` used in it
    /// stays data.
    fn holds_data(&self, k: usize, j: usize, var: &str) -> bool {
        let words = &self.commands[k].words;
        if words[j].redirect {
            return false;
        }
        let Some(at) = program_index(words) else {
            return assigned(&words[j].text).is_some_and(|name| self.inert(name));
        };
        if let Some((_, looped)) = loop_var(words) {
            return (j == at + 1 && looped == var) || (j >= at + 3 && self.inert(looped));
        }
        // An assignment before a program sets its environment, as
        // `GIT_SSH_COMMAND=` does.
        if j <= at {
            return false;
        }
        if INERT.contains(&words[at].text.as_str()) {
            return self.output_is_data(k);
        }
        self.data_from(k).is_some_and(|start| j >= start)
    }
}

/// For each command, where its data arguments start, if any: a reader's
/// arguments, or a `for` loop's list when nothing on the line could run it.
pub(crate) fn data_starts(commands: &[Command]) -> Vec<Option<usize>> {
    let flow = Flow::new(commands);
    commands
        .iter()
        .enumerate()
        .map(|(i, command)| reader_args(&command.words).or_else(|| flow.data_from(i)))
        .collect()
}

/// The text on a line that is only data, as written: heredocs `cat` or `tee`
/// writes out, a reader's arguments, and whatever is given to a program that
/// takes text without running it, such as a commit message. For a guard that
/// reads the raw line.
pub(crate) fn data_texts(commands: &[Command]) -> Vec<&str> {
    let flow = Flow::new(commands);
    let mut texts = Vec::new();
    for (i, command) in commands.iter().enumerate() {
        let passive = flow.passive(i) && flow.output_is_data(i);
        let data = |h: &&Heredoc| flow.written_out(i, h) || (passive && h.is_literal());
        texts.extend(
            command
                .heredocs
                .iter()
                .filter(data)
                .map(|h| h.body.as_str()),
        );
        if let Some(start) = flow.data_from(i).or(passive.then_some(0)) {
            // A substitution in a word still runs.
            let args = command.words[start..].iter();
            let args = args.filter(|w| !w.redirect && !w.partial);
            texts.extend(args.map(|w| w.raw.as_str()));
        }
    }
    texts
}

/// Whether a command could run a script, possibly one another command on
/// the line writes, or a command its arguments or input name.
fn runs_code(command: &Command) -> bool {
    let words = &command.words;
    let Some(at) = program_index(words) else {
        return false;
    };
    let name = words[at].text.as_str();
    // `npx eslint` runs a package; `npx tsx x` is caught by its arguments.
    let launches = is_launcher(name) && name != "npx";
    if name.is_empty() || name.contains(['$', '/']) || name == "eval" || launches {
        return true;
    }
    // As in `find . -exec bash {} ;`. A reader's arguments are only data, and
    // `cd` or a relative path such as `packages/node` names a directory.
    name != "cd"
        && reader_args(words).is_none()
        && words[at + 1..].iter().any(|w| {
            let named = !w.text.contains('/') || w.text.starts_with('/');
            named && w.text != "." && is_launcher(&w.text)
        })
}

/// A `for` loop's variable and where its `for` stands, as in
/// `for l in a b c`.
fn loop_var(words: &[Word]) -> Option<(usize, &str)> {
    let at = program_index(words)?;
    let var = words.get(at + 1)?.text.as_str();
    let named = words[at].text == "for" && words.get(at + 2)?.text == "in";
    (named && IDENTIFIER.is_match(var)).then_some((at, var))
}

/// Whether a command only reads or prints, so its arguments and input are
/// data.
pub(crate) fn only_reads(words: &[Word]) -> bool {
    reader_args(words).is_some() || program(words).is_some_and(|name| INERT.contains(&name))
}

/// Where a reader's data arguments start, if the command is a reader and
/// none of its options makes it run a command.
fn reader_args(words: &[Word]) -> Option<usize> {
    let name = program(words)?;
    let (start, options) = if name == "git" {
        let (at, sub) = git_subcommand(words)?;
        (at + 1, GIT_READERS.iter().find(|(r, _)| *r == sub)?.1)
    } else {
        let at = program_index(words)?;
        (at + 1, READERS.iter().find(|(r, _)| *r == name)?.1)
    };
    let runs = words[start..]
        .iter()
        .any(|w| !w.redirect && runs_command(&w.text, options));
    (!runs).then_some(start)
}

/// Whether `word` is one of `options`, a long one perhaps abbreviated or
/// given a value with `=`, a short one perhaps in a cluster such as `-nO`.
fn runs_command(word: &str, options: &[&str]) -> bool {
    options
        .iter()
        .any(|option| match option.strip_prefix("--") {
            Some(long) => word.strip_prefix("--").is_some_and(|given| {
                let name = given.split('=').next().unwrap_or(given);
                !name.is_empty() && long.starts_with(name)
            }),
            None => word.starts_with('-') && !word.starts_with("--") && word.contains(&option[1..]),
        })
}

/// git's subcommand and its index, past the global options that change
/// nothing about what it runs. Any other global option, such as `-c`,
/// answers `None`.
fn git_subcommand(words: &[Word]) -> Option<(usize, &str)> {
    let mut i = program_index(words)? + 1;
    while let Some(word) = words.get(i) {
        match word.text.as_str() {
            _ if word.redirect => i += 1,
            "-C" => i += 2,
            "--no-pager" | "-P" | "--no-optional-locks" => i += 1,
            sub if sub.starts_with('-') => return None,
            sub => return Some((i, sub)),
        }
    }
    None
}

/// The program a command runs, as written.
fn program(words: &[Word]) -> Option<&str> {
    program_index(words).map(|i| words[i].text.as_str())
}

/// Where a command's program stands, past assignments, any redirect written
/// before it, and wrappers such as `timeout 60`.
pub(crate) fn program_index(words: &[Word]) -> Option<usize> {
    let (places, texts): (Vec<usize>, Vec<&str>) = words
        .iter()
        .enumerate()
        .filter(|(_, w)| !w.redirect)
        .map(|(i, w)| (i, w.text.as_str()))
        .unzip();
    let args = launch(&texts)?.args.len();
    Some(places[places.len() - args - 1])
}

/// Each remote program or socket device named in `text`, once, in order.
fn remote_programs(text: &str) -> Vec<String> {
    let plain = unquote(text);
    let mut found: Vec<String> = Vec::new();
    let mut add = |name: &str| {
        if !found.iter().any(|f| f == name) {
            found.push(name.to_string());
        }
    };
    for word in WORD.find_iter(&plain) {
        if PROGRAMS.contains(&word.as_str()) {
            add(word.as_str());
        }
    }
    for device in DEVICES {
        if plain.contains(device) {
            add(device);
        }
    }
    found
}

/// Script files the command runs: a path it executes, or a file a launcher
/// such as `bash` or `nu` runs. Files it only reads are left alone.
fn script_files(command: &str, cwd: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut unread = Vec::new();
    if let Ok(scripts) = scripts(command, cwd) {
        for script in scripts {
            for (command, dir) in script.commands.iter().zip(&script.dirs) {
                add_script(&mut found, &plain(command), from_ref(dir));
            }
            unread.extend(script.unread);
        }
    } else {
        unread.push(plain_text(command, Path::new(cwd)));
    }
    for text in &unread {
        for words in &text.commands {
            let words: Vec<&str> = words.iter().map(String::as_str).collect();
            add_script(&mut found, &words, &text.dirs);
        }
    }
    found
}

/// Adds the script file a command runs, looked for in each of `dirs`.
fn add_script(found: &mut Vec<PathBuf>, words: &[&str], dirs: &[PathBuf]) {
    let Some((program, launched)) = program_of(words) else {
        return;
    };
    // A bare name runs from PATH unless a launcher reads it as a file.
    if !launched && !program.contains('/') {
        return;
    }
    for dir in dirs {
        let path = locate(program, dir);
        let Ok(meta) = metadata(&path) else {
            continue;
        };
        let runnable = launched || meta.permissions().mode() & 0o111 != 0;
        if meta.is_file() && meta.len() <= MAX_SCRIPT_BYTES && runnable && !found.contains(&path) {
            found.push(path);
        }
    }
}

/// The word a simple command runs as its program, past any assignments,
/// keywords, launchers and their options, and whether a launcher ran it.
/// `php -l` and `bash -n` only check syntax, so their file is not run.
fn program_of<'a>(words: &[&'a str]) -> Option<(&'a str, bool)> {
    let mut launcher = None;
    let mut values: &[&str] = &[];
    let mut words = words.iter().copied();
    while let Some(word) = words.next() {
        let checks = match launcher {
            Some("php") => matches!(word, "-l" | "--syntax-check"),
            // To `nu`, `-n` means to read no config.
            Some(name) => SHELLS.contains(&name) && name != "nu" && word == "-n",
            None => false,
        };
        if checks {
            return None;
        }
        // A number is a count or duration, such as `timeout 5s` takes.
        let passed = word.contains('=')
            || word.starts_with('-')
            || seconds(word).is_some()
            || KEYWORDS.contains(&word);
        if takes_next(word, values) {
            words.next();
        } else if is_launcher(word) {
            let name = unversioned(word);
            launcher = Some(name);
            values = launcher_values(name);
        } else if !passed {
            return Some((word, launcher.is_some()));
        }
    }
    None
}

/// The options of the launcher `name` that take the next word as their value.
fn launcher_values(name: &str) -> &'static [&'static str] {
    value_options(name)
        .or_else(|| {
            let own = VALUE_OPTIONS.iter().find(|(l, _)| *l == name)?;
            Some(own.1)
        })
        .unwrap_or_default()
}

fn is_launcher(word: &str) -> bool {
    LAUNCHERS.contains(&basename(word)) || LAUNCHERS.contains(&unversioned(word))
}

#[cfg(test)]
mod tests {
    use std::env::temp_dir;
    use std::fs::{create_dir_all, remove_dir_all, set_permissions, write, Permissions};
    use std::process::id;

    use super::*;

    const TRUSTED: &[&str] = &["dev", "*.staging.example.com"];

    fn bash_in(cwd: &str, command: &str) -> Option<String> {
        trusting(&[], cwd, command)
    }

    /// Checks with these hosts trusted, whatever the settings file says.
    fn trusting(hosts: &[&str], cwd: &str, command: &str) -> Option<String> {
        let payload = Payload {
            tool_name: "Bash".to_string(),
            command: command.to_string(),
            cwd: cwd.to_string(),
            ..Payload::default()
        };
        check_hosts(&payload, hosts)
    }

    fn bash(command: &str) -> Option<String> {
        bash_in("", command)
    }

    /// A scratch directory unique to one test, removed when dropped.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Scratch {
            let dir = temp_dir().join(format!("claude-hooks-remote-{name}-{}", id()));
            create_dir_all(&dir).unwrap();
            Scratch(dir)
        }

        fn write(&self, name: &str, content: &str, mode: u32) {
            let path = self.0.join(name);
            create_dir_all(path.parent().unwrap()).unwrap();
            write(&path, content).unwrap();
            set_permissions(&path, Permissions::from_mode(mode)).unwrap();
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = remove_dir_all(&self.0);
        }
    }

    #[test]
    fn asks_for_plain_remote_commands() {
        let reason = bash("ssh -p 2222 deploy@example.com 'ls /srv/app'").unwrap();
        assert!(reason.starts_with("CONFIRM:"));
        assert!(reason.ends_with(
            "Matched:\n- ssh, in the command: ssh -p 2222 deploy@example.com 'ls /srv/app'"
        ));
        assert!(bash("scp -P 2222 deploy@example.com:/srv/a.txt ./a.txt").is_some());
        assert!(bash("rsync -av ./dist/ deploy@example.com:/srv/app/").is_some());
        assert!(bash("rsync -a src/ backup/").is_some());
        assert!(bash("sftp deploy@example.com").is_some());
        assert!(bash("ssh-copy-id deploy@example.com").is_some());
        assert!(bash("nc -z example.com 22").is_some());
        assert!(bash("curl -O sftp://example.com/a.txt").is_some());
    }

    #[test]
    fn asks_wherever_the_program_stands() {
        assert!(bash("/usr/bin/ssh example.com").is_some());
        assert!(bash("sudo ssh example.com").is_some());
        assert!(bash("timeout 5 ssh example.com uptime").is_some());
        assert!(bash("cd /srv && env FOO=1 ssh example.com").is_some());
        assert!(bash(r#"bash -c "ssh example.com""#).is_some());
        assert!(bash("echo example.com | xargs -I{} ssh {} uptime").is_some());
        assert!(bash("H=example.com; X=ssh; $X $H").is_some());
        assert!(bash("git -c core.sshCommand=ssh fetch").is_some());
        assert!(bash("echo $(which ssh)").is_some());
        assert!(bash("ls\nssh example.com").is_some());
    }

    #[test]
    fn sees_through_quoting_and_escapes() {
        assert!(bash("s''sh example.com").is_some());
        assert!(bash(r#"s""sh example.com"#).is_some());
        assert!(bash(r"s\sh example.com").is_some());
        assert!(bash(r"r\sync -a a/ example.com:b/").is_some());
    }

    #[test]
    fn asks_for_bash_network_redirects() {
        let reason = bash("exec 3<>/dev/tcp/example.com/22").unwrap();
        assert!(reason.ends_with("- /dev/tcp/, in the command: exec 3<>/dev/tcp/example.com/22"));
    }

    #[test]
    fn reads_scripts_the_command_names() {
        let scratch = Scratch::new("scripts");
        let dir = scratch.0.to_str().unwrap();
        scratch.write(
            "fetch.nu",
            "scp -P 2222 deploy@example.com:/a.txt .\n",
            0o644,
        );
        scratch.write("tool", "#!/bin/sh\nrsync -a a/ example.com:b/\n", 0o755);
        scratch.write("notes", "rsync later\n", 0o644);
        scratch.write("build.sh", "cargo build\n", 0o755);

        let reason = bash_in(dir, "nu fetch.nu").unwrap();
        assert!(reason.contains("fetch.nu line 1: scp -P 2222 deploy@example.com:/a.txt ."));
        assert!(bash_in(dir, "./tool --flag").is_some());
        assert!(bash(&format!("cd {dir} && nu ./fetch.nu")).is_some());
        assert!(bash(&format!("{dir}/tool")).is_some());
        assert!(bash_in(dir, "./build.sh").is_none());
        assert!(bash_in(dir, "wc -l ./notes").is_none());
    }

    #[test]
    fn reads_scripts_however_they_are_launched() {
        let scratch = Scratch::new("launched");
        let dir = scratch.0.to_str().unwrap();
        scratch.write("fetch.nu", "scp deploy@example.com:/a.txt .\n", 0o644);
        scratch.write("tool", "#!/bin/sh\nrsync -a a/ example.com:b/\n", 0o755);

        assert!(bash_in(dir, "sudo -u deploy nu fetch.nu").is_some());
        assert!(bash_in(dir, "timeout 5s ./tool").is_some());
        assert!(bash_in(dir, "/usr/bin/env FOO=1 python3 fetch.nu").is_some());
        assert!(bash_in(dir, "source fetch.nu").is_some());
        assert!(bash_in(dir, ". ./fetch.nu").is_some());
        assert!(bash_in(dir, "if ./tool; then echo ok; fi").is_some());
        assert!(bash_in(dir, "ls | xargs -n 1 ./tool").is_some());
        assert!(bash_in(dir, "echo $(./tool)").is_some());
        assert!(bash_in(dir, "sudo -n ./tool").is_some());
        assert!(bash_in(dir, "python3 -u fetch.nu").is_some());
        assert!(bash_in(dir, "python3 -W ignore fetch.nu").is_some());
        assert!(bash_in(dir, "bash -euo pipefail fetch.nu").is_some());
        assert!(bash_in(dir, "npx tsx fetch.nu").is_some());
        assert!(bash_in(dir, "npx eslint src").is_none());
    }

    #[test]
    fn reads_the_script_in_the_directory_it_runs_in() {
        let scratch = Scratch::new("dirs");
        let dir = scratch.0.to_str().unwrap();
        scratch.write("tool.py", "print(1)\n", 0o644);
        scratch.write("scripts/tool.py", "run(['ssh', 'h'])\n", 0o644);
        assert!(bash_in(dir, "cd scripts && python3 tool.py").is_some());
        assert!(bash_in(dir, "(cd scripts && ls); python3 tool.py").is_none());
        // A line the lexer cannot follow could run it from either.
        assert!(bash_in(dir, "cd scripts; python3 tool.py; echo )").is_some());
    }

    #[test]
    fn ignores_scripts_the_command_only_reads() {
        let scratch = Scratch::new("read");
        let app = scratch.0.join("app");
        // A state list in a regex names `nc`, as North Carolina.
        scratch.write("app/config/states.php", "'/(ca|nc|ny)/'\n", 0o644);
        scratch.write("fetch.nu", "scp deploy@example.com:/a.txt .\n", 0o755);
        let dir = scratch.0.to_str().unwrap();

        let read = format!(
            "cd {}; ls config/states.php 2>&1; grep -n x config/states.php; wc -l config/states.php",
            app.display()
        );
        assert!(bash(&read).is_none());
        assert!(bash_in(dir, "grep -n deploy fetch.nu").is_none());
        assert!(bash_in(dir, "cat ./fetch.nu | head").is_none());
        assert!(bash_in(dir, "cp fetch.nu fetch.nu.bak").is_none());
    }

    #[test]
    fn ignores_local_ssh_tooling() {
        assert!(bash("ssh-keygen -l -f key.pub").is_none());
        assert!(bash("ssh-add -l").is_none());
        assert!(bash("ls -la ~/.ssh/").is_none());
        assert!(bash("grep -n Host sshd_config").is_none());
    }

    #[test]
    fn ignores_what_readers_search_for() {
        assert!(bash(r#"rg -e "(zip|ftp)" src"#).is_none());
        assert!(bash(r"rg -n '^(ssh|dest|host)\b' Justfile").is_none());
        assert!(bash(r#"rg -n -i "require\(['\"](zip|ftp|http)" src | head"#).is_none());
        assert!(bash("ls conf.d/ | rg -iv '(ftp|zip)' | sort | cut -c1-80").is_none());
        assert!(bash("git log -S rsync --oneline").is_none());
        assert!(bash("git -C app grep -n 'ftp_connect'").is_none());
        assert!(bash("if rg -q ftp f; then echo found; fi").is_none());
        assert!(bash("# Look for callers in src/lib\nrg -n 'ftp' src/lib").is_none());
        assert!(bash("timeout 60 rg -n 'ftp' src").is_none());
        assert!(bash("{ rg -n 'ftp' src; git status; } | head -50").is_none());
        assert!(bash("rg -n 'ftp' src | sort | head && make").is_none());
        assert!(bash("cd packages/node && rg -n 'ftp' .").is_none());
        assert!(bash("[ -n \"$(rg -l 'ftp' src)\" ] && echo y").is_none());
        assert!(bash("npx eslint src; rg -n 'ftp' src").is_none());
    }

    #[test]
    fn ignores_heredocs_written_to_files() {
        assert!(bash("cat > notes.md <<'EOF'\nssh h\nEOF").is_none());
        assert!(bash("sed -i s/a/b/ s.md && cat >> s.md <<EOF\nansible\nEOF").is_none());
        let commit = "git commit -m \"$(cat <<'EOF'\nAsk before rsync\nEOF\n)\"";
        assert!(bash(commit).is_none());
    }

    #[test]
    fn asks_when_a_reader_could_run_something() {
        assert!(bash("rg ftp $(ssh h ls)").is_some());
        assert!(bash("rg ftp <(ssh h ls)").is_some());
        assert!(bash("grep -l x | xargs ssh").is_some());
        assert!(bash("cat < /dev/tcp/example.com/80").is_some());
        // Options that run a command.
        assert!(bash("rg --pre ssh x").is_some());
        assert!(bash("rg --pr=ssh x").is_some());
        assert!(bash("git grep -nO ssh x").is_some());
        assert!(bash("git grep --open-files=ssh x").is_some());
        assert!(bash("git -c core.pager=ssh log").is_some());
        // Output that reaches a program that could run it.
        assert!(bash("rg -o 'ssh h' notes | bash").is_some());
        assert!(bash("rg -o 'ssh h' notes | sed e").is_some());
        assert!(bash("rg -o 'ssh h' notes > run.sh; bash run.sh").is_some());
        assert!(bash("$(rg -o 'ssh h' notes)").is_some());
        assert!(bash("eval \"$(rg -o 'ssh h' notes)\"").is_some());
        assert!(bash("awk \"$(rg -o 'ssh h' notes)\"").is_some());
        assert!(bash("rg -o 'ssh h' notes | xargs -0 echo").is_some());
    }

    #[test]
    fn asks_when_a_heredoc_could_run() {
        assert!(bash("bash <<EOF\nssh h\nEOF").is_some());
        assert!(bash("python3 - <<'EOF'\nrun(['ssh', 'h'])\nEOF").is_some());
        assert!(bash("cat <<'EOF' | sh\nssh h\nEOF").is_some());
        assert!(bash("cat > f <<EOF\n$(ssh h ls)\nEOF").is_some());
        assert!(bash("cat > f.sh <<'EOF'\nssh h\nEOF\nbash f.sh").is_some());
        assert!(bash("cat > f.sh <<'EOF'\nssh h\nEOF\nchmod +x f.sh && ./f.sh").is_some());
        assert!(bash("tee f <<'EOF' | sed e\nssh h\nEOF").is_some());
    }

    #[test]
    fn ignores_loop_lists_that_only_feed_searches() {
        let search =
            r#"for l in zip ftp; do h=$(rg -n "lib\(.*${l}" app | wc -l); echo "$l $h"; done"#;
        assert!(bash(search).is_none());
        let git = r#"for lib in ftp zip; do echo "== $lib"; git grep -n -e "import $lib" HEAD | wc -l; done"#;
        assert!(bash(git).is_none());
        assert!(bash(r#"for l in ssh zip; do [ "$l" = zip ] && echo "$l"; done"#).is_none());
        assert!(bash("for f in $(rg -l ftp src); do wc -l \"$f\"; done").is_none());
    }

    #[test]
    fn asks_when_a_loop_variable_could_run() {
        assert!(bash("for l in ssh scp; do $l example.com; done").is_some());
        assert!(bash("for l in ssh; do echo $l h | bash; done").is_some());
        assert!(bash("for l in ssh; do echo $l h | sed e; done").is_some());
        assert!(bash("for l in ssh; do GIT_SSH_COMMAND=$l git fetch; done").is_some());
        assert!(bash("for l in ssh; do export l; make; done").is_some());
        assert!(bash("for l in ssh; do x=$l; done; $x h").is_some());
        assert!(bash("for l in ssh; do x=$l; find . -exec $x {} +; done").is_some());
        assert!(bash("for l in ssh; do cat <<EOF\n$l\nEOF\ndone").is_some());
        assert!(bash("for l in ssh; do f $l; done").is_some());
        // A variable assigned a reader's output is only data while every
        // use of it is.
        assert!(bash("x=$(rg -o 'ssh h' notes); $x").is_some());
        assert!(bash("x=$(rg -o 'ssh h' notes); awk \"$x\"").is_some());
        assert!(bash("x=$(rg -o 'ssh h' notes); echo \"$x\"").is_none());
    }

    #[test]
    fn reads_whole_lines_the_lexer_cannot_follow() {
        assert!(bash("rg 'ftp").is_some());
        assert!(bash("rg ftp; echo )").is_some());
    }

    #[test]
    fn quotes_the_line_that_matched() {
        let reason = bash("ls\nssh example.com uptime").unwrap();
        assert!(reason.ends_with("- ssh, in the command: ssh example.com uptime"));

        let script = "cd app && python3 - <<'EOF'\nimport os\nnc = [l for l in ls]\nEOF";
        let reason = bash(script).unwrap();
        assert!(reason.ends_with("- nc, in the heredoc python3 reads: nc = [l for l in ls]"));

        let long = format!("echo {} ssh h {}", "a".repeat(200), "b".repeat(200));
        let reason = bash(&long).unwrap();
        let line = reason.lines().last().unwrap();
        assert!(line.starts_with("- ssh, in the command: ...aaa"), "{line}");
        assert!(
            line.contains("ssh h bbb") && line.ends_with("bbb..."),
            "{line}"
        );
    }

    #[test]
    fn names_the_rest_past_a_handful() {
        let lines = "ssh a\nscp b\nsftp c\nrsync d\ntelnet e\nnc f\nsocat g\nssh h\nmosh i";
        let reason = bash(lines).unwrap();
        assert!(reason.ends_with("\n- nc, in the command: nc f\n- and more: socat, mosh"));
    }

    #[test]
    fn lists_a_line_once_for_all_it_matches() {
        let reason = bash("cat > f.py <<'EOF'\nP = 'ssh scp'\nEOF\npython3 f.py").unwrap();
        let written = "the heredoc cat writes out, on a line that runs a script";
        assert!(reason.ends_with(&format!(
            "Matched:\n- ssh, scp, in {written}: P = 'ssh scp'"
        )));
    }

    #[test]
    fn does_not_read_a_file_php_only_lints() {
        let scratch = Scratch::new("lint");
        let dir = scratch.0.to_str().unwrap();
        scratch.write("ftp.php", "<?php ftp_connect($h); $x = 'ftp';\n", 0o644);
        assert!(bash_in(dir, "php -l ftp.php").is_none());
        assert!(bash_in(dir, "php8.3 --syntax-check ftp.php").is_none());
        assert!(bash_in(dir, "php ftp.php").is_some());
    }

    #[test]
    fn allows_connections_only_to_trusted_hosts() {
        for command in [
            "ssh dev",
            "ssh -p 2222 deploy@DEV 'ls /srv/app'",
            "ssh -o BatchMode=yes -oConnectTimeout=5 -tt dev -v -- uptime",
            "ssh a.staging.example.com uptime | head -5",
            "if ssh dev true; then echo up; fi",
            "scp -rP 2222 ./a:b.txt deploy@dev:/srv/",
            "scp dev:/a a.staging.example.com:/b",
            "rsync -avz --delete --exclude=.git dist/ dev:/srv/app/",
            "sftp deploy@dev:/srv",
        ] {
            assert!(trusting(TRUSTED, "", command).is_none(), "{command}");
        }
    }

    #[test]
    fn asks_when_any_destination_is_not_trusted() {
        for command in [
            "ssh prod 'ping dev'",
            "ssh dev@prod",
            "ssh dev.evil.com",
            "ssh staging.example.com.evil.com",
            "ssh dev uptime; ssh prod uptime",
            "ssh dev 'ssh prod uptime'",
            "ssh dev <<'EOF'\nssh prod\nEOF",
            "scp dev:/a prod:/b",
            "scp - prod:/b",
            "rsync -a prod:/a dev:/b",
            "rsync -a a/ b/",
            "sftp prod:dev",
            "nc dev 22",
        ] {
            assert!(trusting(TRUSTED, "", command).is_some(), "{command}");
        }
    }

    #[test]
    fn asks_when_a_trusted_destination_could_be_another() {
        for command in [
            "ssh $HOST",
            "ssh dev$(cat suffix)",
            "ssh dev$SUFFIX",
            "ssh -p {22,prod} dev",
            "ssh dev $OPTIONS uptime",
            "ssh -J prod dev",
            "ssh dev -J prod",
            "ssh -vJprod dev",
            "ssh -W prod:22 dev",
            "ssh -L 8080:prod:80 dev",
            "ssh -S /tmp/prod.sock dev",
            "ssh -F other.conf dev",
            "ssh -o ProxyCommand=./hop dev",
            "ssh -o HostName=prod dev",
            "ssh -o 'User=a\nProxyJump=prod' dev",
            "scp $SRC dev:/a",
            "scp x{/a,prod:/b} dev:/c",
            "rsync -e ./hop a/ dev:/b",
            "rsync -ave ./hop a/ dev:/b",
            "rsync --rsh=./hop a/ dev:/b",
            "RSYNC_RSH=./hop rsync a/ dev:/b",
            "export RSYNC_RSH=./hop; rsync a/ dev:/b",
            "sftp -b batch dev",
        ] {
            assert!(trusting(TRUSTED, "", command).is_some(), "{command}");
        }
    }

    #[test]
    fn asks_for_a_trusted_host_inside_a_script() {
        let scratch = Scratch::new("trusted");
        let dir = scratch.0.to_str().unwrap();
        scratch.write("deploy.sh", "ssh dev uptime\n", 0o755);
        assert!(trusting(TRUSTED, dir, "./deploy.sh").is_some());
    }

    #[test]
    fn ignores_everything_else() {
        assert!(bash("git status && git log --oneline -5").is_none());
        assert!(bash("npm test").is_none());
        assert!(bash("node blast.js -c campaigns/x/settings.json --test").is_none());
        assert!(bash("cargo build --release").is_none());
        assert!(bash("grep -rn sync src/").is_none());
    }
}
