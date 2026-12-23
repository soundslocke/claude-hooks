//! Tells whether an ssh, scp, sftp or rsync command connects only to hosts
//! the settings file trusts, so `remote-access` need not ask about it.
//!
//! The answer is yes only when every word that could pick the destination is
//! understood. A destination held in a variable, an option not listed here
//! (`-J`, `-o ProxyCommand=`, `rsync -e`), a wrapper such as `timeout`, or an
//! assignment before the program all answer no, and the guard asks as before.
//! Names are compared as typed, so an alias from `~/.ssh/config` is trusted
//! by its own name, wherever the config points it.

use std::sync::LazyLock;

use regex::Regex;

use crate::remote_access::{program_index, KEYWORDS};
use crate::shell::{Command, Word};

include!(concat!(env!("OUT_DIR"), "/trusted_hosts.rs"));

/// The options of a program that leave its destination alone: letters that
/// stand alone, letters that take a value, and long names.
struct Options {
    flags: &'static str,
    valued: &'static str,
    long: &'static [&'static str],
}

/// Tunnels (`-L`, `-R`, `-D`, `-W`) and control sockets (`-S`) are left out,
/// since both can reach a host other than the one named.
const SSH: Options = Options {
    flags: "46AaCfGgKkMNnqsTtVvXxYy",
    valued: "BbceEilmop",
    long: &[],
};
const SCP: Options = Options {
    flags: "346ABCOpqRrTv",
    valued: "cilPo",
    long: &[],
};
/// `-b` is left out, since a batch file can run local commands.
const SFTP: Options = Options {
    flags: "46AaCfNpqrv",
    valued: "BcilPRo",
    long: &[],
};
/// `-e` is left out, since it names the program that connects.
const RSYNC: Options = Options {
    flags: "0ACDEHIJKLNOPRSUWXabcdghiklmnopqrstuvxyz",
    valued: "",
    long: RSYNC_LONG,
};
const RSYNC_LONG: &[&str] = &[
    "append",
    "archive",
    "backup",
    "backup-dir",
    "bwlimit",
    "checksum",
    "chmod",
    "chown",
    "compress",
    "copy-links",
    "delay-updates",
    "delete",
    "delete-after",
    "delete-before",
    "delete-delay",
    "delete-during",
    "delete-excluded",
    "dirs",
    "dry-run",
    "exclude",
    "exclude-from",
    "existing",
    "filter",
    "group",
    "hard-links",
    "human-readable",
    "ignore-existing",
    "include",
    "include-from",
    "info",
    "inplace",
    "itemize-changes",
    "links",
    "max-size",
    "min-size",
    "mkpath",
    "no-group",
    "no-owner",
    "no-perms",
    "no-times",
    "numeric-ids",
    "omit-dir-times",
    "one-file-system",
    "out-format",
    "owner",
    "partial",
    "partial-dir",
    "perms",
    "progress",
    "prune-empty-dirs",
    "quiet",
    "recursive",
    "relative",
    "safe-links",
    "size-only",
    "stats",
    "times",
    "timeout",
    "update",
    "verbose",
];
/// `-o` settings that leave the destination alone, in lowercase.
const SETTINGS: &[&str] = &[
    "batchmode",
    "connectionattempts",
    "connecttimeout",
    "identitiesonly",
    "loglevel",
    "passwordauthentication",
    "port",
    "preferredauthentications",
    "requesttty",
    "serveralivecountmax",
    "serveraliveinterval",
    "user",
];

static SETTING: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([A-Za-z]+)=[A-Za-z0-9,._-]+$").unwrap());
/// `host` or `user@host`.
static ADDRESS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:[A-Za-z0-9._-]+@)?([A-Za-z0-9._-]+)$").unwrap());

/// The index of command `i`'s program, if it is a file transfer or remote
/// shell that connects only to hosts matching `trusted`. Its other words are
/// not vouched for: in `ssh dev 'ssh prod'` the second `ssh` still counts.
pub(crate) fn trusted_program(commands: &[Command], i: usize, trusted: &[&str]) -> Option<usize> {
    if trusted.is_empty() {
        return None;
    }
    let words = &commands[i].words;
    let at = program_index(words)?;
    let assigns = words[..at]
        .iter()
        .any(|w| !w.redirect && !KEYWORDS.contains(&w.text.as_str()));
    // A substitution adds no text to its word, so `ssh dev$(x)` reads as
    // `ssh dev`. RSYNC_RSH, perhaps exported, names rsync's transport.
    let substitutes = commands.iter().any(|c| c.host == Some(i));
    let transport = commands
        .iter()
        .flat_map(|c| &c.words)
        .any(|w| w.text.contains("RSYNC_"));
    if assigns || substitutes || transport {
        return None;
    }

    let args: Vec<&str> = words[at + 1..]
        .iter()
        .filter(|w: &&Word| !w.redirect)
        .map(|w| w.text.as_str())
        .collect();
    let hosts = match words[at].text.as_str() {
        "ssh" => ssh_host(&args).map(|host| vec![host]),
        "scp" => transfer_hosts(&args, &SCP),
        "rsync" => transfer_hosts(&args, &RSYNC),
        "sftp" => sftp_host(&args).map(|host| vec![host]),
        _ => None,
    }?;
    let all = hosts
        .iter()
        .all(|host| trusted.iter().any(|pattern| matches(pattern, host)));
    (all && !hosts.is_empty()).then_some(at)
}

/// Where `ssh` connects. It reads options after the destination too, up to
/// the first word of the remote command.
fn ssh_host<'a>(args: &[&'a str]) -> Option<&'a str> {
    let at = skip_options(args, 0, &SSH)?;
    let host = address_host(args.get(at)?)?;
    let rest = skip_options(args, at + 1, &SSH)?;
    // A variable there could hold another option, such as `-J`.
    let opaque = args
        .get(rest)
        .is_some_and(|w| w.starts_with(['$', '`', '{', '*', '?', '[']));
    (!opaque).then_some(host)
}

/// Where `sftp` connects: its one operand, `host` or `host:path`.
fn sftp_host<'a>(args: &[&'a str]) -> Option<&'a str> {
    let at = skip_options(args, 0, &SFTP)?;
    let [destination] = args[at..] else {
        return None;
    };
    if expands(destination) || destination.contains("://") {
        return None;
    }
    address_host(destination.split(':').next()?)
}

/// Every host among the operands of `scp` or `rsync`. `None` when an operand
/// or option is not understood.
fn transfer_hosts<'a>(args: &[&'a str], options: &Options) -> Option<Vec<&'a str>> {
    let mut hosts = Vec::new();
    let mut i = 0;
    while let Some(&arg) = args.get(i) {
        // A lone `-` is an operand.
        if arg.starts_with('-') && arg != "-" {
            i = skip_options(args, i, options)?;
        } else {
            if expands(arg) {
                return None;
            }
            // A colon before any slash marks a remote path.
            match arg.split_once(':') {
                Some((_, path)) if path.starts_with("//") => return None,
                Some((address, _)) if !address.contains('/') => {
                    hosts.push(address_host(address)?);
                }
                _ => {}
            }
            i += 1;
        }
    }
    Some(hosts)
}

/// The index past any options at `i`, each of which must be one of
/// `options`. `None` at one that is not. A `--` ends them.
fn skip_options(args: &[&str], mut i: usize, options: &Options) -> Option<usize> {
    while let Some(arg) = args.get(i) {
        let Some(cluster) = arg.strip_prefix('-').filter(|c| !c.is_empty()) else {
            break;
        };
        i += 1;
        if cluster == "-" {
            // Before a destination, what follows `--` may yet be an option.
            let ends = !args.get(i).is_some_and(|next| next.starts_with('-'));
            return ends.then_some(i);
        }
        if let Some(long) = cluster.strip_prefix('-') {
            // A separate value, as in `--exclude x`, is then read as an
            // operand, which can only cost a prompt.
            let name = long.split('=').next()?;
            if expands(arg) || !options.long.contains(&name) {
                return None;
            }
            continue;
        }
        for (at, letter) in cluster.char_indices() {
            if options.flags.contains(letter) {
                continue;
            }
            if !options.valued.contains(letter) {
                return None;
            }
            // The value is the rest of the word, or else the next one.
            let value = match &cluster[at + 1..] {
                "" => {
                    i += 1;
                    args.get(i - 1)?
                }
                rest => rest,
            };
            let harmless = letter != 'o'
                || SETTING.captures(value).is_some_and(|setting| {
                    SETTINGS.contains(&setting[1].to_ascii_lowercase().as_str())
                });
            if expands(value) || value.contains(['*', '?', '[']) || !harmless {
                return None;
            }
            break;
        }
    }
    Some(i)
}

/// Whether bash could turn `word` into other words, or a value not shown.
fn expands(word: &str) -> bool {
    word.contains(['$', '`', '{'])
}

fn address_host(address: &str) -> Option<&str> {
    ADDRESS.captures(address)?.get(1).map(|m| m.as_str())
}

/// Whether `host` matches `pattern`, ignoring case. `*` stands for any run
/// of characters, dots included.
fn matches(pattern: &str, host: &str) -> bool {
    let (pattern, host) = (pattern.to_ascii_lowercase(), host.to_ascii_lowercase());
    let pattern = regex::escape(&pattern).replace(r"\*", ".*");
    Regex::new(&format!("^{pattern}$")).is_ok_and(|p| p.is_match(&host))
}
