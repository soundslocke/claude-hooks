//! Compiles the command rules in the settings file into the binary, so the
//! hook reads no file at runtime. The file is `settings.toml` at the repo
//! root, ignored by git because this repo is public, or the path
//! `CLAUDE_HOOKS_SETTINGS` names. A missing file means no rules; one that is
//! malformed or cannot be read fails the build.

use std::env::var;
use std::fmt::Write as _;
use std::fs::{read_to_string, write};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use toml::{Table, Value};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=CLAUDE_HOOKS_SETTINGS");

    let home = var("HOME").unwrap_or_default();
    let path = var("CLAUDE_HOOKS_SETTINGS")
        .map(PathBuf::from)
        .unwrap_or_else(|_| Path::new(&var("CARGO_MANIFEST_DIR").unwrap()).join("settings.toml"));

    // A missing file makes cargo rerun this script on every build, which is
    // cheap and picks the file up as soon as it is created.
    println!("cargo:rerun-if-changed={}", path.display());

    let rules = match read_to_string(&path) {
        Ok(text) => parse(&text, &home).unwrap_or_else(|e| panic!("{}: {e}", path.display())),
        Err(e) if e.kind() == ErrorKind::NotFound => Vec::new(),
        Err(e) => panic!("{}: {e}", path.display()),
    };

    let mut out = String::from("pub(crate) const RULES: &[Rule] = &[\n");
    for rule in &rules {
        writeln!(
            out,
            "    Rule {{ not: &[{}], instead: {:?}, within: &[{}] }},",
            rule.not
                .iter()
                .map(|words| format!("&{words:?}"))
                .collect::<Vec<_>>()
                .join(", "),
            rule.instead,
            rule.within
                .iter()
                .map(|w| format!("{w:?}"))
                .collect::<Vec<_>>()
                .join(", "),
        )
        .unwrap();
    }
    out.push_str("];\n");

    let dest = Path::new(&var("OUT_DIR").unwrap()).join("command_rules.rs");
    write(dest, out).unwrap();
}

struct Rule {
    not: Vec<Vec<String>>,
    instead: String,
    /// Each `within` glob as an anchored regex over a directory path.
    within: Vec<String>,
}

fn parse(text: &str, home: &str) -> Result<Vec<Rule>, String> {
    let table: Table = text.parse().map_err(|e| format!("{e}"))?;
    for key in table.keys() {
        if key != "rule" {
            return Err(format!("unknown key `{key}`; rules go in [[rule]] tables"));
        }
    }
    let Some(rules) = table.get("rule") else {
        return Ok(Vec::new());
    };
    let rules = rules.as_array().ok_or("`rule` must be [[rule]] tables")?;

    rules
        .iter()
        .enumerate()
        .map(|(i, rule)| parse_rule(rule, home).map_err(|e| format!("rule {}: {e}", i + 1)))
        .collect()
}

fn parse_rule(rule: &Value, home: &str) -> Result<Rule, String> {
    let rule = rule.as_table().ok_or("must be a table")?;
    for key in rule.keys() {
        if !["not", "instead", "within"].contains(&key.as_str()) {
            return Err(format!("unknown key `{key}`"));
        }
    }

    let not = strings(rule.get("not").ok_or("missing `not`")?, "not")?
        .iter()
        .map(|command| {
            command
                .split_whitespace()
                .map(String::from)
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    if not.is_empty() || not.iter().any(Vec::is_empty) {
        return Err("`not` needs at least one non-empty command".into());
    }

    let instead = rule
        .get("instead")
        .ok_or("missing `instead`")?
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or("`instead` must be a non-empty string")?
        .to_string();

    let within = match rule.get("within") {
        Some(value) => strings(value, "within")?
            .iter()
            .map(|glob| glob_regex(glob, home))
            .collect(),
        None => Vec::new(),
    };

    Ok(Rule {
        not,
        instead,
        within,
    })
}

fn strings(value: &Value, key: &str) -> Result<Vec<String>, String> {
    value
        .as_array()
        .ok_or(format!("`{key}` must be an array of strings"))?
        .iter()
        .map(|v| {
            v.as_str()
                .map(String::from)
                .ok_or(format!("`{key}` must be an array of strings"))
        })
        .collect()
}

/// A directory glob as a regex matching that directory or anything under it.
/// `*` stays within one path segment and `**` crosses them; `~/` is the home
/// directory of whoever builds the binary.
fn glob_regex(glob: &str, home: &str) -> String {
    let glob = match glob.strip_prefix("~/") {
        Some(rest) => format!("{home}/{rest}"),
        None => glob.to_string(),
    };
    let glob = glob.trim_end_matches('/');
    let mut regex = String::from("^");
    let mut chars = glob.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '*' {
            if chars.peek() == Some(&'*') {
                chars.next();
                regex.push_str(".*");
            } else {
                regex.push_str("[^/]*");
            }
        } else {
            regex.push_str(&regex_escape(c));
        }
    }
    regex.push_str("(?:/|$)");
    regex
}

fn regex_escape(c: char) -> String {
    if "\\.+?()|[]{}^$#&-~".contains(c) {
        format!("\\{c}")
    } else {
        c.to_string()
    }
}
