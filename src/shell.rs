//! Splits a bash command line into simple commands, well enough to tell
//! which program each word is handed to. The tree-sitter bash grammar does
//! the parsing; this module flattens its tree into commands and words with
//! quotes and escapes removed, leaving out comments. Input the grammar marks
//! as an error is refused, and the caller then reads the line as plain text
//! instead.

use std::mem::take;
use std::sync::LazyLock;

use regex::Regex;
use tree_sitter::{Node, Parser};
use tree_sitter_bash::LANGUAGE;

/// One simple command: a program and its words, as bash would run it.
#[derive(Default)]
pub struct Command {
    /// Its words with quotes and escapes removed. A command substitution
    /// inside a word is left out of the word's text and parsed as a command
    /// of its own.
    pub words: Vec<Word>,
    pub heredocs: Vec<Heredoc>,
    /// The `|` pipelines it is in, outermost first, each with the part of it
    /// this runs in. Commands that run in turn inside one part, as in
    /// `{ a; b; } | c`, share that part.
    pub pipes: Vec<(usize, usize)>,
    /// Something around it gives it stdin: a `>(...)`, a function's caller,
    /// or a redirect on the group or loop it is in.
    pub fed: bool,
    /// The subshells and substitutions around it, outermost first. A `cd`
    /// in one ends with it.
    pub scopes: Vec<usize>,
    /// For a command inside `$(...)`, backticks or `<(...)`, the command whose
    /// word its output becomes.
    pub host: Option<usize>,
}

impl Command {
    /// Whether this command's output is piped, directly or through others,
    /// into `later`.
    pub fn feeds(&self, later: &Command) -> bool {
        self.pipes
            .iter()
            .zip(&later.pipes)
            .find(|(ours, theirs)| ours != theirs)
            .is_some_and(|(ours, theirs)| ours.0 == theirs.0 && ours.1 < theirs.1)
    }
}

#[derive(Clone)]
pub struct Word {
    pub text: String,
    /// The word as written, quotes included. Empty when it stands for
    /// something else, such as the `[` of a test.
    pub raw: String,
    /// The line of the input it starts on, counted from 0.
    pub line: usize,
    /// The target of a redirect or here-string, such as `out` in `> out`.
    pub redirect: bool,
    /// A redirect target the command reads as stdin, such as `in` in
    /// `< in`, or a here-string.
    pub input: bool,
    /// A command substitution was left out of its text, so what it names is
    /// not known.
    pub partial: bool,
}

pub struct Heredoc {
    pub body: String,
    /// The delimiter was unquoted, so bash expands `$(...)` in the body.
    pub expands: bool,
}

impl Heredoc {
    /// Whether bash runs nothing in the body.
    pub fn is_literal(&self) -> bool {
        !self.expands || !(self.body.contains("$(") || self.body.contains('`'))
    }
}

/// Input the grammar cannot follow.
#[derive(Debug)]
pub struct Unlexable;

/// The simple commands in `text`. A command's `host` indexes this list.
pub fn lex(text: &str) -> Result<Vec<Command>, Unlexable> {
    let (mut source, joins) = join_lines(&clear_delimiters(text));
    let mut parser = Parser::new();
    parser
        .set_language(&LANGUAGE.into())
        .map_err(|_| Unlexable)?;
    let mut tree = parser.parse(&source, None).ok_or(Unlexable)?;
    if tree.root_node().has_error() {
        source = clear_openers(&source);
        tree = parser.parse(&source, None).ok_or(Unlexable)?;
        if tree.root_node().has_error() {
            return Err(Unlexable);
        }
    }
    let mut flat = Flattener {
        source: &source,
        joins,
        commands: Vec::new(),
        pipes: Vec::new(),
        pipelines: 0,
        scopes: Vec::new(),
        scope_count: 0,
    };
    flat.walk(tree.root_node(), None);
    Ok(flat.commands)
}

/// `text` with each backslash-newline removed, as bash removes it before
/// splitting words, so `npx gu\` and `lp` on the next line read as `gulp`.
/// Also the byte offsets in the result where one was removed, to count the
/// lines they took. A comment ends at its newline whatever is before it.
fn join_lines(text: &str) -> (String, Vec<usize>) {
    let mut out = String::with_capacity(text.len());
    let mut joins = Vec::new();
    for line in text.split_inclusive('\n') {
        out.push_str(line);
        let Some(line) = line.strip_suffix('\n') else {
            continue;
        };
        let backslashes = line.len() - line.trim_end_matches('\\').len();
        if backslashes % 2 == 1 && !line.trim_start().starts_with('#') {
            out.truncate(out.len() - 2);
            joins.push(out.len());
        }
    }
    (out, joins)
}

/// A heredoc opener with more on its line: what is before it, the opener, its
/// delimiter, any redirects, and the rest.
static OPENER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^(.*[^<])(<<-?\s*['"]?([A-Za-z_]\w*)['"]?)((?:\s*(?:\d*[<>]&\d|&>>?\s*[^\s;|&()]+|\d*(?:>>?|<)\s*[^\s;|&()<>]+))*)\s*(.*)$"#,
    )
    .unwrap()
});

/// `text` with each heredoc delimiter that also starts a line of its body made
/// longer until none does. The grammar ends a heredoc at any line that starts
/// with the delimiter, so `<<E` would stop at `ES modules`, where bash wants a
/// line of `E` alone.
fn clear_delimiters(text: &str) -> String {
    let mut lines: Vec<String> = text.split('\n').map(str::to_string).collect();
    let mut at = 0;
    while at < lines.len() {
        let opener = OPENER.captures(&lines[at]).and_then(|c| c.get(3));
        let Some((name, range)) = opener.map(|m| (m.as_str().to_string(), m.range())) else {
            at += 1;
            continue;
        };
        let body = at + 1;
        let Some(length) = lines[body..]
            .iter()
            .position(|line| line.trim_start_matches('\t') == name)
        else {
            at += 1;
            continue;
        };
        let end = body + length;
        let mut longer = name.clone();
        while lines[body..end]
            .iter()
            .any(|line| line.trim_start().starts_with(&longer))
        {
            longer.push('_');
        }
        if longer != name {
            lines[at].replace_range(range, &longer);
            lines[end] = lines[end].replace(&name, &longer);
        }
        at = end + 1;
    }
    lines.join("\n")
}

/// `text` with the two things the grammar cannot read after a heredoc opener
/// moved, which changes nothing about what runs: a redirect, as in
/// `cmd <<EOF 2>&1 | tail`, goes before the opener, and a command after `;`
/// goes below the heredoc.
fn clear_openers(text: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut lines = text.split('\n');
    while let Some(line) = lines.next() {
        let Some(opener) = OPENER.captures(line) else {
            out.push(line.to_string());
            continue;
        };
        let (next, tail) = match opener[5].strip_prefix(';') {
            Some(next) => (next, ""),
            None => ("", &opener[5]),
        };
        out.push(format!(
            "{} {} {} {tail}",
            &opener[1], &opener[4], &opener[2]
        ));
        for line in lines.by_ref() {
            out.push(line.to_string());
            if line.trim_start_matches('\t') == &opener[3] {
                break;
            }
        }
        if !next.trim().is_empty() {
            out.push(next.to_string());
        }
    }
    out.join("\n")
}

/// Nodes whose words are each a test operand, such as `$f` in `[[ -f $f ]]`.
const EXPRESSIONS: &[&str] = &[
    "unary_expression",
    "binary_expression",
    "parenthesized_expression",
    "postfix_expression",
    "ternary_expression",
];

struct Flattener<'s> {
    source: &'s str,
    joins: Vec<usize>,
    commands: Vec<Command>,
    /// The pipelines around the node being walked, and how many there have
    /// been.
    pipes: Vec<(usize, usize)>,
    pipelines: usize,
    scopes: Vec<usize>,
    scope_count: usize,
}

impl<'s> Flattener<'s> {
    fn text(&self, node: Node) -> &'s str {
        &self.source[node.byte_range()]
    }

    /// The line of the original input a node starts on.
    fn line(&self, node: Node) -> usize {
        let start = node.start_byte();
        node.start_position().row + self.joins.partition_point(|&at| at <= start)
    }

    fn start(&mut self, host: Option<usize>) -> usize {
        self.commands.push(Command {
            pipes: self.pipes.clone(),
            scopes: self.scopes.clone(),
            host,
            ..Command::default()
        });
        self.commands.len() - 1
    }

    fn push_word(&mut self, command: usize, node: Node, text: String, redirect: bool) {
        let line = self.line(node);
        let source = self.text(node);
        let partial = source.contains(['(', '`']) && holds_substitution(node);
        let written =
            is_word(node.kind()) || matches!(node.kind(), "command_name" | "variable_assignment");
        self.commands[command].words.push(Word {
            text,
            raw: if written { source } else { "" }.to_string(),
            line,
            redirect,
            input: false,
            partial,
        });
    }

    /// Walks `parts` as the parts of a pipeline from part `first` on, and
    /// answers the last command and the pipeline.
    fn pipe(
        &mut self,
        parts: Vec<Node>,
        first: usize,
        host: Option<usize>,
    ) -> (Option<usize>, usize) {
        self.pipelines += 1;
        let pipeline = self.pipelines;
        let mut last = None;
        for (i, part) in parts.into_iter().enumerate() {
            self.pipes.push((pipeline, first + i));
            last = self.part(part, host);
            self.pipes.pop();
        }
        (last, pipeline)
    }

    /// Flattens the commands under `node`. Commands get `host` when they are
    /// inside a substitution.
    /// Answers the command `node` itself became, if any, for its redirects.
    fn walk(&mut self, node: Node, host: Option<usize>) -> Option<usize> {
        match node.kind() {
            "command" => Some(self.command(node, host)),
            "redirected_statement" => {
                let from = self.commands.len();
                let body = node.child_by_field_name("body");
                let target = body.and_then(|body| self.walk(body, host));
                let to = self.commands.len();
                let target = target.unwrap_or_else(|| self.start(host));
                // By kind: the grammar leaves a here-string after a loop out
                // of the `redirect` field.
                let redirects: Vec<Node> = named(node)
                    .into_iter()
                    .filter(|child| is_redirect(child.kind()))
                    .collect();
                // The grammar skips a bare `-` argument just before a redirect.
                if let (Some(body), Some(first)) = (body, redirects.first()) {
                    let skipped = self.source.get(body.end_byte()..first.start_byte());
                    if skipped.is_some_and(|gap| gap.trim() == "-") {
                        self.push_word(target, body, "-".to_string(), false);
                    }
                }
                for redirect in redirects {
                    self.redirect(target, redirect, host);
                }
                let given = &self.commands[target];
                let grouped =
                    body.is_some_and(|b| !matches!(b.kind(), "command" | "pipeline" | "list"));
                if grouped && (!given.heredocs.is_empty() || given.words.iter().any(|w| w.input)) {
                    self.feed(from, to);
                }
                Some(target)
            }
            "pipeline" => self.pipe(named(node), 0, host).0,
            "subshell" => {
                self.scoped(|flat| flat.children(node, host));
                None
            }
            // Its commands read whatever its caller is given.
            "function_definition" => {
                let from = self.commands.len();
                self.children(node, host);
                self.feed(from, self.commands.len());
                None
            }
            // A redirect after `a && b` or `a | b` applies to `b` alone.
            "list" => self.children(node, host),
            // `x=$(...)` alone, or `export x=...`, as a command whose words
            // are the keyword and the assignments.
            "variable_assignment"
            | "variable_assignments"
            | "declaration_command"
            | "unset_command" => {
                let command = self.start(host);
                if matches!(node.kind(), "declaration_command" | "unset_command") {
                    if let Some(keyword) = node.child(0).filter(|k| !k.is_named()) {
                        let text = self.text(keyword).to_string();
                        self.push_word(command, keyword, text, false);
                    }
                    self.words(command, node);
                } else if node.kind() == "variable_assignments" {
                    self.words(command, node);
                } else {
                    let text = self.cook(node, Some(command));
                    self.push_word(command, node, text, false);
                }
                Some(command)
            }
            "test_command" => {
                let command = self.start(host);
                let open = if self.text(node).starts_with("[[") {
                    "[["
                } else {
                    "["
                };
                self.push_word(command, node, open.to_string(), false);
                self.operands(command, node);
                Some(command)
            }
            // `for l in a b c` as the words a lexer would see, so the loop's
            // variable and list can be told apart from its body.
            "for_statement" => {
                let command = self.start(host);
                self.push_word(command, node, "for".to_string(), false);
                if let Some(var) = node.child_by_field_name("variable") {
                    let text = self.text(var).to_string();
                    self.push_word(command, var, text, false);
                    self.push_word(command, var, "in".to_string(), false);
                }
                let mut cursor = node.walk();
                let values: Vec<Node> = node.children_by_field_name("value", &mut cursor).collect();
                for value in values {
                    let text = self.cook(value, Some(command));
                    self.push_word(command, value, text, false);
                }
                if let Some(body) = node.child_by_field_name("body") {
                    self.walk(body, host);
                }
                Some(command)
            }
            "command_substitution" | "process_substitution" => {
                self.substitution(node, host);
                None
            }
            // A word outside any command, such as a `case` value: only the
            // substitutions in it run.
            kind if is_word(kind) => {
                self.cook(node, host);
                None
            }
            _ => {
                self.children(node, host);
                None
            }
        }
    }

    /// Walks each named child, answering the command the last one became.
    fn children(&mut self, node: Node, host: Option<usize>) -> Option<usize> {
        let mut last = None;
        for child in named(node) {
            last = self.walk(child, host);
        }
        last
    }

    /// Walks one part of the innermost pipeline. The grammar reads the `b | c && d` of
    /// `a | b | c && d` as one part, but bash runs `d` after the pipeline, so
    /// only a list's first command is in it.
    fn part(&mut self, node: Node, host: Option<usize>) -> Option<usize> {
        if node.kind() != "list" {
            return self.walk(node, host);
        }
        let mut last = None;
        for (i, child) in named(node).into_iter().enumerate() {
            if i == 0 {
                last = self.part(child, host);
            } else {
                let pipe = self.pipes.pop();
                last = self.walk(child, host);
                self.pipes.extend(pipe);
            }
        }
        last
    }

    /// Runs `walk` inside a new subshell.
    fn scoped<T>(&mut self, walk: impl FnOnce(&mut Self) -> T) -> T {
        self.scope_count += 1;
        self.scopes.push(self.scope_count);
        let walked = walk(self);
        self.scopes.pop();
        walked
    }

    /// Flattens the commands in a `$(...)`, `<(...)` or `>(...)`.
    fn substitution(&mut self, node: Node, host: Option<usize>) {
        let from = self.commands.len();
        let outer = take(&mut self.pipes);
        self.scoped(|flat| flat.children(node, host));
        self.pipes = outer;
        if self.text(node).starts_with(">(") {
            self.feed(from, self.commands.len());
        }
    }

    /// Marks a range of commands as given stdin.
    fn feed(&mut self, from: usize, to: usize) {
        for command in &mut self.commands[from..to] {
            command.fed = true;
        }
    }

    fn command(&mut self, node: Node, host: Option<usize>) -> usize {
        let command = self.start(host);
        for child in named(node) {
            if is_redirect(child.kind()) {
                self.redirect(command, child, host);
            } else {
                let text = self.cook(child, Some(command));
                self.push_word(command, child, text, false);
            }
        }
        command
    }

    /// The named children of `node` as words of `command`.
    fn words(&mut self, command: usize, node: Node) {
        for child in named(node) {
            let text = self.cook(child, Some(command));
            self.push_word(command, child, text, false);
        }
    }

    /// The operands of a test, each a word of `command`.
    fn operands(&mut self, command: usize, node: Node) {
        for child in named(node) {
            if EXPRESSIONS.contains(&child.kind()) {
                self.operands(command, child);
            } else {
                let text = self.cook(child, Some(command));
                self.push_word(command, child, text, false);
            }
        }
    }

    /// Adds a redirect's target or heredoc to `command`. A heredoc's
    /// redirect also holds whatever follows it on its line, such as the
    /// `| bash` in `cat <<EOF | bash`.
    fn redirect(&mut self, command: usize, node: Node, host: Option<usize>) {
        match node.kind() {
            "heredoc_redirect" => {
                let mut delimiter = "";
                let mut body = None;
                let mut end = node.end_byte();
                for child in named(node) {
                    match child.kind() {
                        "heredoc_start" => delimiter = self.text(child),
                        // Bash runs the substitutions in an unquoted
                        // heredoc's body, whatever program reads it.
                        "heredoc_body" => {
                            body = Some(child.start_byte());
                            self.substitutions(child, Some(command));
                        }
                        "heredoc_end" => end = child.start_byte(),
                        "file_redirect" | "herestring_redirect" => {
                            self.redirect(command, child, host);
                        }
                        // `| a`, whose first command reads this one's output.
                        "pipeline" if self.text(child).starts_with('|') => {
                            let (_, pipeline) = self.pipe(named(child), 1, host);
                            self.commands[command].pipes.push((pipeline, 0));
                        }
                        _ => {
                            self.walk(child, host);
                        }
                    }
                }
                let expands = !delimiter.contains(['\'', '"', '\\']);
                let body = match body {
                    Some(start) => self.source
                        [line_start(self.source, start)..line_start(self.source, end)]
                        .to_string(),
                    None => String::new(),
                };
                self.commands[command]
                    .heredocs
                    .push(Heredoc { body, expands });
            }
            _ => {
                let descriptor = node.child_by_field_name("descriptor").map(|d| self.text(d));
                let mut cursor = node.walk();
                let reads = node.kind() == "herestring_redirect"
                    || node
                        .children(&mut cursor)
                        .any(|t| !t.is_named() && matches!(t.kind(), "<" | "<&"));
                let input = reads && descriptor.is_none_or(|d| d == "0");
                // The grammar gives a redirect every word up to the next one,
                // but only the first is its target.
                let targets = named(node).into_iter();
                let targets = targets.filter(|t| t.kind() != "file_descriptor");
                for (i, target) in targets.enumerate() {
                    let text = self.cook(target, Some(command));
                    self.push_word(command, target, text, i == 0);
                    if let Some(word) = self.commands[command].words.last_mut() {
                        word.input = input && i == 0;
                    }
                }
            }
        }
    }

    /// A word's text with quotes and escapes removed. Each substitution in
    /// it is flattened into commands whose output goes to `host`, and adds
    /// no text.
    fn cook(&mut self, node: Node, host: Option<usize>) -> String {
        let text = self.text(node);
        match node.kind() {
            "command_substitution" | "process_substitution" => {
                self.substitution(node, host);
                String::new()
            }
            "raw_string" => text
                .strip_prefix('\'')
                .and_then(|t| t.strip_suffix('\''))
                .unwrap_or(text)
                .to_string(),
            "ansi_c_string" => unescape(
                text.strip_prefix("$'")
                    .and_then(|t| t.strip_suffix('\''))
                    .unwrap_or(text),
                Quoting::Ansi,
            ),
            // Kept as written, though a substitution inside one still runs.
            "simple_expansion" | "expansion" | "arithmetic_expansion" | "brace_expression" => {
                self.substitutions(node, host);
                text.to_string()
            }
            _ => self.splice(node, host),
        }
    }

    /// Flattens the substitutions anywhere under `node`.
    fn substitutions(&mut self, node: Node, host: Option<usize>) {
        for child in named(node) {
            if matches!(
                child.kind(),
                "command_substitution" | "process_substitution"
            ) {
                self.cook(child, host);
            } else {
                self.substitutions(child, host);
            }
        }
    }

    /// `node`'s text with each child cooked in place and the text between
    /// children unescaped. A string's own quotes are dropped.
    fn splice(&mut self, node: Node, host: Option<usize>) -> String {
        let string = matches!(node.kind(), "string" | "translated_string");
        let quoting = if string || node.kind() == "string_content" {
            Quoting::Double
        } else {
            Quoting::None
        };
        let mut out = String::new();
        let mut at = node.start_byte();
        let mut cursor = node.walk();
        let children: Vec<Node> = node.children(&mut cursor).collect();
        for child in children {
            out.push_str(&unescape(&self.source[at..child.start_byte()], quoting));
            if child.is_named() {
                out.push_str(&self.cook(child, host));
            } else if !(string && child.kind() == "\"" || node.kind() == "translated_string") {
                out.push_str(&unescape(self.text(child), quoting));
            }
            at = child.end_byte();
        }
        out.push_str(&unescape(&self.source[at..node.end_byte()], quoting));
        out
    }
}

/// Where the line holding byte `at` starts. The grammar starts a `<<-`
/// heredoc's body past its first line's tabs, so the body is taken from
/// whole lines.
fn line_start(source: &str, at: usize) -> usize {
    source[..at].rfind('\n').map_or(0, |i| i + 1)
}

/// The named children of `node`, less comments.
fn named(node: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .filter(|child| child.kind() != "comment")
        .collect()
}

/// Whether a substitution runs anywhere in `node`.
fn holds_substitution(node: Node) -> bool {
    let is_one = |kind: &str| matches!(kind, "command_substitution" | "process_substitution");
    is_one(node.kind()) || named(node).into_iter().any(holds_substitution)
}

fn is_redirect(kind: &str) -> bool {
    matches!(
        kind,
        "file_redirect" | "herestring_redirect" | "heredoc_redirect"
    )
}

/// Whether a node kind is a word, as a command's argument would be.
fn is_word(kind: &str) -> bool {
    matches!(
        kind,
        "word"
            | "string"
            | "raw_string"
            | "ansi_c_string"
            | "translated_string"
            | "concatenation"
            | "simple_expansion"
            | "expansion"
            | "number"
            | "arithmetic_expansion"
            | "brace_expression"
    )
}

/// A program's name without its directory.
pub fn basename(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

/// A program's name without its directory or version, so `/usr/bin/php8.3`
/// reads as `php`.
pub fn unversioned(word: &str) -> &str {
    basename(word).trim_end_matches(|c: char| c.is_ascii_digit() || c == '.')
}

/// The variable a `VAR=value`, `VAR+=value` or `VAR[i]=value` word sets.
pub fn assigned(word: &str) -> Option<&str> {
    let (target, _) = word.split_once('=')?;
    let target = target.strip_suffix('+').unwrap_or(target);
    let name = target.split('[').next().unwrap_or(target);
    let valid = name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    valid.then_some(name)
}

pub fn is_assignment(word: &str) -> bool {
    assigned(word).is_some()
}

/// Removes the quoting and escapes a shell would, so `s''sh` reads as `ssh`.
pub fn unquote(text: &str) -> String {
    text.chars()
        .filter(|c| !matches!(c, '\'' | '"' | '\\'))
        .collect()
}

/// The quotes around a piece of text, which decide what a backslash does.
#[derive(Clone, Copy, PartialEq)]
enum Quoting {
    None,
    /// `"..."`
    Double,
    /// `$'...'`
    Ansi,
}

/// `text` with each backslash escape replaced by the character it stands for.
fn unescape(text: &str, quoting: Quoting) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some('\n') | None => {}
                Some('n') if quoting == Quoting::Ansi => out.push('\n'),
                Some('t') if quoting == Quoting::Ansi => out.push('\t'),
                Some(e) if quoting == Quoting::Double && !matches!(e, '$' | '`' | '"' | '\\') => {
                    out.extend(['\\', e]);
                }
                Some(e) => out.push(e),
            },
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each command's words, joined by spaces, with redirect targets
    /// marked `>`.
    fn shape(text: &str) -> Vec<String> {
        lex(text)
            .unwrap()
            .iter()
            .filter(|c| !c.words.is_empty())
            .map(|c| {
                c.words
                    .iter()
                    .map(|w| {
                        if w.redirect {
                            format!(">{}", w.text)
                        } else {
                            w.text.clone()
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect()
    }

    #[test]
    fn splits_commands_and_keeps_quoted_operators_in_words() {
        assert_eq!(
            shape(r#"rg -e "(zip|ftp)" src | head -5 && echo 'a;b'"#),
            ["rg -e (zip|ftp) src", "head -5", "echo a;b"]
        );
        assert_eq!(shape("s''sh h; r\\sync"), ["ssh h", "rsync"]);
        assert_eq!(shape("a\\\nb"), ["ab"]);
        assert_eq!(shape("npx gu\\\nlp x"), ["npx gulp x"]);
        assert_eq!(shape(r#"echo "a\"b $x" $'c\'d'"#), [r#"echo a"b $x c'd"#]);
    }

    #[test]
    fn keeps_an_escaped_backslash_before_a_newline() {
        assert_eq!(shape("echo \\\\\nssh h"), ["echo \\", "ssh h"]);
    }

    #[test]
    fn marks_redirect_targets() {
        assert_eq!(
            shape("cat < in 2>&1 >out &>> log"),
            ["cat >in >1 >out >log"]
        );
        assert_eq!(shape("cat <<< str"), ["cat >str"]);
        assert_eq!(shape(">out cmd a"), [">out cmd a"]);
    }

    #[test]
    fn marks_redirects_that_feed_stdin() {
        let inputs = |text: &str| -> Vec<String> {
            lex(text)
                .unwrap()
                .iter()
                .flat_map(|c| &c.words)
                .filter(|w| w.input)
                .map(|w| w.text.clone())
                .collect()
        };
        assert_eq!(inputs("rg x < a > b"), ["a"]);
        assert_eq!(inputs("rg x 0< d"), ["d"]);
        assert_eq!(inputs("rg x 3< c"), Vec::<String>::new());
        assert_eq!(inputs("rg x <<< e"), ["e"]);
        assert_eq!(inputs("rg x > out 2>&1"), Vec::<String>::new());
    }

    #[test]
    fn lexes_substitutions_as_commands_of_their_own() {
        let commands = lex(r#"rg x "$(ssh h ls)" `scp a b` <(rsync c d)"#).unwrap();
        let rg = commands
            .iter()
            .position(|c| c.words[0].text == "rg")
            .unwrap();
        for program in ["ssh", "scp", "rsync"] {
            let inner = commands
                .iter()
                .find(|c| c.words.first().is_some_and(|w| w.text == program))
                .unwrap();
            assert_eq!(inner.host, Some(rg));
        }
        let words: Vec<&str> = commands[rg].words.iter().map(|w| w.text.as_str()).collect();
        assert_eq!(words, ["rg", "x", "", "", ""]);
        assert_eq!(
            shape("echo ${x:-$(ssh h)}"),
            ["echo ${x:-$(ssh h)}", "ssh h"]
        );
    }

    #[test]
    fn reads_heredoc_bodies() {
        let commands = lex("cat > f <<'EOF'\nssh $(h)\nEOF\nbash <<-X\n\tls\n\tX\necho").unwrap();
        let docs: Vec<(&str, bool)> = commands
            .iter()
            .flat_map(|c| &c.heredocs)
            .map(|d| (d.body.as_str(), d.expands))
            .collect();
        assert_eq!(docs, [("ssh $(h)\n", false), ("\tls\n", true)]);
    }

    #[test]
    fn ends_a_heredoc_only_at_its_delimiter() {
        let text = "cat > b <<'E'\nES modules\nE_x isn't it\nE\nls";
        assert_eq!(shape(text), ["cat >b", "ls"]);
        let commands = lex(text).unwrap();
        assert_eq!(commands[0].heredocs[0].body, "ES modules\nE_x isn't it\n");
    }

    #[test]
    fn lexes_substitutions_in_an_unquoted_heredoc() {
        assert_eq!(shape("cat <<EOF\n$(ssh h)\nEOF"), ["cat", "ssh h"]);
        assert_eq!(shape("cat <<'EOF'\n$(ssh h)\nEOF"), ["cat"]);
    }

    #[test]
    fn groups_pipelines() {
        let feeds = |text: &str, from: &str, to: &str| {
            let commands = lex(text).unwrap();
            let named = |name: &str| commands.iter().find(|c| c.words[0].text == name).unwrap();
            named(from).feeds(named(to))
        };
        assert!(feeds("a | b |& c; d || e", "a", "c"));
        assert!(!feeds("a | b |& c; d || e", "c", "d"));
        assert!(!feeds("a | b |& c; d || e", "d", "e"));
        assert!(!feeds("f && g | h", "f", "h"));
        assert!(feeds("f && g | h", "g", "h"));
    }

    #[test]
    fn follows_compound_commands() {
        assert_eq!(
            shape("case $x in a) ssh h;; esac; f() { ls; }; if true; then gulp; fi"),
            ["ssh h", "ls", "true", "gulp"]
        );
        assert_eq!(
            shape("for l in a b; do ssh $l; done"),
            ["for l in a b", "ssh $l"]
        );
        assert_eq!(shape("[[ -f $f ]] && x=$(ls)"), ["[[ -f $f", "x=", "ls"]);
    }

    #[test]
    fn reads_what_follows_a_heredoc_opener() {
        for text in [
            "python3 - <<'EOF' 2>&1 | tail\nls\nEOF\necho",
            "python3 - <<'EOF' | tail && echo\nls\nEOF",
        ] {
            let commands = lex(text).unwrap();
            let named = |name: &str| commands.iter().find(|c| c.words[0].text == name).unwrap();
            assert_eq!(named("python3").words[1].text, "-");
            assert_eq!(named("python3").heredocs[0].body, "ls\n");
            assert!(named("python3").feeds(named("tail")), "{text}");
            assert!(!named("python3").feeds(named("echo")), "{text}");
        }
        assert_eq!(
            shape("cat > f <<'EOF'; echo done\nx\nEOF\nls"),
            ["cat >f", "echo done", "ls"]
        );
    }

    #[test]
    fn commands_run_in_turn_do_not_feed_each_other() {
        let commands = lex("{ a; b; } | c").unwrap();
        assert!(!commands[0].feeds(&commands[1]));
        assert!(commands[0].feeds(&commands[2]));
        assert!(commands[1].feeds(&commands[2]));

        let commands = lex("{ a; b | c; } | d").unwrap();
        assert!(!commands[0].feeds(&commands[1]));
        assert!(!commands[0].feeds(&commands[2]));
        assert!(commands[0].feeds(&commands[3]));
        assert!(commands[1].feeds(&commands[2]));
    }

    #[test]
    fn a_pipeline_ends_at_the_list_operator_after_it() {
        let commands = lex("a | b | c && d").unwrap();
        assert!(commands[0].feeds(&commands[1]));
        assert!(commands[1].feeds(&commands[2]));
        assert!(!commands[0].feeds(&commands[3]));
        assert!(!commands[2].feeds(&commands[3]));
    }

    #[test]
    fn leaves_out_comments() {
        assert_eq!(shape("# see lib/rg \\\nls # ssh h"), ["ls"]);
    }

    #[test]
    fn marks_commands_given_stdin_from_around_them() {
        for text in [
            "make 2> >(grep x)",
            "{ head; grep x; } < f",
            "f() { grep x; }",
        ] {
            let commands = lex(text).unwrap();
            let grep = commands.iter().find(|c| c.words[0].text == "grep").unwrap();
            assert!(grep.fed, "{text}");
        }
    }

    #[test]
    fn sees_a_substitution_in_a_loops_here_string() {
        let text = "while read l; do echo $l; done <<< \"$(ssh h ls)\"";
        assert!(shape(text).contains(&"ssh h ls".to_string()));
    }

    #[test]
    fn counts_lines_across_joined_ones() {
        let commands = lex("a \\\nb\nssh h").unwrap();
        let ssh = commands.iter().find(|c| c.words[0].text == "ssh").unwrap();
        assert_eq!(ssh.words[0].line, 2);
    }

    #[test]
    fn refuses_what_it_cannot_follow() {
        for text in [
            "rg 'open",
            "echo \"open",
            "echo $(open",
            "echo )",
            "cat <<EOF",
        ] {
            assert!(lex(text).is_err(), "{text}");
        }
    }
}
