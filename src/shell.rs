//! Splits a bash command line into simple commands, well enough to tell
//! which program each word is handed to. The tree-sitter bash grammar does
//! the parsing; this module flattens its tree into commands and words with
//! quotes and escapes removed, leaving out comments. Input the grammar marks
//! as an error is refused, and the caller then reads the line as plain text
//! instead.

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
    /// Shared by the commands of one `|` pipeline.
    pub pipeline: usize,
    /// Which part of its pipeline it runs in. Commands that run in turn
    /// inside one part, as in `{ a; b; } | c`, share a stage.
    pub stage: usize,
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
        self.pipeline == later.pipeline && self.stage < later.stage
    }
}

pub struct Word {
    pub text: String,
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

/// Input the grammar cannot follow.
#[derive(Debug)]
pub struct Unlexable;

/// The simple commands in `text`. A command's `host` indexes this list.
pub fn lex(text: &str) -> Result<Vec<Command>, Unlexable> {
    let (mut source, joins) = join_lines(text);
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
        pipelines: 0,
        stage: 0,
        stages: 0,
        scopes: Vec::new(),
        scope_count: 0,
    };
    flat.walk(tree.root_node(), None, None);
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
    pipelines: usize,
    /// The stage commands are in now, and how many there have been.
    stage: usize,
    stages: usize,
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

    fn pipeline(&mut self) -> usize {
        self.pipelines += 1;
        self.pipelines
    }

    fn start(&mut self, pipeline: Option<usize>, host: Option<usize>) -> usize {
        let pipeline = pipeline.unwrap_or_else(|| self.pipeline());
        self.commands.push(Command {
            pipeline,
            stage: self.stage,
            scopes: self.scopes.clone(),
            host,
            ..Command::default()
        });
        self.commands.len() - 1
    }

    fn push_word(&mut self, command: usize, node: Node, text: String, redirect: bool) {
        let line = self.line(node);
        let partial = self.text(node).contains("$(") || self.text(node).contains('`');
        self.commands[command].words.push(Word {
            text,
            line,
            redirect,
            input: false,
            partial,
        });
    }

    /// Moves on to the next part of a pipeline.
    fn next_stage(&mut self) {
        self.stages += 1;
        self.stage = self.stages;
    }

    /// Flattens the commands under `node`. Commands get `pipeline` when they
    /// are part of one, and `host` when they are inside a substitution.
    /// Answers the command `node` itself became, if any, for its redirects.
    fn walk(&mut self, node: Node, pipeline: Option<usize>, host: Option<usize>) -> Option<usize> {
        match node.kind() {
            "command" => Some(self.command(node, pipeline, host)),
            "redirected_statement" => {
                let from = self.commands.len();
                let body = node.child_by_field_name("body");
                let target = body.and_then(|body| self.walk(body, pipeline, host));
                let to = self.commands.len();
                let target = target.unwrap_or_else(|| self.start(pipeline, host));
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
            // The first part keeps the stage of what is around the pipeline,
            // so a command run just before it does not feed it.
            "pipeline" => {
                let shared = pipeline.unwrap_or_else(|| self.pipeline());
                let outer = self.stage;
                let mut last = None;
                for (i, part) in named(node).into_iter().enumerate() {
                    if i > 0 {
                        self.next_stage();
                    }
                    last = self.part(part, shared, host);
                }
                self.stage = outer;
                last
            }
            "subshell" => {
                self.scoped(|flat| flat.children(node, pipeline, host));
                None
            }
            // Its commands read whatever its caller is given.
            "function_definition" => {
                let from = self.commands.len();
                self.children(node, pipeline, host);
                self.feed(from, self.commands.len());
                None
            }
            // A redirect after `a && b` or `a | b` applies to `b` alone.
            "list" => self.children(node, pipeline, host),
            // `x=$(...)` alone, or `export x=...`, as a command whose words
            // are the keyword and the assignments.
            "variable_assignment"
            | "variable_assignments"
            | "declaration_command"
            | "unset_command" => {
                let command = self.start(pipeline, host);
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
                let command = self.start(pipeline, host);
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
                let command = self.start(pipeline, host);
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
                    self.walk(body, pipeline, host);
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
                self.children(node, pipeline, host);
                None
            }
        }
    }

    /// Walks each named child, answering the command the last one became.
    fn children(
        &mut self,
        node: Node,
        pipeline: Option<usize>,
        host: Option<usize>,
    ) -> Option<usize> {
        let mut last = None;
        for child in named(node) {
            last = self.walk(child, pipeline, host);
        }
        last
    }

    /// Walks one part of `pipeline`. The grammar reads the `b | c && d` of
    /// `a | b | c && d` as one part, but bash runs `d` after the pipeline, so
    /// only a list's first command is in it.
    fn part(&mut self, node: Node, pipeline: usize, host: Option<usize>) -> Option<usize> {
        if node.kind() != "list" {
            return self.walk(node, Some(pipeline), host);
        }
        let mut last = None;
        for (i, child) in named(node).into_iter().enumerate() {
            last = if i == 0 {
                self.part(child, pipeline, host)
            } else {
                self.walk(child, None, host)
            };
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
        self.scoped(|flat| flat.children(node, None, host));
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

    fn command(&mut self, node: Node, pipeline: Option<usize>, host: Option<usize>) -> usize {
        let command = self.start(pipeline, host);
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
                            let shared = self.commands[command].pipeline;
                            let outer = self.stage;
                            self.next_stage();
                            for part in named(child) {
                                self.part(part, shared, host);
                            }
                            self.stage = outer;
                        }
                        _ => {
                            self.walk(child, None, host);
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
                for target in named(node) {
                    if target.kind() == "file_descriptor" {
                        continue;
                    }
                    let text = self.cook(target, Some(command));
                    self.push_word(command, target, text, true);
                    if let Some(word) = self.commands[command].words.last_mut() {
                        word.input = input;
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
        let mut out = String::new();
        let mut at = node.start_byte();
        let mut cursor = node.walk();
        let children: Vec<Node> = node.children(&mut cursor).collect();
        for child in children {
            out.push_str(&unescape(&self.source[at..child.start_byte()]));
            if child.is_named() {
                out.push_str(&self.cook(child, host));
            } else if !(string && matches!(child.kind(), "\"" | "$\"" | "$")) {
                out.push_str(&unescape(self.text(child)));
            }
            at = child.end_byte();
        }
        out.push_str(&unescape(&self.source[at..node.end_byte()]));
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

/// `text` with each backslash escape replaced by the character it escapes.
fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some('\n') | None => {}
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
    fn lexes_substitutions_in_an_unquoted_heredoc() {
        assert_eq!(shape("cat <<EOF\n$(ssh h)\nEOF"), ["cat", "ssh h"]);
        assert_eq!(shape("cat <<'EOF'\n$(ssh h)\nEOF"), ["cat"]);
    }

    #[test]
    fn keeps_a_pipe_after_a_heredoc_in_its_pipeline() {
        let commands = lex("cat <<EOF | bash\nls\nEOF\necho").unwrap();
        let pipeline = |name: &str| {
            commands
                .iter()
                .find(|c| c.words.first().is_some_and(|w| w.text == name))
                .unwrap()
                .pipeline
        };
        assert_eq!(pipeline("cat"), pipeline("bash"));
        assert_ne!(pipeline("cat"), pipeline("echo"));
    }

    #[test]
    fn groups_pipelines() {
        let commands = lex("a | b |& c; d || e").unwrap();
        let pipeline = |name: &str| {
            commands
                .iter()
                .find(|c| c.words.first().is_some_and(|w| w.text == name))
                .unwrap()
                .pipeline
        };
        assert_eq!(pipeline("a"), pipeline("b"));
        assert_eq!(pipeline("a"), pipeline("c"));
        assert_ne!(pipeline("c"), pipeline("d"));
        assert_ne!(pipeline("d"), pipeline("e"));

        let commands = lex("f && g | h").unwrap();
        let pipeline = |name: &str| {
            commands
                .iter()
                .find(|c| c.words.first().is_some_and(|w| w.text == name))
                .unwrap()
                .pipeline
        };
        assert_ne!(pipeline("f"), pipeline("g"));
        assert_eq!(pipeline("g"), pipeline("h"));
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
