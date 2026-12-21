//! Splits a bash command line into simple commands, well enough to tell
//! which program each word is handed to. The tree-sitter bash grammar does
//! the parsing; this module flattens its tree into commands and words with
//! quotes and escapes removed. Input the grammar marks as an error is
//! refused, and the caller then reads the line as plain text instead.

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
    /// For a command inside `$(...)`, backticks or `<(...)`, the command whose
    /// word its output becomes.
    pub host: Option<usize>,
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
    let (source, joins) = join_lines(text);
    let mut parser = Parser::new();
    parser
        .set_language(&LANGUAGE.into())
        .map_err(|_| Unlexable)?;
    let tree = parser.parse(&source, None).ok_or(Unlexable)?;
    if tree.root_node().has_error() {
        return Err(Unlexable);
    }
    let mut flat = Flattener {
        source: &source,
        joins,
        commands: Vec::new(),
        pipelines: 0,
    };
    flat.walk(tree.root_node(), None, None);
    Ok(flat.commands)
}

/// `text` with each backslash-newline removed, as bash removes it before
/// splitting words, so `npx gu\` and `lp` on the next line read as `gulp`.
/// Also the byte offsets in the result where one was removed, to count the
/// lines they took.
fn join_lines(text: &str) -> (String, Vec<usize>) {
    let mut out = String::with_capacity(text.len());
    let mut joins = Vec::new();
    let mut backslashes = 0;
    for c in text.chars() {
        if c == '\n' && backslashes % 2 == 1 {
            out.pop();
            joins.push(out.len());
            backslashes = 0;
            continue;
        }
        backslashes = if c == '\\' { backslashes + 1 } else { 0 };
        out.push(c);
    }
    (out, joins)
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
            host,
            ..Command::default()
        });
        self.commands.len() - 1
    }

    fn push_word(&mut self, command: usize, node: Node, text: String, redirect: bool) {
        let line = self.line(node);
        self.commands[command].words.push(Word {
            text,
            line,
            redirect,
            input: false,
        });
    }

    /// Flattens the commands under `node`. Commands get `pipeline` when they
    /// are part of one, and `host` when they are inside a substitution.
    /// Answers the command `node` itself became, if any, for its redirects.
    fn walk(&mut self, node: Node, pipeline: Option<usize>, host: Option<usize>) -> Option<usize> {
        match node.kind() {
            "command" => Some(self.command(node, pipeline, host)),
            "redirected_statement" => {
                let target = match node.child_by_field_name("body") {
                    Some(body) => self.walk(body, pipeline, host),
                    None => None,
                };
                let target = target.unwrap_or_else(|| self.start(pipeline, host));
                let mut cursor = node.walk();
                for redirect in node.children_by_field_name("redirect", &mut cursor) {
                    self.redirect(target, redirect, host);
                }
                Some(target)
            }
            "pipeline" => {
                let shared = pipeline.or_else(|| Some(self.pipeline()));
                self.children(node, shared, host)
            }
            // A redirect after `a && b` or `a | b` applies to `b` alone.
            // The grammar reads `a && b | c` as `(a && b) | c`, but bash pipes
            // only `b` into `c`, so only the list's last command joins the
            // pipeline.
            "list" => match pipeline {
                None => self.children(node, None, host),
                Some(shared) => {
                    let mut cursor = node.walk();
                    let children: Vec<Node> = node.named_children(&mut cursor).collect();
                    let mut last = None;
                    for (i, child) in children.iter().enumerate() {
                        let joins = i + 1 == children.len();
                        last = self.walk(*child, joins.then_some(shared), host);
                    }
                    last
                }
            },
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
            // Kept as a command of its own so its text is still seen.
            "comment" => {
                let command = self.start(None, host);
                let text = self.text(node).to_string();
                self.push_word(command, node, text, false);
                None
            }
            "command_substitution" | "process_substitution" => {
                self.children(node, None, host);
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
        let mut cursor = node.walk();
        let children: Vec<Node> = node.named_children(&mut cursor).collect();
        let mut last = None;
        for child in children {
            last = self.walk(child, pipeline, host);
        }
        last
    }

    fn command(&mut self, node: Node, pipeline: Option<usize>, host: Option<usize>) -> usize {
        let command = self.start(pipeline, host);
        let mut cursor = node.walk();
        let children: Vec<Node> = node.named_children(&mut cursor).collect();
        for child in children {
            match child.kind() {
                "file_redirect" | "herestring_redirect" | "heredoc_redirect" => {
                    self.redirect(command, child, host);
                }
                "comment" => {
                    self.walk(child, pipeline, host);
                }
                _ => {
                    let text = self.cook(child, Some(command));
                    self.push_word(command, child, text, false);
                }
            }
        }
        command
    }

    /// The named children of `node` as words of `command`.
    fn words(&mut self, command: usize, node: Node) {
        let mut cursor = node.walk();
        let children: Vec<Node> = node.named_children(&mut cursor).collect();
        for child in children {
            let text = self.cook(child, Some(command));
            self.push_word(command, child, text, false);
        }
    }

    /// The operands of a test, each a word of `command`.
    fn operands(&mut self, command: usize, node: Node) {
        let mut cursor = node.walk();
        let children: Vec<Node> = node.named_children(&mut cursor).collect();
        for child in children {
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
                let mut cursor = node.walk();
                let children: Vec<Node> = node.named_children(&mut cursor).collect();
                let mut delimiter = "";
                let mut body = None;
                let mut end = node.end_byte();
                for child in children {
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
                        _ => {
                            let piped = child.kind() == "pipeline"
                                && child
                                    .child(0)
                                    .is_some_and(|p| matches!(p.kind(), "|" | "|&"));
                            let shared = if piped {
                                Some(self.commands[command].pipeline)
                            } else {
                                None
                            };
                            self.walk(child, shared, host);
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
                let targets: Vec<Node> = node
                    .named_children(&mut cursor)
                    .filter(|c| c.kind() != "file_descriptor")
                    .collect();
                for target in targets {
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
                self.children(node, None, host);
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
        let mut cursor = node.walk();
        let children: Vec<Node> = node.named_children(&mut cursor).collect();
        for child in children {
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
