//! Splits a bash command line into simple commands, well enough to tell
//! which program each word is handed to. It follows quotes, escapes,
//! `$(...)`, backticks, `<(...)`, redirects and heredocs. It is not a parser:
//! input it cannot follow is an error, and the caller then reads the line as
//! plain text instead.

use std::mem::{replace, take};

/// One simple command: a program and its words, as bash would run it.
#[derive(Default)]
pub struct Command {
    /// Its words with quotes and escapes removed. A command substitution
    /// inside a word is left out of the word's text and lexed as a command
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
}

pub struct Heredoc {
    pub body: String,
    /// The delimiter was unquoted, so bash expands `$(...)` in the body.
    pub expands: bool,
}

/// Input the lexer cannot follow.
#[derive(Debug)]
pub struct Unlexable;

/// The simple commands in `text`. A command's `host` indexes this list.
pub fn lex(text: &str) -> Result<Vec<Command>, Unlexable> {
    let mut lexer = Lexer {
        chars: text.chars().collect(),
        pos: 0,
        commands: Vec::new(),
        pending: Vec::new(),
        pipelines: 0,
        line: 0,
    };
    lexer.list(None, false)?;
    // A `case` pattern's unmatched `)` would end a `$(...)` early and hand
    // the rest of the substitution to the command around it.
    let case = lexer
        .commands
        .iter()
        .flat_map(|c| &c.words)
        .any(|w| w.text == "esac");
    if !lexer.pending.is_empty() || case {
        return Err(Unlexable);
    }
    Ok(lexer.commands)
}

/// A heredoc whose body starts after the next newline.
struct Pending {
    command: usize,
    heredoc: usize,
    delimiter: String,
    strip_tabs: bool,
}

struct Lexer {
    chars: Vec<char>,
    pos: usize,
    commands: Vec<Command>,
    pending: Vec<Pending>,
    pipelines: usize,
    /// The line `pos` is on.
    line: usize,
}

impl Lexer {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<char> {
        let c = self.peek();
        self.pos += 1;
        if c == Some('\n') {
            self.line += 1;
        }
        c
    }

    fn need(&mut self) -> Result<char, Unlexable> {
        self.next().ok_or(Unlexable)
    }

    fn eat(&mut self, c: char) -> bool {
        let matched = self.peek() == Some(c);
        if matched {
            self.pos += 1;
        }
        matched
    }

    fn pipeline(&mut self) -> usize {
        self.pipelines += 1;
        self.pipelines
    }

    fn start(&mut self, pipeline: usize, host: Option<usize>) -> usize {
        self.commands.push(Command {
            pipeline,
            host,
            ..Command::default()
        });
        self.commands.len() - 1
    }

    fn finish(&mut self, command: usize, word: &mut Option<Word>) {
        if let Some(word) = word.take() {
            self.commands[command].words.push(word);
        }
    }

    /// The word being built, started on `line` if need be.
    fn part<'w>(word: &'w mut Option<Word>, redirect: &mut bool, line: usize) -> &'w mut Word {
        word.get_or_insert_with(|| Word {
            text: String::new(),
            line,
            redirect: take(redirect),
        })
    }

    /// Lexes commands to the end of input or, when `nested`, to the `)`
    /// that closes a `$(` or `<(`. Their output goes to `host`.
    fn list(&mut self, host: Option<usize>, nested: bool) -> Result<(), Unlexable> {
        let mut pipeline = self.pipeline();
        let mut command = self.start(pipeline, host);
        let mut word: Option<Word> = None;
        let mut redirect = false;
        let mut depth = 0;
        loop {
            let line = self.line;
            let Some(c) = self.next() else {
                self.finish(command, &mut word);
                return if nested { Err(Unlexable) } else { Ok(()) };
            };
            match c {
                ' ' | '\t' => self.finish(command, &mut word),
                '\n' | ';' | '&' | '|' | '(' | ')' => {
                    self.finish(command, &mut word);
                    match c {
                        '&' if self.eat('>') => {
                            self.eat('>');
                            redirect = true;
                            continue;
                        }
                        '|' if !self.eat('|') => {
                            self.eat('&');
                            command = self.start(pipeline, host);
                            continue;
                        }
                        '\n' => self.bodies()?,
                        '&' => {
                            self.eat('&');
                        }
                        '(' => depth += 1,
                        ')' if depth == 0 => {
                            return if nested { Ok(()) } else { Err(Unlexable) };
                        }
                        ')' => depth -= 1,
                        _ => {}
                    }
                    pipeline = self.pipeline();
                    command = self.start(pipeline, host);
                }
                '<' | '>' if self.eat('(') => {
                    Self::part(&mut word, &mut redirect, line);
                    self.list(Some(command), true)?;
                }
                '<' | '>' => {
                    self.finish(command, &mut word);
                    redirect = self.redirect(c, command)?;
                }
                '#' if word.is_none() => self.comment(host),
                '\\' => match self.next() {
                    Some('\n') | None => {}
                    Some(e) => Self::part(&mut word, &mut redirect, line).text.push(e),
                },
                '\'' => {
                    let text = self.single()?;
                    Self::part(&mut word, &mut redirect, line).text.push_str(&text);
                }
                '"' => {
                    let text = self.double(command)?;
                    Self::part(&mut word, &mut redirect, line).text.push_str(&text);
                }
                '`' => {
                    Self::part(&mut word, &mut redirect, line);
                    self.backtick(command)?;
                }
                '$' => {
                    let text = self.dollar(command)?;
                    Self::part(&mut word, &mut redirect, line).text.push_str(&text);
                }
                _ => Self::part(&mut word, &mut redirect, line).text.push(c),
            }
        }
    }

    /// After a `$`: a substitution, which adds no text, or the text it
    /// stands for.
    fn dollar(&mut self, command: usize) -> Result<String, Unlexable> {
        if self.eat('(') {
            self.list(Some(command), true)?;
            return Ok(String::new());
        }
        if self.eat('{') {
            return self.param();
        }
        if self.eat('\'') {
            return self.ansi_c();
        }
        // `$"..."` is a translated string; the quote that follows opens it.
        if self.peek() == Some('"') {
            return Ok(String::new());
        }
        Ok("$".to_string())
    }

    /// A comment, kept as a command of its own so its text is still seen.
    fn comment(&mut self, host: Option<usize>) {
        let mut text = String::from("#");
        while let Some(c) = self.peek().filter(|c| *c != '\n') {
            text.push(c);
            self.pos += 1;
        }
        let pipeline = self.pipeline();
        let command = self.start(pipeline, host);
        self.commands[command].words.push(Word {
            text,
            line: self.line,
            redirect: false,
        });
    }

    /// The operator after `<` or `>`, and whether a target word follows.
    fn redirect(&mut self, c: char, command: usize) -> Result<bool, Unlexable> {
        if c == '>' {
            let _ = self.eat('>') || self.eat('|') || self.eat('&');
            return Ok(true);
        }
        if !self.eat('<') {
            let _ = self.eat('>') || self.eat('&');
            return Ok(true);
        }
        // `<<<` is a here-string, whose word is its target.
        if self.eat('<') {
            return Ok(true);
        }
        let strip_tabs = self.eat('-');
        let (delimiter, quoted) = self.delimiter()?;
        let heredocs = &mut self.commands[command].heredocs;
        heredocs.push(Heredoc {
            body: String::new(),
            expands: !quoted,
        });
        self.pending.push(Pending {
            command,
            heredoc: heredocs.len() - 1,
            delimiter,
            strip_tabs,
        });
        Ok(false)
    }

    /// A heredoc's delimiter word, and whether any of it was quoted.
    fn delimiter(&mut self) -> Result<(String, bool), Unlexable> {
        while matches!(self.peek(), Some(' ' | '\t')) {
            self.pos += 1;
        }
        let mut text = String::new();
        let mut quoted = false;
        while let Some(c) = self.peek() {
            if c.is_whitespace() || ";&|<>()".contains(c) {
                break;
            }
            self.pos += 1;
            match c {
                '\'' | '"' => {
                    quoted = true;
                    loop {
                        match self.need()? {
                            d if d == c => break,
                            d => text.push(d),
                        }
                    }
                }
                '\\' => {
                    quoted = true;
                    text.push(self.need()?);
                }
                _ => text.push(c),
            }
        }
        if text.is_empty() {
            return Err(Unlexable);
        }
        Ok((text, quoted))
    }

    /// Reads the bodies of the heredocs opened on the line just ended.
    fn bodies(&mut self) -> Result<(), Unlexable> {
        for pending in take(&mut self.pending) {
            let mut body = String::new();
            loop {
                if self.peek().is_none() {
                    return Err(Unlexable);
                }
                let mut line = String::new();
                while let Some(c) = self.next().filter(|c| *c != '\n') {
                    line.push(c);
                }
                let bare = if pending.strip_tabs {
                    line.trim_start_matches('\t')
                } else {
                    &line
                };
                if bare == pending.delimiter {
                    break;
                }
                body.push_str(&line);
                body.push('\n');
            }
            self.commands[pending.command].heredocs[pending.heredoc].body = body;
        }
        Ok(())
    }

    fn single(&mut self) -> Result<String, Unlexable> {
        let mut text = String::new();
        loop {
            match self.need()? {
                '\'' => return Ok(text),
                c => text.push(c),
            }
        }
    }

    /// `$'...'`. Escapes are dropped rather than decoded.
    fn ansi_c(&mut self) -> Result<String, Unlexable> {
        let mut text = String::new();
        loop {
            match self.need()? {
                '\'' => return Ok(text),
                '\\' => text.push(self.need()?),
                c => text.push(c),
            }
        }
    }

    /// A double-quoted string. Every backslash is dropped, as a nested
    /// `bash -c` would drop it, so `"s\sh"` still reads as `ssh`.
    fn double(&mut self, command: usize) -> Result<String, Unlexable> {
        let mut text = String::new();
        loop {
            match self.need()? {
                '"' => return Ok(text),
                '\\' => match self.need()? {
                    '\n' => {}
                    c => text.push(c),
                },
                '`' => self.backtick(command)?,
                '$' => text.push_str(&self.dollar(command)?),
                c => text.push(c),
            }
        }
    }

    /// `${...}`, kept as written. A substitution inside one is refused.
    fn param(&mut self) -> Result<String, Unlexable> {
        let mut text = String::from("${");
        let mut depth = 1;
        loop {
            let c = self.need()?;
            if c == '`' || (c == '$' && self.peek() == Some('(')) {
                return Err(Unlexable);
            }
            text.push(c);
            match c {
                '{' => depth += 1,
                '}' if depth == 1 => return Ok(text),
                '}' => depth -= 1,
                _ => {}
            }
        }
    }

    /// A backtick substitution, lexed from its unescaped text.
    fn backtick(&mut self, command: usize) -> Result<(), Unlexable> {
        let start = self.line;
        let mut inner = String::new();
        loop {
            match self.need()? {
                '`' => break,
                '\\' => match self.need()? {
                    c @ ('`' | '\\' | '$') => inner.push(c),
                    c => {
                        inner.push('\\');
                        inner.push(c);
                    }
                },
                c => inner.push(c),
            }
        }
        let outer = replace(&mut self.chars, inner.chars().collect());
        let pos = replace(&mut self.pos, 0);
        let after = replace(&mut self.line, start);
        let result = self.list(Some(command), false);
        self.chars = outer;
        self.pos = pos;
        self.line = after;
        result
    }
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
    }

    #[test]
    fn marks_redirect_targets() {
        assert_eq!(
            shape("cat < in 2>&1 >out &>> log <<< str"),
            ["cat >in 2 >1 >out >log >str"]
        );
        assert_eq!(shape("exec 3<>/dev/tcp/h/22"), ["exec 3 >/dev/tcp/h/22"]);
    }

    #[test]
    fn lexes_substitutions_as_commands_of_their_own() {
        let commands = lex(r#"rg x "$(ssh h ls)" `scp a b` <(rsync c d)"#).unwrap();
        let rg = commands.iter().position(|c| c.words[0].text == "rg").unwrap();
        for program in ["ssh", "scp", "rsync"] {
            let inner = commands
                .iter()
                .find(|c| c.words.first().is_some_and(|w| w.text == program))
                .unwrap();
            assert_eq!(inner.host, Some(rg));
        }
        let words: Vec<&str> = commands[rg].words.iter().map(|w| w.text.as_str()).collect();
        assert_eq!(words, ["rg", "x", "", "", ""]);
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
        assert_eq!(shape("cat <<A <<B\na\nA\nb\nB\nls"), ["cat", "ls"]);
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
    }

    #[test]
    fn refuses_what_it_cannot_follow() {
        for text in [
            "rg 'open",
            "echo \"open",
            "echo $(open",
            "echo )",
            "cat <<EOF\nno end",
            "cat <<EOF",
            "echo ${x:-$(ssh h)}",
            "case $x in a) ssh h;; esac",
        ] {
            assert!(lex(text).is_err(), "{text}");
        }
    }
}
