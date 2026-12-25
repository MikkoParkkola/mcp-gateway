// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Source text to tokens, with Python's indentation rules.

use crate::ProgramError;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Tok {
    Name(String),
    Int(i64),
    Float(f64),
    Str(String),
    /// An f-string's undecoded body, and whether it is a raw string.
    FStr(String, bool),
    Op(&'static str),
    Newline,
    Indent,
    Dedent,
    End,
}

#[derive(Debug, Clone)]
pub(crate) struct Token {
    pub(crate) tok: Tok,
    pub(crate) line: u32,
}

/// Longest first, so a prefix never wins over a longer operator.
const OPS: &[&str] = &[
    "**=", "//=", ">>=", "<<=", "...", "**", "//", ">>", "<<", "<=", ">=", "==", "!=", "->", "+=",
    "-=", "*=", "/=", "%=", "&=", "|=", "^=", ":=", "+", "-", "*", "/", "%", "(", ")", "[", "]",
    "{", "}", ",", ":", ".", ";", "@", "=", "<", ">", "&", "|", "^", "~",
];

struct Lexer {
    chars: Vec<char>,
    at: usize,
    line: u32,
    out: Vec<Token>,
    indents: Vec<usize>,
    depth: usize,
}

pub(crate) fn tokens(source: &str, first_line: u32) -> Result<Vec<Token>, ProgramError> {
    let mut lexer = Lexer {
        chars: source.chars().collect(),
        at: 0,
        line: first_line,
        out: Vec::new(),
        indents: vec![0],
        depth: 0,
    };
    lexer.run()?;
    Ok(lexer.out)
}

impl Lexer {
    fn peek(&self, ahead: usize) -> Option<char> {
        self.chars.get(self.at + ahead).copied()
    }

    fn push(&mut self, tok: Tok) {
        self.out.push(Token {
            tok,
            line: self.line,
        });
    }

    fn fail(&self, message: impl Into<String>) -> ProgramError {
        ProgramError::syntax(self.line, message)
    }

    fn run(&mut self) -> Result<(), ProgramError> {
        self.indentation()?;
        while let Some(c) = self.peek(0) {
            match c {
                '\n' => {
                    self.at += 1;
                    if self.depth == 0 {
                        self.newline();
                        self.line += 1;
                        self.indentation()?;
                    } else {
                        self.line += 1;
                    }
                }
                ' ' | '\t' | '\r' | '\u{c}' => self.at += 1,
                '#' => self.comment(),
                '\\' if self.peek(1) == Some('\n') => {
                    self.at += 2;
                    self.line += 1;
                }
                '0'..='9' => self.number()?,
                '.' if self.peek(1).is_some_and(|d| d.is_ascii_digit()) => self.number()?,
                '"' | '\'' => self.string("")?,
                c if c.is_alphabetic() || c == '_' => self.word()?,
                _ => self.operator()?,
            }
        }
        self.newline();
        while self.indents.len() > 1 {
            self.indents.pop();
            self.push(Tok::Dedent);
        }
        self.push(Tok::End);
        Ok(())
    }

    fn newline(&mut self) {
        if !matches!(
            self.out.last().map(|t| &t.tok),
            None | Some(Tok::Newline | Tok::Indent | Tok::Dedent)
        ) {
            self.push(Tok::Newline);
        }
    }

    fn comment(&mut self) {
        while self.peek(0).is_some_and(|c| c != '\n') {
            self.at += 1;
        }
    }

    /// Read the indentation of the next non-blank line.
    fn indentation(&mut self) -> Result<(), ProgramError> {
        loop {
            let mut width = 0;
            while let Some(c) = self.peek(0) {
                match c {
                    ' ' => width += 1,
                    '\t' => width = (width / 8 + 1) * 8,
                    '\r' | '\u{c}' => {}
                    _ => break,
                }
                self.at += 1;
            }
            match self.peek(0) {
                None => return Ok(()),
                Some('\n') => {
                    self.at += 1;
                    self.line += 1;
                    continue;
                }
                Some('#') => {
                    self.comment();
                    continue;
                }
                Some(_) => {}
            }
            let current = self.indents.last().copied().unwrap_or(0);
            if width > current {
                self.indents.push(width);
                self.push(Tok::Indent);
            } else {
                while self.indents.last().is_some_and(|&top| width < top) {
                    self.indents.pop();
                    self.push(Tok::Dedent);
                }
                if self.indents.last() != Some(&width) {
                    return Err(self.fail("unindent does not match any outer indentation level"));
                }
            }
            return Ok(());
        }
    }

    fn number(&mut self) -> Result<(), ProgramError> {
        if self.peek(0) == Some('0')
            && let Some(radix) = match self.peek(1) {
                Some('x' | 'X') => Some(16),
                Some('b' | 'B') => Some(2),
                Some('o' | 'O') => Some(8),
                _ => None,
            }
        {
            self.at += 2;
            let mut text = String::new();
            while let Some(c) = self.peek(0).filter(|c| c.is_digit(radix) || *c == '_') {
                if c != '_' {
                    text.push(c);
                }
                self.at += 1;
            }
            let value = i64::from_str_radix(&text, radix)
                .map_err(|_| self.fail("invalid or too large number"))?;
            self.push(Tok::Int(value));
            return Ok(());
        }
        let mut text = String::new();
        let mut float = false;
        while let Some(c) = self.peek(0) {
            match c {
                '0'..='9' => text.push(c),
                '_' => {}
                '.' if !float => {
                    float = true;
                    text.push(c);
                }
                'e' | 'E'
                    if self.peek(1).is_some_and(|n| {
                        n.is_ascii_digit()
                            || ((n == '-' || n == '+')
                                && self.peek(2).is_some_and(|d| d.is_ascii_digit()))
                    }) =>
                {
                    float = true;
                    text.push('e');
                    self.at += 1;
                    if let Some(sign) = self.peek(0) {
                        text.push(sign);
                    }
                }
                _ => break,
            }
            self.at += 1;
        }
        let tok = if float {
            Tok::Float(text.parse().map_err(|_| self.fail("invalid number"))?)
        } else {
            Tok::Int(
                text.parse()
                    .map_err(|_| self.fail("integers are limited to 64 bits"))?,
            )
        };
        self.push(tok);
        Ok(())
    }

    fn word(&mut self) -> Result<(), ProgramError> {
        let mut word = String::new();
        while let Some(c) = self.peek(0).filter(|c| c.is_alphanumeric() || *c == '_') {
            word.push(c);
            self.at += 1;
        }
        let prefix = word.to_ascii_lowercase();
        if matches!(self.peek(0), Some('"' | '\''))
            && matches!(prefix.as_str(), "f" | "r" | "b" | "u" | "rf" | "fr")
        {
            if prefix == "b" {
                return Err(self.fail("bytes are not supported; use a plain string"));
            }
            return self.string(&prefix);
        }
        self.push(Tok::Name(word));
        Ok(())
    }

    fn string(&mut self, prefix: &str) -> Result<(), ProgramError> {
        let raw = prefix.contains('r');
        let formatted = prefix.contains('f');
        let line = self.line;
        let quote = self.peek(0).unwrap_or('"');
        let triple = self.peek(1) == Some(quote) && self.peek(2) == Some(quote);
        self.at += if triple { 3 } else { 1 };
        let mut text = String::new();
        loop {
            let Some(c) = self.peek(0) else {
                return Err(ProgramError::syntax(line, "unterminated string"));
            };
            if c == quote
                && (!triple || (self.peek(1) == Some(quote) && self.peek(2) == Some(quote)))
            {
                self.at += if triple { 3 } else { 1 };
                break;
            }
            if c == '\n' {
                if !triple {
                    return Err(ProgramError::syntax(line, "unterminated string"));
                }
                self.line += 1;
            }
            if c == '\\' {
                // An f-string keeps its escapes: its literal parts are
                // unescaped after the braces are found.
                if raw || formatted {
                    text.push(c);
                    self.at += 1;
                    if let Some(next) = self.peek(0) {
                        if next == '\n' {
                            self.line += 1;
                        }
                        text.push(next);
                        self.at += 1;
                    }
                    continue;
                }
                self.escape(&mut text);
                continue;
            }
            text.push(c);
            self.at += 1;
        }
        let tok = if formatted {
            Tok::FStr(text, raw)
        } else {
            Tok::Str(text)
        };
        self.out.push(Token { tok, line });
        Ok(())
    }

    fn escape(&mut self, out: &mut String) {
        if self.peek(1) == Some('\n') {
            self.line += 1;
        }
        self.at += read_escape(&self.chars[self.at..], out);
    }

    fn operator(&mut self) -> Result<(), ProgramError> {
        for op in OPS {
            if op.chars().enumerate().all(|(i, c)| self.peek(i) == Some(c)) {
                match *op {
                    "(" | "[" | "{" => self.depth += 1,
                    ")" | "]" | "}" => {
                        self.depth = self
                            .depth
                            .checked_sub(1)
                            .ok_or_else(|| self.fail(format!("unmatched '{op}'")))?;
                    }
                    _ => {}
                }
                self.at += op.len();
                self.push(Tok::Op(op));
                return Ok(());
            }
        }
        let c = self.peek(0).unwrap_or(' ');
        Err(self.fail(format!("invalid character '{c}'")))
    }
}

/// Decode the escape at the start of `chars` (a backslash) into `out`;
/// answers how many characters it used.
pub(crate) fn read_escape(chars: &[char], out: &mut String) -> usize {
    let hex = |from: usize, len: usize| -> Option<char> {
        let digits: String = chars.get(from..from + len)?.iter().collect();
        char::from_u32(u32::from_str_radix(&digits, 16).ok()?)
    };
    let (decoded, used) = match chars.get(1) {
        Some('n') => (Some('\n'), 2),
        Some('t') => (Some('\t'), 2),
        Some('r') => (Some('\r'), 2),
        Some('0') => (Some('\0'), 2),
        Some('\n') => (None, 2),
        Some(c @ ('\\' | '\'' | '"')) => (Some(*c), 2),
        Some('x') => (hex(2, 2), 4),
        Some('u') => (hex(2, 4), 6),
        Some('U') => (hex(2, 8), 10),
        Some(c) => {
            out.push('\\');
            (Some(*c), 2)
        }
        None => (Some('\\'), 1),
    };
    if let Some(c) = decoded {
        out.push(c);
    }
    used.min(chars.len())
}
