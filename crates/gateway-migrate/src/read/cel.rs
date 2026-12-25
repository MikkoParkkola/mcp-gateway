// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The part of CEL (<https://github.com/google/cel-spec>) that rules about
//! tools use, worked out over every tool name at once.
//!
//! The value of a condition is two rules: the names it is true for and the
//! names it is false for. A name in neither makes it an error, which is what
//! CEL does with a missing field; `&&` and `||` pass over an error when the
//! other side settles the answer, as the language says. What this reader
//! cannot work out is [`Expr::Unknown`] on both sides.

use crate::expr::Expr;

/// What a path such as `jwt.sub` stands for.
#[derive(Debug, Clone, PartialEq)]
pub enum Thing {
    /// The tool's name.
    Tool,
    /// A text.
    Text(String),
    /// A list of texts.
    List(Vec<String>),
    /// A list that holds at least these.
    AtLeast(Vec<String>),
    /// True or false.
    Truth(bool),
    /// It is not there: an error.
    Missing,
    /// It cannot be known from the files; the text says what it is.
    Unknown(String),
}

/// Looks up a path.
pub type Lookup<'a> = &'a dyn Fn(&str) -> Thing;

/// A condition's value.
#[derive(Debug, Clone)]
pub struct Both {
    /// Names it is true for.
    pub yes: Expr,
    /// Names it is false for.
    pub no: Expr,
}

impl Both {
    fn sure(yes: Expr) -> Self {
        Self {
            no: yes.clone().negate(),
            yes,
        }
    }

    fn error() -> Self {
        Self {
            yes: Expr::Never,
            no: Expr::Never,
        }
    }

    fn unknown(why: &str) -> Self {
        Self {
            yes: Expr::Unknown(why.to_owned()),
            no: Expr::Unknown(why.to_owned()),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Name(String),
    Text(String),
    Sign(&'static str),
    Other,
}

const SIGNS: &[&str] = &[
    "||", "&&", "==", "!=", "<=", ">=", "<", ">", "!", "(", ")", "[", "]", ",", ".", "?", ":", "+",
    "-", "*", "/", "%", "{", "}",
];

fn tokens(text: &str) -> Vec<Token> {
    let mut out = Vec::new();
    let mut rest = text.trim_start();
    'next: while let Some(c) = rest.chars().next() {
        let raw = rest
            .strip_prefix(['r', 'R'])
            .filter(|r| r.starts_with(['"', '\'']));
        if c == '"' || c == '\'' || raw.is_some() {
            let body = raw.unwrap_or(rest);
            let quote = body.chars().next().unwrap_or('"');
            let mut value = String::new();
            let mut chars = body.char_indices().skip(1);
            while let Some((i, c)) = chars.next() {
                if c == quote {
                    out.push(Token::Text(value));
                    rest = body[i + 1..].trim_start();
                    continue 'next;
                }
                if c == '\\' && raw.is_none() {
                    match chars.next() {
                        Some((_, 'n')) => value.push('\n'),
                        Some((_, 't')) => value.push('\t'),
                        Some((_, e)) if "\\\"'/".contains(e) => value.push(e),
                        _ => {
                            out.push(Token::Other);
                            return out;
                        }
                    }
                } else {
                    value.push(c);
                }
            }
            out.push(Token::Other);
            return out;
        }
        if c.is_ascii_alphanumeric() || c == '_' {
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(rest.len());
            let word = &rest[..end];
            out.push(if c.is_ascii_digit() {
                Token::Other
            } else {
                Token::Name(word.to_owned())
            });
            rest = rest[end..].trim_start();
            continue;
        }
        let Some(sign) = SIGNS.iter().find(|s| rest.starts_with(**s)) else {
            out.push(Token::Other);
            return out;
        };
        out.push(Token::Sign(sign));
        rest = rest[sign.len()..].trim_start();
    }
    out
}

/// Work out `text`. A condition this reader does not know is unknown as a
/// whole; the reason quotes the condition, without what may be a key.
pub fn condition(text: &str, lookup: Lookup<'_>) -> Both {
    let tokens = tokens(text);
    let mut parser = Parser {
        tokens: &tokens,
        at: 0,
        lookup,
    };
    match parser.or() {
        Some(value) if parser.at == tokens.len() => value,
        _ => Both::unknown(&format!("the condition `{}`", crate::values::masked(text))),
    }
}

struct Parser<'a> {
    tokens: &'a [Token],
    at: usize,
    lookup: Lookup<'a>,
}

enum Operand {
    Thing(Thing),
    Condition(Both),
}

impl Parser<'_> {
    fn sign(&mut self, sign: &str) -> bool {
        let found = matches!(self.tokens.get(self.at), Some(Token::Sign(s)) if *s == sign);
        self.at += usize::from(found);
        found
    }

    fn word(&mut self, word: &str) -> bool {
        let found = matches!(self.tokens.get(self.at), Some(Token::Name(s)) if s == word);
        self.at += usize::from(found);
        found
    }

    fn or(&mut self) -> Option<Both> {
        let mut left = self.and()?;
        while self.sign("||") {
            let right = self.and()?;
            left = Both {
                yes: Expr::any([left.yes, right.yes]),
                no: Expr::all([left.no, right.no]),
            };
        }
        Some(left)
    }

    fn and(&mut self) -> Option<Both> {
        let mut left = self.not()?;
        while self.sign("&&") {
            let right = self.not()?;
            left = Both {
                yes: Expr::all([left.yes, right.yes]),
                no: Expr::any([left.no, right.no]),
            };
        }
        Some(left)
    }

    fn not(&mut self) -> Option<Both> {
        if self.sign("!") {
            let inner = self.not()?;
            return Some(Both {
                yes: inner.no,
                no: inner.yes,
            });
        }
        let left = self.operand()?;
        if self.sign("==") {
            let right = self.operand()?;
            return Some(equal(left, right));
        }
        if self.sign("!=") {
            let right = self.operand()?;
            let both = equal(left, right);
            return Some(Both {
                yes: both.no,
                no: both.yes,
            });
        }
        if self.word("in") {
            let right = self.operand()?;
            return Some(within(left, right));
        }
        match left {
            Operand::Condition(both) => Some(both),
            Operand::Thing(Thing::Truth(b)) => {
                Some(Both::sure(if b { Expr::Always } else { Expr::Never }))
            }
            Operand::Thing(Thing::Missing) => Some(Both::error()),
            Operand::Thing(Thing::Unknown(why)) => Some(Both::unknown(&why)),
            Operand::Thing(_) => None,
        }
    }

    fn operand(&mut self) -> Option<Operand> {
        let token = self.tokens.get(self.at)?.clone();
        self.at += 1;
        let thing = match token {
            Token::Sign("(") => {
                let inner = self.or()?;
                return self.sign(")").then_some(Operand::Condition(inner));
            }
            Token::Sign("[") => {
                let mut items = Vec::new();
                while !self.sign("]") {
                    let Some(Token::Text(item)) = self.tokens.get(self.at) else {
                        return None;
                    };
                    items.push(item.clone());
                    self.at += 1;
                    if !self.sign(",")
                        && !matches!(self.tokens.get(self.at), Some(Token::Sign("]")))
                    {
                        return None;
                    }
                }
                Thing::List(items)
            }
            Token::Text(text) => Thing::Text(text),
            Token::Name(name) if name == "true" || name == "false" => {
                return Some(Operand::Thing(Thing::Truth(name == "true")));
            }
            Token::Name(name) if name == "has" => {
                if !self.sign("(") {
                    return None;
                }
                let path = self.path(None)?;
                return self.sign(")").then(|| {
                    Operand::Condition(match (self.lookup)(&path) {
                        Thing::Missing => Both::sure(Expr::Never),
                        Thing::Unknown(why) => Both::unknown(&why),
                        _ => Both::sure(Expr::Always),
                    })
                });
            }
            Token::Name(name) => {
                let path = self.path(Some(name))?;
                (self.lookup)(&path)
            }
            _ => return None,
        };
        self.calls(thing)
    }

    /// `a.b["c"]` as `a.b.c`, stopping before a method.
    fn path(&mut self, first: Option<String>) -> Option<String> {
        let mut path = match first {
            Some(name) => name,
            None => match self.tokens.get(self.at)? {
                Token::Name(name) => {
                    self.at += 1;
                    name.clone()
                }
                _ => return None,
            },
        };
        loop {
            match self.tokens.get(self.at..) {
                Some([Token::Sign("."), Token::Name(name), rest @ ..])
                    if rest.first() != Some(&Token::Sign("(")) =>
                {
                    path = format!("{path}.{name}");
                    self.at += 2;
                }
                Some([Token::Sign("["), Token::Text(name), Token::Sign("]"), ..]) => {
                    path = format!("{path}.{name}");
                    self.at += 3;
                }
                _ => return Some(path),
            }
        }
    }

    /// `.startsWith("x")` and its like after `thing`.
    fn calls(&mut self, thing: Thing) -> Option<Operand> {
        if !self.sign(".") {
            return Some(Operand::Thing(thing));
        }
        let Token::Name(method) = self.tokens.get(self.at)?.clone() else {
            return None;
        };
        self.at += 1;
        if !self.sign("(") {
            return None;
        }
        if method == "exists" {
            return self.exists(&thing).map(Operand::Condition);
        }
        let argument = match self.tokens.get(self.at)? {
            Token::Text(text) => text.clone(),
            _ => return None,
        };
        self.at += 1;
        if !self.sign(")") {
            return None;
        }
        let sure = |b: bool| Both::sure(if b { Expr::Always } else { Expr::Never });
        Some(Operand::Condition(match (thing, method.as_str()) {
            (Thing::Missing, _) => Both::error(),
            (Thing::Unknown(why), _) => Both::unknown(&why),
            (Thing::Tool, "startsWith") => Both::sure(Expr::Prefix(argument)),
            (Thing::Tool, "endsWith") => Both::sure(Expr::Suffix(argument)),
            (Thing::Tool, "contains") => Both::sure(Expr::Contains(argument)),
            (Thing::Tool, "matches") => {
                regex::Regex::new(&argument).ok()?;
                Both::sure(Expr::Regex(argument))
            }
            (Thing::Text(t), "startsWith") => sure(t.starts_with(&argument)),
            (Thing::Text(t), "endsWith") => sure(t.ends_with(&argument)),
            (Thing::Text(t), "contains") => sure(t.contains(&argument)),
            (Thing::Text(t), "matches") => sure(regex::Regex::new(&argument).ok()?.is_match(&t)),
            (Thing::List(l), "contains") => sure(l.contains(&argument)),
            (Thing::AtLeast(l), "contains") => at_least(&l, &argument),
            _ => return None,
        }))
    }
}

impl Parser<'_> {
    /// `list.exists(x, x == "a" || x in ["b"])`, after the bracket: whether
    /// the list holds one of the texts.
    fn exists(&mut self, list: &Thing) -> Option<Both> {
        let Some([Token::Name(x), Token::Sign(","), ..]) = self.tokens.get(self.at..) else {
            return None;
        };
        self.at += 2;
        let mut found = Vec::new();
        loop {
            if !self.word(x) {
                return None;
            }
            let equals = self.sign("==");
            if !equals && !self.word("in") {
                return None;
            }
            match (equals, self.operand()?) {
                (true, Operand::Thing(Thing::Text(t))) => found.push(t),
                (false, Operand::Thing(Thing::List(l))) => found.extend(l),
                _ => return None,
            }
            if self.sign(")") {
                break;
            }
            if !self.sign("||") {
                return None;
            }
        }
        let sure = |b: bool| Both::sure(if b { Expr::Always } else { Expr::Never });
        Some(match list {
            Thing::Missing => Both::error(),
            Thing::Unknown(why) => Both::unknown(why),
            Thing::List(l) => sure(found.iter().any(|t| l.contains(t))),
            Thing::AtLeast(l) if found.iter().any(|t| l.contains(t)) => sure(true),
            Thing::AtLeast(_) => Both::unknown("whether the caller is in another group"),
            _ => return None,
        })
    }
}

fn equal(left: Operand, right: Operand) -> Both {
    let (Operand::Thing(left), Operand::Thing(right)) = (left, right) else {
        return Both::unknown("a comparison of two conditions");
    };
    match (left, right) {
        (Thing::Missing, _) | (_, Thing::Missing) => Both::error(),
        (Thing::Unknown(why), _) | (_, Thing::Unknown(why)) => Both::unknown(&why),
        (Thing::Tool, Thing::Text(t)) | (Thing::Text(t), Thing::Tool) => Both::sure(Expr::Exact(t)),
        (Thing::Tool, Thing::Tool) => Both::sure(Expr::Always),
        (a, b) => Both::sure(if a == b { Expr::Always } else { Expr::Never }),
    }
}

fn at_least(list: &[String], item: &String) -> Both {
    if list.contains(item) {
        Both::sure(Expr::Always)
    } else {
        Both::unknown(&format!("whether the caller is also in {item:?}"))
    }
}

fn within(left: Operand, right: Operand) -> Both {
    let (Operand::Thing(left), Operand::Thing(right)) = (left, right) else {
        return Both::unknown("a membership test on a condition");
    };
    match (left, right) {
        (Thing::Missing, _) | (_, Thing::Missing) => Both::error(),
        (Thing::Unknown(why), _) | (_, Thing::Unknown(why)) => Both::unknown(&why),
        (Thing::Tool, Thing::List(l)) => Both::sure(Expr::names(l)),
        (Thing::Text(t), Thing::AtLeast(l)) => at_least(&l, &t),
        (Thing::Text(t), Thing::List(l)) => Both::sure(if l.contains(&t) {
            Expr::Always
        } else {
            Expr::Never
        }),
        _ => Both::unknown("a membership test this version does not know"),
    }
}
