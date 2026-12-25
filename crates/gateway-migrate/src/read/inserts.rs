// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Rows out of `INSERT` statements: what `sqlite3 FILE .dump` writes, and
//! `pg_dump --inserts`. The columns come from the statement, or from the
//! table's own `CREATE TABLE`. Nothing is run; a value that is not a plain
//! one stops the reading.

use std::collections::BTreeMap;
use std::iter::Peekable;
use std::str::Chars;

use serde_json::{Map, Value};

use super::dump::Tables;

/// One word or mark of the text.
#[derive(Debug, Clone, PartialEq)]
enum Token {
    /// A bare word or number.
    Word(String),
    /// A quoted name.
    Name(String),
    /// A quoted text.
    Text(String),
    /// Anything else.
    Mark(char),
}

struct Tokens<'a>(Peekable<Chars<'a>>);

impl Tokens<'_> {
    /// Text up to `quote`, doubled inside for itself.
    fn quoted(&mut self, quote: char) -> Option<String> {
        let mut out = String::new();
        loop {
            match self.0.next()? {
                c if c == quote => {
                    if self.0.next_if_eq(&quote).is_none() {
                        return Some(out);
                    }
                    out.push(quote);
                }
                c => out.push(c),
            }
        }
    }

    /// The next token; `Ok(None)` at the end, `Err` inside an open quote.
    fn next(&mut self) -> Result<Option<Token>, ()> {
        loop {
            let Some(c) = self.0.next() else {
                return Ok(None);
            };
            return Ok(Some(match c {
                _ if c.is_whitespace() => continue,
                '-' if self.0.peek() == Some(&'-') => {
                    while self.0.next().is_some_and(|c| c != '\n') {}
                    continue;
                }
                '\'' => Token::Text(self.quoted('\'').ok_or(())?),
                '"' | '`' => Token::Name(self.quoted(c).ok_or(())?),
                _ if c.is_alphanumeric() || "_-+.".contains(c) => {
                    let mut word = String::from(c);
                    while let Some(c) = self
                        .0
                        .next_if(|c| c.is_alphanumeric() || "_+.$".contains(*c))
                    {
                        word.push(c);
                    }
                    Token::Word(word)
                }
                _ => Token::Mark(c),
            }));
        }
    }

    /// The tokens up to the next `;`.
    fn statement(&mut self) -> Result<Option<Vec<Token>>, ()> {
        let mut out = Vec::new();
        while let Some(token) = self.next()? {
            if token == Token::Mark(';') {
                return Ok(Some(out));
            }
            out.push(token);
        }
        if out.is_empty() { Ok(None) } else { Err(()) }
    }
}

fn is(token: Option<&Token>, word: &str) -> bool {
    matches!(token, Some(Token::Word(w)) if w.eq_ignore_ascii_case(word))
}

fn name(token: &Token) -> Option<&str> {
    match token {
        Token::Word(w) | Token::Name(w) => Some(w),
        _ => None,
    }
}

/// `[schema.]table`, and what follows it. A bare `public.t` is one word.
fn table(tokens: &[Token]) -> Option<(String, &[Token])> {
    let first = name(tokens.first()?)?;
    if let (Some(Token::Word(dot)), Some(second)) = (tokens.get(1), tokens.get(2))
        && dot == "."
    {
        return Some((name(second)?.to_owned(), &tokens[3..]));
    }
    let bare = first.rsplit('.').next().unwrap_or(first);
    Some((bare.to_owned(), &tokens[1..]))
}

/// The parts of `( ... )` at the head of `tokens`, split at its own commas,
/// and what follows it.
fn parts(tokens: &[Token]) -> Option<(Vec<&[Token]>, &[Token])> {
    if tokens.first() != Some(&Token::Mark('(')) {
        return None;
    }
    let (mut depth, mut from, mut out) = (0_usize, 1, Vec::new());
    for (i, token) in tokens.iter().enumerate() {
        match token {
            Token::Mark('(') => depth += 1,
            Token::Mark(')') => {
                depth -= 1;
                if depth == 0 {
                    out.push(&tokens[from..i]);
                    return Some((out, &tokens[i + 1..]));
                }
            }
            Token::Mark(',') if depth == 1 => {
                out.push(&tokens[from..i]);
                from = i + 1;
            }
            _ => {}
        }
    }
    None
}

fn columns(definition: &[&[Token]]) -> Vec<String> {
    const RULES: [&str; 6] = [
        "CONSTRAINT",
        "PRIMARY",
        "UNIQUE",
        "FOREIGN",
        "CHECK",
        "EXCLUDE",
    ];
    definition
        .iter()
        .filter(|part| !RULES.iter().any(|w| is(part.first(), w)))
        .filter_map(|part| part.first().and_then(name))
        .map(str::to_owned)
        .collect()
}

/// `unistr('...')` of newer `SQLite`: `\\`, `\uXXXX` and `\UXXXXXXXX`.
fn unistr(text: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let digits = match chars.next()? {
            '\\' => {
                out.push('\\');
                continue;
            }
            'u' => 4,
            'U' => 8,
            _ => return None,
        };
        let hex: String = chars.by_ref().take(digits).collect();
        out.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?);
    }
    Some(out)
}

/// A value; every one but NULL as text, as a COPY block has it.
fn value(tokens: &[Token]) -> Option<Value> {
    match tokens {
        [Token::Word(w)] if w.eq_ignore_ascii_case("null") => Some(Value::Null),
        // PostgreSQL writes some values as '...'::type.
        [Token::Word(w) | Token::Text(w)]
        | [Token::Text(w), Token::Mark(':'), Token::Mark(':'), ..] => {
            Some(Value::String(w.clone()))
        }
        // A blob; no column that is read here is one.
        [Token::Word(x), Token::Text(_)] if x.eq_ignore_ascii_case("x") => Some(Value::Null),
        [Token::Word(f), rest @ ..] => {
            let (args, after) = parts(rest)?;
            if !after.is_empty() {
                return None;
            }
            let text = |i: usize| match value(args.get(i)?)? {
                Value::String(s) => Some(s),
                _ => None,
            };
            match f.to_ascii_lowercase().as_str() {
                "unistr" => unistr(&text(0)?).map(Value::String),
                "char" => {
                    let c = char::from_u32(text(0)?.parse().ok()?)?;
                    Some(Value::String(c.to_string()))
                }
                "replace" => Some(Value::String(text(0)?.replace(&text(1)?, &text(2)?))),
                _ => None,
            }
        }
        _ => None,
    }
}

/// The rows of every `INSERT` in `text`; whether there was any.
pub fn read(file: &str, text: &str, out: &mut Tables) -> Result<bool, String> {
    let mut tokens = Tokens(text.chars().peekable());
    let mut known: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut any = false;
    loop {
        let statement = tokens.statement().map_err(|()| {
            format!("{file} ends in the middle of a statement: the dump is cut off")
        })?;
        let Some(statement) = statement else {
            return Ok(any);
        };
        let s = statement.as_slice();
        if is(s.first(), "CREATE") && is(s.get(1), "TABLE") {
            let skip = if is(s.get(2), "IF") { 5 } else { 2 };
            if let Some((table, rest)) = s.get(skip..).and_then(table)
                && let Some((definition, _)) = parts(rest)
            {
                known.insert(table, columns(&definition));
            }
        } else if is(s.first(), "INSERT") && is(s.get(1), "INTO") {
            let bad = || format!("{file}: an INSERT statement cannot be read");
            let (table, mut rest) = s.get(2..).and_then(table).ok_or_else(bad)?;
            // The bookkeeping of SQLite itself.
            if table.starts_with("sqlite_") {
                continue;
            }
            let mut names = known.get(&table).cloned();
            if let Some((listed, after)) = parts(rest) {
                names = Some(columns(&listed));
                rest = after;
            }
            let names = names.ok_or_else(|| {
                format!("{file}: the columns of the table {table} are not in the dump")
            })?;
            if !is(rest.first(), "VALUES") {
                return Err(bad());
            }
            rest = &rest[1..];
            any = true;
            let rows = out.entry(table.clone()).or_default();
            while let Some((row, after)) = parts(rest) {
                if row.len() != names.len() {
                    return Err(format!(
                        "{file}: a row of the table {table} has {} fields where the table has {} columns",
                        row.len(),
                        names.len()
                    ));
                }
                let row: Option<Map<String, Value>> = names
                    .iter()
                    .zip(row)
                    .map(|(n, v)| Some((n.clone(), value(v)?)))
                    .collect();
                rows.push(Value::Object(row.ok_or_else(|| {
                    format!(
                        "{file}: a row of the table {table} holds a value that is not a plain one"
                    )
                })?));
                rest = if after.first() == Some(&Token::Mark(',')) {
                    &after[1..]
                } else {
                    after
                };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dump_of_sqlite_is_read() {
        let text = "PRAGMA foreign_keys=OFF;\nBEGIN TRANSACTION;\nCREATE TABLE IF NOT EXISTS \"tools\" (\n\tid VARCHAR(36) NOT NULL, \n\t\"name\" VARCHAR, n INTEGER DEFAULT (1), note TEXT,\n\tPRIMARY KEY (id), CONSTRAINT u UNIQUE (id, name)\n);\nINSERT INTO tools VALUES('a','it''s; ok',-1,NULL);\nINSERT INTO \"tools\" VALUES('b',replace('x\\ny','\\n',char(10)),2.5,unistr('q\\u000a'));\nINSERT INTO sqlite_sequence VALUES('tools',2);\nCOMMIT;\n";
        let mut out = Tables::new();
        assert!(read("d.sql", text, &mut out).unwrap());
        let rows = &out["tools"];
        assert_eq!(rows[0]["name"], "it's; ok");
        assert_eq!(rows[0]["n"], "-1");
        assert_eq!(rows[0]["note"], Value::Null);
        assert_eq!(rows[1]["name"], "x\ny");
        assert_eq!(rows[1]["note"], "q\n");
    }

    #[test]
    fn inserts_of_postgres_are_read() {
        let text = "CREATE TABLE public.t (a text, b boolean);\nINSERT INTO public.t (b, a) VALUES (true, 'x'), (false, '{}'::jsonb);\n";
        let mut out = Tables::new();
        read("d.sql", text, &mut out).unwrap();
        assert_eq!(out["t"][0]["a"], "x");
        assert_eq!(out["t"][1]["b"], "false");
    }

    #[test]
    fn a_dump_that_is_cut_off_stops() {
        let text = "CREATE TABLE t (a);\nINSERT INTO t VALUES('x";
        assert!(read("d.sql", text, &mut Tables::new()).is_err());
        assert!(
            read(
                "d.sql",
                "CREATE TABLE t (a);\nINSERT INTO t VALUES(f(1));",
                &mut Tables::new()
            )
            .is_err()
        );
    }
}
