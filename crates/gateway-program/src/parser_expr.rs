// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Tokens to syntax tree: expressions and f-strings.

use std::rc::Rc;

use crate::ast::{
    Arg, BinOp, Clause, CmpOp, CompKind, Expr, ExprKind, Piece, Stmt, StmtKind, Target, UnaryOp,
};
use crate::lexer::{Tok, read_escape, tokens};
use crate::parser::{Parsed, Parser};

/// The tallest expression tree: `a + b + c ...` grows one level a term.
const MAX_HEIGHT: u16 = 200;

pub(crate) fn augmented(op: &str) -> Option<BinOp> {
    Some(match op {
        "+=" => BinOp::Add,
        "-=" => BinOp::Sub,
        "*=" => BinOp::Mul,
        "/=" => BinOp::Div,
        "//=" => BinOp::FloorDiv,
        "%=" => BinOp::Mod,
        "**=" => BinOp::Pow,
        "|=" => BinOp::BitOr,
        "&=" => BinOp::BitAnd,
        "^=" => BinOp::BitXor,
        "<<=" => BinOp::Shl,
        ">>=" => BinOp::Shr,
        _ => return None,
    })
}

/// Binary operators from loosest to tightest.
const LEVELS: &[&[(&str, BinOp)]] = &[
    &[("|", BinOp::BitOr)],
    &[("^", BinOp::BitXor)],
    &[("&", BinOp::BitAnd)],
    &[("<<", BinOp::Shl), (">>", BinOp::Shr)],
    &[("+", BinOp::Add), ("-", BinOp::Sub)],
    &[
        ("*", BinOp::Mul),
        ("/", BinOp::Div),
        ("//", BinOp::FloorDiv),
        ("%", BinOp::Mod),
    ],
];

fn arg_height(arg: &Arg) -> u16 {
    match arg {
        Arg::Pos(e) | Arg::Star(e) | Arg::Named(_, e) | Arg::DoubleStar(e) => e.height,
    }
}

impl Parser {
    fn node(&self, line: u32, kind: ExprKind, below: u16) -> Parsed<Expr> {
        let height = below.saturating_add(1);
        if height > MAX_HEIGHT {
            return Err(self.fail("this expression is too long; split it with variables"));
        }
        Ok(Expr { kind, line, height })
    }

    /// One expression, without a bare top-level comma.
    pub(crate) fn expr(&mut self) -> Parsed<Expr> {
        self.nested(Self::expr_inner)
    }

    fn expr_inner(&mut self) -> Parsed<Expr> {
        let line = self.line();
        if self.eat_word("lambda") {
            let loops = self.enter_function();
            let mut def = self.params(":")?;
            let body = self.expr()?;
            def.locals = self.leave_function(loops);
            let below = body.height;
            def.body = vec![Stmt {
                kind: StmtKind::Return(Some(body)),
                line,
            }];
            return self.node(line, ExprKind::Lambda(Rc::new(def)), below);
        }
        if let (Tok::Name(name), Tok::Op(":=")) = (self.peek(), self.peek_at(1)) {
            let name = crate::ast::Name::from(name.as_str());
            self.advance();
            self.advance();
            self.assign(&name);
            let value = self.expr()?;
            let below = value.height;
            return self.node(line, ExprKind::Walrus(name, Box::new(value)), below);
        }
        let value = self.or()?;
        if !self.eat_word("if") {
            return Ok(value);
        }
        let cond = self.or()?;
        if !self.eat_word("else") {
            return Err(self.fail("expected 'else' after 'if' in an expression"));
        }
        let other = self.expr()?;
        let below = value.height.max(cond.height).max(other.height);
        self.node(
            line,
            ExprKind::IfElse(Box::new(cond), Box::new(value), Box::new(other)),
            below,
        )
    }

    /// `a, b` makes a tuple here, as on the right of `=` or after `return`.
    pub(crate) fn expr_list(&mut self) -> Parsed<Expr> {
        let line = self.line();
        let first = self.starred()?;
        if !self.is_op(",") {
            return match first {
                Arg::Pos(e) => Ok(e),
                _ => Err(self.fail("a starred value needs a list or tuple around it")),
            };
        }
        let mut below = arg_height(&first);
        let mut items = vec![first];
        while self.eat_op(",") {
            if matches!(self.peek(), Tok::Newline | Tok::End)
                || ["=", ")", "]", "}", ":", ";"]
                    .iter()
                    .any(|op| self.is_op(op))
            {
                break;
            }
            let item = self.starred()?;
            below = below.max(arg_height(&item));
            items.push(item);
        }
        self.node(line, ExprKind::Tuple(items), below)
    }

    fn starred(&mut self) -> Parsed<Arg> {
        if self.eat_op("*") {
            return Ok(Arg::Star(self.or()?));
        }
        Ok(Arg::Pos(self.expr()?))
    }

    fn or(&mut self) -> Parsed<Expr> {
        self.chain("or", Self::and, ExprKind::Or)
    }

    fn and(&mut self) -> Parsed<Expr> {
        self.chain("and", Self::not, ExprKind::And)
    }

    fn chain(
        &mut self,
        word: &str,
        next: fn(&mut Self) -> Parsed<Expr>,
        make: fn(Vec<Expr>) -> ExprKind,
    ) -> Parsed<Expr> {
        let line = self.line();
        let first = next(self)?;
        if !self.is_word(word) {
            return Ok(first);
        }
        let mut below = first.height;
        let mut items = vec![first];
        while self.eat_word(word) {
            let item = next(self)?;
            below = below.max(item.height);
            items.push(item);
        }
        self.node(line, make(items), below)
    }

    fn not(&mut self) -> Parsed<Expr> {
        let line = self.line();
        if self.eat_word("not") {
            let value = self.nested(Self::not)?;
            let below = value.height;
            return self.node(line, ExprKind::Unary(UnaryOp::Not, Box::new(value)), below);
        }
        self.comparison()
    }

    fn comparison(&mut self) -> Parsed<Expr> {
        let line = self.line();
        let first = self.binary(0)?;
        let mut below = first.height;
        let mut rest = Vec::new();
        while let Some(op) = self.comparison_op() {
            let right = self.binary(0)?;
            below = below.max(right.height);
            rest.push((op, right));
        }
        if rest.is_empty() {
            return Ok(first);
        }
        self.node(line, ExprKind::Compare(Box::new(first), rest), below)
    }

    fn comparison_op(&mut self) -> Option<CmpOp> {
        let (op, used) = match self.peek() {
            Tok::Op("==") => (CmpOp::Eq, 1),
            Tok::Op("!=") => (CmpOp::Ne, 1),
            Tok::Op("<") => (CmpOp::Lt, 1),
            Tok::Op("<=") => (CmpOp::Le, 1),
            Tok::Op(">") => (CmpOp::Gt, 1),
            Tok::Op(">=") => (CmpOp::Ge, 1),
            Tok::Name(n) if n == "in" => (CmpOp::In, 1),
            Tok::Name(n) if n == "is" => match self.peek_at(1) {
                Tok::Name(n) if n == "not" => (CmpOp::IsNot, 2),
                _ => (CmpOp::Is, 1),
            },
            Tok::Name(n) if n == "not" => match self.peek_at(1) {
                Tok::Name(n) if n == "in" => (CmpOp::NotIn, 2),
                _ => return None,
            },
            _ => return None,
        };
        for _ in 0..used {
            self.advance();
        }
        Some(op)
    }

    fn binary(&mut self, level: usize) -> Parsed<Expr> {
        let Some(ops) = LEVELS.get(level) else {
            return self.unary();
        };
        let line = self.line();
        let mut left = self.binary(level + 1)?;
        while let Some(op) = ops.iter().find(|(text, _)| self.is_op(text)).map(|o| o.1) {
            self.advance();
            let right = self.binary(level + 1)?;
            let below = left.height.max(right.height);
            left = self.node(
                line,
                ExprKind::Binary(op, Box::new(left), Box::new(right)),
                below,
            )?;
        }
        Ok(left)
    }

    fn unary(&mut self) -> Parsed<Expr> {
        let line = self.line();
        for (text, op) in [
            ("-", UnaryOp::Neg),
            ("+", UnaryOp::Pos),
            ("~", UnaryOp::Invert),
        ] {
            if self.eat_op(text) {
                let value = self.nested(Self::unary)?;
                let below = value.height;
                return self.node(line, ExprKind::Unary(op, Box::new(value)), below);
            }
        }
        let base = self.postfix_only()?;
        if self.eat_op("**") {
            let power = self.nested(Self::unary)?;
            let below = base.height.max(power.height);
            return self.node(
                line,
                ExprKind::Binary(BinOp::Pow, Box::new(base), Box::new(power)),
                below,
            );
        }
        Ok(base)
    }

    /// An atom with its calls, indexes and attributes.
    pub(crate) fn postfix_only(&mut self) -> Parsed<Expr> {
        if self.is_word("await") {
            return Err(self.fail("await is not needed: call() waits for the answer"));
        }
        let mut value = self.nested(Self::atom)?;
        loop {
            let line = self.line();
            if self.eat_op(".") {
                let name = self.name()?;
                let below = value.height;
                value = self.node(line, ExprKind::Attr(Box::new(value), name), below)?;
            } else if self.eat_op("(") {
                let args = self.nested(Self::call_args)?;
                let below = args.iter().map(arg_height).fold(value.height, u16::max);
                value = self.node(line, ExprKind::Call(Box::new(value), args), below)?;
            } else if self.eat_op("[") {
                value = self.subscript(line, value)?;
            } else {
                return Ok(value);
            }
        }
    }

    fn call_args(&mut self) -> Parsed<Vec<Arg>> {
        let mut args = Vec::new();
        while !self.eat_op(")") {
            let line = self.line();
            if self.eat_op("**") {
                args.push(Arg::DoubleStar(self.expr()?));
            } else if self.eat_op("*") {
                args.push(Arg::Star(self.expr()?));
            } else if let (Tok::Name(name), Tok::Op("=")) = (self.peek(), self.peek_at(1)) {
                let name = crate::ast::Name::from(name.as_str());
                self.advance();
                self.advance();
                args.push(Arg::Named(name, self.expr()?));
            } else {
                let value = self.expr()?;
                if self.is_word("for") {
                    let clauses = self.clauses()?;
                    args.push(Arg::Pos(self.comprehension(
                        line,
                        CompKind::List,
                        value,
                        clauses,
                    )?));
                } else {
                    args.push(Arg::Pos(value));
                }
            }
            if !self.eat_op(",") {
                self.expect_op(")")?;
                break;
            }
        }
        Ok(args)
    }

    fn subscript(&mut self, line: u32, object: Expr) -> Parsed<Expr> {
        let mut parts: [Option<Box<Expr>>; 3] = [None, None, None];
        let mut below = object.height;
        let mut at = 0;
        let mut colon = false;
        while !self.eat_op("]") {
            if self.eat_op(":") {
                colon = true;
                at += 1;
                if at > 2 {
                    return Err(self.fail("a slice has at most three parts"));
                }
                continue;
            }
            if parts[at].is_some() {
                return Err(self.fail(format!("expected ']', found {}", self.found())));
            }
            let value = if colon {
                self.expr()?
            } else {
                self.expr_list()?
            };
            below = below.max(value.height);
            parts[at] = Some(Box::new(value));
        }
        let object = Box::new(object);
        if colon {
            return self.node(line, ExprKind::Slice(object, parts), below);
        }
        match parts {
            [Some(index), None, None] => self.node(line, ExprKind::Index(object, index), below),
            _ => Err(self.fail("expected an index")),
        }
    }

    fn clauses(&mut self) -> Parsed<Vec<Clause>> {
        let mut clauses = Vec::new();
        while self.eat_word("for") {
            // The loop names live in the comprehension, not the function.
            let loops = self.enter_function();
            let target = self.target_list();
            self.leave_function(loops);
            let target = target?;
            if !self.eat_word("in") {
                return Err(self.fail("expected 'in'"));
            }
            let iter = self.or()?;
            let mut conds = Vec::new();
            while self.eat_word("if") {
                conds.push(self.or()?);
            }
            clauses.push(Clause {
                target,
                iter,
                conds,
            });
        }
        Ok(clauses)
    }

    fn clause_height(clauses: &[Clause]) -> u16 {
        fn target_height(target: &Target) -> u16 {
            match target {
                Target::Name(_) => 0,
                Target::Index(a, b) => a.height.max(b.height),
                Target::Tuple(parts) => parts.iter().map(target_height).max().unwrap_or(0),
                Target::Star(inner) => target_height(inner),
            }
        }
        clauses
            .iter()
            .flat_map(|c| {
                c.conds
                    .iter()
                    .map(|e| e.height)
                    .chain([c.iter.height, target_height(&c.target)])
            })
            .max()
            .unwrap_or(0)
    }

    fn comprehension(
        &mut self,
        line: u32,
        kind: CompKind,
        value: Expr,
        clauses: Vec<Clause>,
    ) -> Parsed<Expr> {
        let below = value.height.max(Self::clause_height(&clauses));
        self.node(line, ExprKind::Comp(kind, Box::new(value), clauses), below)
    }

    fn atom(&mut self) -> Parsed<Expr> {
        let line = self.line();
        let kind = match self.peek().clone() {
            Tok::Int(v) => {
                self.advance();
                ExprKind::Int(v)
            }
            Tok::Float(v) => {
                self.advance();
                ExprKind::Float(v)
            }
            Tok::Str(_) | Tok::FStr(..) => return self.strings(),
            Tok::Name(word) => match word.as_str() {
                "None" | "True" | "False" => {
                    self.advance();
                    match word.as_str() {
                        "None" => ExprKind::None,
                        other => ExprKind::Bool(other == "True"),
                    }
                }
                _ => ExprKind::Name(self.name()?),
            },
            Tok::Op("(") => return self.parens(),
            Tok::Op("[") => {
                self.advance();
                return self.sequence(line, "]");
            }
            Tok::Op("{") => {
                self.advance();
                return self.braces(line);
            }
            _ => return Err(self.fail(format!("unexpected {}", self.found()))),
        };
        self.node(line, kind, 0)
    }

    fn parens(&mut self) -> Parsed<Expr> {
        let line = self.line();
        self.advance();
        if self.eat_op(")") {
            return self.node(line, ExprKind::Tuple(Vec::new()), 0);
        }
        if self.is_word("yield") {
            return Err(self.fail("generators are not supported; build a list"));
        }
        let value = self.expr_list()?;
        if self.is_word("for") {
            let clauses = self.clauses()?;
            self.expect_op(")")?;
            return self.comprehension(line, CompKind::List, value, clauses);
        }
        self.expect_op(")")?;
        Ok(value)
    }

    /// A list display or comprehension; the opening bracket is read.
    fn sequence(&mut self, line: u32, close: &str) -> Parsed<Expr> {
        let mut items = Vec::new();
        let mut below = 0;
        while !self.eat_op(close) {
            let item = self.starred()?;
            if items.is_empty() && self.is_word("for") {
                let Arg::Pos(value) = item else {
                    return Err(self.fail("a comprehension cannot be starred"));
                };
                let clauses = self.clauses()?;
                self.expect_op(close)?;
                return self.comprehension(line, CompKind::List, value, clauses);
            }
            below = below.max(arg_height(&item));
            items.push(item);
            if !self.eat_op(",") {
                self.expect_op(close)?;
                break;
            }
        }
        self.node(line, ExprKind::List(items), below)
    }

    /// A dict or set display or comprehension; the brace is read.
    fn braces(&mut self, line: u32) -> Parsed<Expr> {
        let mut entries: Vec<(Option<Expr>, Expr)> = Vec::new();
        let mut items = Vec::new();
        let mut below = 0;
        while !self.eat_op("}") {
            if self.eat_op("**") {
                let value = self.or()?;
                below = below.max(value.height);
                entries.push((None, value));
            } else {
                let item = self.starred()?;
                below = below.max(arg_height(&item));
                match item {
                    Arg::Pos(key) if self.eat_op(":") => {
                        let value = self.expr()?;
                        below = below.max(value.height);
                        if self.is_word("for") {
                            let clauses = self.clauses()?;
                            self.expect_op("}")?;
                            let below = below.max(Self::clause_height(&clauses));
                            let kind = ExprKind::DictComp(Box::new(key), Box::new(value), clauses);
                            return self.node(line, kind, below);
                        }
                        entries.push((Some(key), value));
                    }
                    Arg::Pos(value) if self.is_word("for") => {
                        let clauses = self.clauses()?;
                        self.expect_op("}")?;
                        return self.comprehension(line, CompKind::Set, value, clauses);
                    }
                    item => items.push(item),
                }
            }
            if !self.eat_op(",") {
                self.expect_op("}")?;
                break;
            }
        }
        if !entries.is_empty() && !items.is_empty() {
            return Err(self.fail("a dict needs 'key: value' for every item"));
        }
        let kind = if items.is_empty() {
            ExprKind::Dict(entries)
        } else {
            ExprKind::Set(items)
        };
        self.node(line, kind, below)
    }

    /// Adjacent string literals, joined.
    fn strings(&mut self) -> Parsed<Expr> {
        let line = self.line();
        let mut pieces: Vec<Piece> = Vec::new();
        let mut plain = String::new();
        loop {
            match self.peek().clone() {
                Tok::Str(text) => plain.push_str(&text),
                Tok::FStr(body, raw) => {
                    let chars: Vec<char> = body.chars().collect();
                    let mut at = 0;
                    let parsed = self.pieces(&chars, &mut at, raw, false)?;
                    if !plain.is_empty() {
                        pieces.push(Piece::Text(std::mem::take(&mut plain)));
                    }
                    pieces.extend(parsed);
                }
                _ => break,
            }
            self.advance();
        }
        if pieces.is_empty() {
            return self.node(line, ExprKind::Str(Rc::from(plain)), 0);
        }
        if !plain.is_empty() {
            pieces.push(Piece::Text(plain));
        }
        let below = piece_height(&pieces);
        self.node(line, ExprKind::FString(pieces), below)
    }

    /// The pieces of an f-string body, or of a format spec inside one.
    fn pieces(
        &mut self,
        chars: &[char],
        at: &mut usize,
        raw: bool,
        spec: bool,
    ) -> Parsed<Vec<Piece>> {
        let mut out = Vec::new();
        let mut text = String::new();
        while let Some(&c) = chars.get(*at) {
            match c {
                '{' if chars.get(*at + 1) == Some(&'{') && !spec => {
                    text.push('{');
                    *at += 2;
                }
                '}' if chars.get(*at + 1) == Some(&'}') && !spec => {
                    text.push('}');
                    *at += 2;
                }
                '}' if spec => break,
                '}' => return Err(self.fail("single '}' in an f-string")),
                '{' => {
                    *at += 1;
                    if !text.is_empty() {
                        out.push(Piece::Text(std::mem::take(&mut text)));
                    }
                    let piece = self.nested(|p| p.replacement(chars, at, raw))?;
                    out.push(piece);
                }
                '\\' if !raw => *at += read_escape(&chars[*at..], &mut text),
                _ => {
                    text.push(c);
                    *at += 1;
                }
            }
        }
        if !text.is_empty() {
            out.push(Piece::Text(text));
        }
        Ok(out)
    }

    /// One `{expression!r:spec}`; the opening brace is read.
    fn replacement(&mut self, chars: &[char], at: &mut usize, raw: bool) -> Parsed<Piece> {
        let start = *at;
        let end = expression_end(chars, start)
            .ok_or_else(|| self.fail("an f-string expression is not closed with '}'"))?;
        let mut source: String = chars[start..end].iter().collect();
        *at = end;
        let mut label = None;
        let trimmed = source.trim_end();
        if trimmed.ends_with('=') && !trimmed.ends_with("==") {
            label = Some(source.clone());
            source = trimmed[..trimmed.len() - 1].to_owned();
        }
        let line = self.line();
        let mut inner = Self::new(tokens(source.trim(), line)?);
        inner.nesting = self.nesting;
        let expr = inner.expr_list()?;
        if !matches!(inner.peek(), Tok::Newline | Tok::End) {
            return Err(self.fail("an f-string expression has something after its end"));
        }
        let mut conversion = None;
        if chars.get(*at) == Some(&'!') {
            conversion = chars.get(*at + 1).copied();
            *at += 2;
        }
        let mut spec = Vec::new();
        if chars.get(*at) == Some(&':') {
            *at += 1;
            spec = self.pieces(chars, at, raw, true)?;
        }
        if chars.get(*at) != Some(&'}') {
            return Err(self.fail("an f-string expression is not closed with '}'"));
        }
        *at += 1;
        Ok(Piece::Value {
            expr,
            conversion,
            spec,
            label,
        })
    }
}

fn piece_height(pieces: &[Piece]) -> u16 {
    pieces
        .iter()
        .map(|piece| match piece {
            Piece::Text(_) => 0,
            Piece::Value { expr, spec, .. } => expr.height.max(piece_height(spec)),
        })
        .max()
        .unwrap_or(0)
}

/// Where an f-string expression ends: its `}`, `!r` or `:`, outside any
/// bracket or string.
fn expression_end(chars: &[char], start: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut at = start;
    while let Some(&c) = chars.get(at) {
        match (quote, c) {
            (Some(_), '\\') => at += 1,
            (Some(q), c) if c == q => quote = None,
            (None, '"' | '\'') => quote = Some(c),
            (None, '(' | '[' | '{') => depth += 1,
            (None, '}' | ':') if depth == 0 => return Some(at),
            (None, ')' | ']' | '}') => depth = depth.checked_sub(1)?,
            (None, '!') if depth == 0 && chars.get(at + 1) != Some(&'=') => return Some(at),
            _ => {}
        }
        at += 1;
    }
    None
}
