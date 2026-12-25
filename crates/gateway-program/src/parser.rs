// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Tokens to syntax tree: statements. Expressions are in `parser_expr.rs`.
//!
//! The parser bounds nesting and expression height, so no later walk of the
//! tree can recurse deeper than those bounds.

use std::rc::Rc;

use crate::ProgramError;
use crate::ast::{Expr, ExprKind, FuncDef, Handler, Name, Param, Stmt, StmtKind, Target};
use crate::lexer::{Tok, Token, tokens};

/// Nested brackets, blocks and functions.
const MAX_NESTING: usize = 40;

const KEYWORDS: &[&str] = &[
    "False", "None", "True", "and", "as", "assert", "async", "await", "break", "class", "continue",
    "def", "del", "elif", "else", "except", "finally", "for", "from", "global", "if", "import",
    "in", "is", "lambda", "nonlocal", "not", "or", "pass", "raise", "return", "try", "while",
    "with", "yield",
];

pub(crate) struct Parser {
    toks: Vec<Token>,
    at: usize,
    pub(crate) nesting: usize,
    /// Names assigned so far, one frame per function being parsed.
    assigned: Vec<Vec<Name>>,
    loops: usize,
}

pub(crate) type Parsed<T> = Result<T, ProgramError>;

pub(crate) fn parse(source: &str) -> Parsed<Vec<Stmt>> {
    let mut parser = Parser::new(tokens(source, 1)?);
    let mut body = Vec::new();
    while !matches!(parser.peek(), Tok::End) {
        parser.statement(&mut body)?;
    }
    Ok(body)
}

impl Parser {
    pub(crate) fn new(toks: Vec<Token>) -> Self {
        Self {
            toks,
            at: 0,
            nesting: 0,
            assigned: vec![Vec::new()],
            loops: 0,
        }
    }

    pub(crate) fn peek(&self) -> &Tok {
        self.toks.get(self.at).map_or(&Tok::End, |t| &t.tok)
    }

    pub(crate) fn peek_at(&self, ahead: usize) -> &Tok {
        self.toks.get(self.at + ahead).map_or(&Tok::End, |t| &t.tok)
    }

    pub(crate) fn line(&self) -> u32 {
        self.toks
            .get(self.at)
            .or_else(|| self.toks.last())
            .map_or(1, |t| t.line)
    }

    pub(crate) fn advance(&mut self) -> Tok {
        let tok = self.peek().clone();
        self.at += 1;
        tok
    }

    pub(crate) fn fail(&self, message: impl Into<String>) -> ProgramError {
        ProgramError::syntax(self.line(), message)
    }

    pub(crate) fn is_op(&self, op: &str) -> bool {
        matches!(self.peek(), Tok::Op(o) if *o == op)
    }

    pub(crate) fn is_word(&self, word: &str) -> bool {
        matches!(self.peek(), Tok::Name(n) if n == word)
    }

    pub(crate) fn eat_op(&mut self, op: &str) -> bool {
        let hit = self.is_op(op);
        self.at += usize::from(hit);
        hit
    }

    pub(crate) fn eat_word(&mut self, word: &str) -> bool {
        let hit = self.is_word(word);
        self.at += usize::from(hit);
        hit
    }

    pub(crate) fn expect_op(&mut self, op: &str) -> Parsed<()> {
        if self.eat_op(op) {
            return Ok(());
        }
        Err(self.fail(format!("expected '{op}', found {}", self.found())))
    }

    pub(crate) fn found(&self) -> String {
        match self.peek() {
            Tok::Name(n) => format!("'{n}'"),
            Tok::Op(o) => format!("'{o}'"),
            Tok::Int(_) | Tok::Float(_) => "a number".to_owned(),
            Tok::Str(_) | Tok::FStr(..) => "a string".to_owned(),
            Tok::Newline => "the end of the line".to_owned(),
            Tok::Indent => "an unexpected indent".to_owned(),
            Tok::Dedent => "the end of the block".to_owned(),
            Tok::End => "the end of the program".to_owned(),
        }
    }

    pub(crate) fn name(&mut self) -> Parsed<Name> {
        if let Tok::Name(n) = self.peek()
            && !KEYWORDS.contains(&n.as_str())
        {
            let name = Name::from(n.as_str());
            self.at += 1;
            return Ok(name);
        }
        Err(self.fail(format!("expected a name, found {}", self.found())))
    }

    /// Record a name the current function assigns.
    pub(crate) fn assign(&mut self, name: &Name) {
        if let Some(frame) = self.assigned.last_mut()
            && !frame.contains(name)
        {
            frame.push(Rc::clone(name));
        }
    }

    pub(crate) fn enter_function(&mut self) -> usize {
        self.assigned.push(Vec::new());
        std::mem::take(&mut self.loops)
    }

    pub(crate) fn leave_function(&mut self, loops: usize) -> Vec<Name> {
        self.loops = loops;
        let names = self.assigned.pop().unwrap_or_default();
        let outer: Vec<String> = names
            .iter()
            .filter_map(|n| n.strip_prefix('!').map(str::to_owned))
            .collect();
        names
            .into_iter()
            .filter(|n| !n.starts_with('!') && !outer.iter().any(|o| **o == **n))
            .collect()
    }

    /// Run `inner` one level deeper, refusing past the bound.
    pub(crate) fn nested<T>(&mut self, inner: impl FnOnce(&mut Self) -> Parsed<T>) -> Parsed<T> {
        if self.nesting >= MAX_NESTING {
            return Err(self.fail("the program is nested too deeply"));
        }
        self.nesting += 1;
        let out = inner(self);
        self.nesting -= 1;
        out
    }

    fn block(&mut self) -> Parsed<Vec<Stmt>> {
        self.expect_op(":")?;
        self.nested(|p| {
            let mut body = Vec::new();
            if !matches!(p.peek(), Tok::Newline) {
                p.simple_line(&mut body)?;
                return Ok(body);
            }
            p.at += 1;
            if !matches!(p.peek(), Tok::Indent) {
                return Err(p.fail("expected an indented block"));
            }
            p.at += 1;
            while !matches!(p.peek(), Tok::Dedent | Tok::End) {
                p.statement(&mut body)?;
            }
            if matches!(p.peek(), Tok::Dedent) {
                p.at += 1;
            }
            Ok(body)
        })
    }

    fn statement(&mut self, out: &mut Vec<Stmt>) -> Parsed<()> {
        let line = self.line();
        let word = match self.peek() {
            Tok::Name(n) => n.clone(),
            Tok::Indent => return Err(self.fail("unexpected indent")),
            _ => String::new(),
        };
        let kind = match word.as_str() {
            "if" => {
                self.at += 1;
                self.if_statement()?
            }
            "for" => {
                self.at += 1;
                let target = self.target_list()?;
                if !self.eat_word("in") {
                    return Err(self.fail("expected 'in'"));
                }
                let iter = self.expr_list()?;
                let body = self.loop_block()?;
                StmtKind::For(target, iter, body, self.else_block()?)
            }
            "while" => {
                self.at += 1;
                let cond = self.expr()?;
                let body = self.loop_block()?;
                StmtKind::While(cond, body, self.else_block()?)
            }
            "def" => {
                self.at += 1;
                self.def()?
            }
            "try" => {
                self.at += 1;
                self.try_statement()?
            }
            "async" => {
                return Err(self.fail(
                    "async is not needed: call() waits for the answer; use call_all([...]) to run calls at the same time",
                ));
            }
            "class" => return Err(self.fail("classes are not supported; use dicts and functions")),
            "with" => {
                return Err(self.fail("'with' is not supported; programs have no files"));
            }
            _ => return self.simple_line(out),
        };
        out.push(Stmt { kind, line });
        Ok(())
    }

    fn loop_block(&mut self) -> Parsed<Vec<Stmt>> {
        self.loops += 1;
        let body = self.block();
        // An error inside may have left a function's own count.
        self.loops = self.loops.saturating_sub(1);
        body
    }

    fn else_block(&mut self) -> Parsed<Vec<Stmt>> {
        if self.eat_word("else") {
            self.block()
        } else {
            Ok(Vec::new())
        }
    }

    fn if_statement(&mut self) -> Parsed<StmtKind> {
        let mut arms = vec![(self.expr()?, self.block()?)];
        while self.eat_word("elif") {
            arms.push((self.expr()?, self.block()?));
        }
        Ok(StmtKind::If(arms, self.else_block()?))
    }

    fn try_statement(&mut self) -> Parsed<StmtKind> {
        let body = self.block()?;
        let mut handlers = Vec::new();
        while self.eat_word("except") {
            let mut kinds = Vec::new();
            let mut bind = None;
            if !self.is_op(":") {
                if self.eat_op("(") {
                    while !self.eat_op(")") {
                        kinds.push(self.dotted_last()?);
                        if !self.eat_op(",") {
                            self.expect_op(")")?;
                            break;
                        }
                    }
                } else {
                    kinds.push(self.dotted_last()?);
                }
                if self.eat_word("as") {
                    let name = self.name()?;
                    self.assign(&name);
                    bind = Some(name);
                }
            }
            handlers.push(Handler {
                kinds,
                bind,
                body: self.block()?,
            });
        }
        let orelse = self.else_block()?;
        let finally = if self.eat_word("finally") {
            self.block()?
        } else {
            Vec::new()
        };
        if handlers.is_empty() && finally.is_empty() {
            return Err(self.fail("expected 'except' or 'finally'"));
        }
        Ok(StmtKind::Try {
            body,
            handlers,
            orelse,
            finally,
        })
    }

    /// `json.JSONDecodeError` is caught by its last name.
    fn dotted_last(&mut self) -> Parsed<Name> {
        let mut name = self.name()?;
        while self.eat_op(".") {
            name = self.name()?;
        }
        Ok(name)
    }

    fn def(&mut self) -> Parsed<StmtKind> {
        let name = self.name()?;
        self.assign(&name);
        self.expect_op("(")?;
        let loops = self.enter_function();
        let mut def = self.params(")")?;
        if self.eat_op("->") {
            self.expr()?;
        }
        def.name = name;
        def.body = self.block()?;
        def.locals = self.leave_function(loops);
        Ok(StmtKind::Def(Rc::new(def)))
    }

    /// Parameters up to and including `close`; annotations are read and
    /// dropped.
    pub(crate) fn params(&mut self, close: &str) -> Parsed<FuncDef> {
        let mut def = FuncDef {
            name: Name::from("<lambda>"),
            params: Vec::new(),
            keyword_only_from: usize::MAX,
            star: None,
            double_star: None,
            body: Vec::new(),
            locals: Vec::new(),
        };
        while !self.eat_op(close) {
            if self.eat_op("*") {
                def.keyword_only_from = def.params.len();
                if !self.is_op(",") {
                    let name = self.name()?;
                    self.assign(&name);
                    def.star = Some(name);
                }
            } else if self.eat_op("**") {
                let name = self.name()?;
                self.assign(&name);
                def.double_star = Some(name);
            } else {
                let name = self.name()?;
                self.assign(&name);
                if close == ")" && self.eat_op(":") {
                    self.expr()?;
                }
                let default = if self.eat_op("=") {
                    Some(self.expr()?)
                } else {
                    None
                };
                def.params.push(Param { name, default });
            }
            if !self.eat_op(",") {
                self.expect_op(close)?;
                break;
            }
        }
        Ok(def)
    }

    fn simple_line(&mut self, out: &mut Vec<Stmt>) -> Parsed<()> {
        loop {
            let line = self.line();
            let kind = self.simple()?;
            out.push(Stmt { kind, line });
            if !self.eat_op(";") {
                break;
            }
            if matches!(self.peek(), Tok::Newline | Tok::End) {
                break;
            }
        }
        match self.peek() {
            Tok::Newline => {
                self.at += 1;
                Ok(())
            }
            Tok::End => Ok(()),
            _ => Err(self.fail(format!("unexpected {}", self.found()))),
        }
    }

    fn at_line_end(&self) -> bool {
        matches!(self.peek(), Tok::Newline | Tok::End) || self.is_op(";")
    }

    fn simple(&mut self) -> Parsed<StmtKind> {
        let word = match self.peek() {
            Tok::Name(n) => n.clone(),
            _ => String::new(),
        };
        match word.as_str() {
            "pass" => self.at += 1,
            "break" | "continue" => {
                if self.loops == 0 {
                    return Err(self.fail(format!("'{word}' outside loop")));
                }
                self.at += 1;
                return Ok(if word == "break" {
                    StmtKind::Break
                } else {
                    StmtKind::Continue
                });
            }
            "return" => {
                self.at += 1;
                let value = if self.at_line_end() {
                    None
                } else {
                    Some(self.expr_list()?)
                };
                return Ok(StmtKind::Return(value));
            }
            "raise" => {
                self.at += 1;
                if self.at_line_end() {
                    return Ok(StmtKind::Raise(None));
                }
                let value = self.expr()?;
                if self.eat_word("from") {
                    self.expr()?;
                }
                return Ok(StmtKind::Raise(Some(value)));
            }
            "assert" => {
                self.at += 1;
                let cond = self.expr()?;
                let message = if self.eat_op(",") {
                    Some(self.expr()?)
                } else {
                    None
                };
                return Ok(StmtKind::Assert(cond, message));
            }
            "del" => {
                self.at += 1;
                let mut targets = Vec::new();
                loop {
                    let expr = self.expr()?;
                    targets.push(self.target(expr)?);
                    if !self.eat_op(",") {
                        break;
                    }
                }
                return Ok(StmtKind::Del(targets));
            }
            "import" | "from" => return self.import(),
            "global" | "nonlocal" => {
                self.at += 1;
                loop {
                    let name = self.name()?;
                    if let Some(frame) = self.assigned.last_mut() {
                        // Marked, not removed: a later assignment must not
                        // make the name local again.
                        frame.push(Name::from(format!("!{name}")));
                    }
                    if !self.eat_op(",") {
                        break;
                    }
                }
            }
            "yield" => return Err(self.fail("generators are not supported; build a list")),
            _ => return self.expression_statement(),
        }
        Ok(StmtKind::Pass)
    }

    fn import(&mut self) -> Parsed<StmtKind> {
        let from = self.is_word("from");
        self.at += 1;
        let mut out = Vec::new();
        if from {
            let module = self.name()?;
            if !self.eat_word("import") {
                return Err(self.fail("expected 'import'"));
            }
            let open = self.eat_op("(");
            loop {
                let member = self.name()?;
                let bound = if self.eat_word("as") {
                    self.name()?
                } else {
                    Rc::clone(&member)
                };
                self.assign(&bound);
                out.push((Rc::clone(&module), Some(member), bound));
                if !self.eat_op(",") || (open && self.is_op(")")) {
                    break;
                }
            }
            if open {
                self.expect_op(")")?;
            }
        } else {
            loop {
                let module = self.name()?;
                let bound = if self.eat_word("as") {
                    self.name()?
                } else {
                    Rc::clone(&module)
                };
                self.assign(&bound);
                out.push((module, None, bound));
                if !self.eat_op(",") {
                    break;
                }
            }
        }
        Ok(StmtKind::Import(out))
    }

    fn expression_statement(&mut self) -> Parsed<StmtKind> {
        let first = self.expr_list()?;
        if self.eat_op(":") {
            // An annotated name: the annotation is read and dropped.
            let target = self.target(first)?;
            self.expr()?;
            if self.eat_op("=") {
                let value = self.expr_list()?;
                return Ok(StmtKind::Assign(vec![target], value));
            }
            return Ok(StmtKind::Pass);
        }
        if let Tok::Op(op) = self.peek()
            && let Some(op) = crate::parser_expr::augmented(op)
        {
            self.at += 1;
            let target = self.target(first)?;
            if matches!(target, Target::Tuple(_) | Target::Star(_)) {
                return Err(self.fail("this cannot be updated in place"));
            }
            return Ok(StmtKind::AugAssign(target, op, self.expr_list()?));
        }
        if !self.is_op("=") {
            return Ok(StmtKind::Expr(first));
        }
        let mut targets = Vec::new();
        let mut value = first;
        while self.eat_op("=") {
            targets.push(self.target(value)?);
            value = self.expr_list()?;
        }
        Ok(StmtKind::Assign(targets, value))
    }

    /// The names a `for` clause binds.
    pub(crate) fn target_list(&mut self) -> Parsed<Target> {
        let mut parts = Vec::new();
        let mut tuple = false;
        loop {
            let star = self.eat_op("*");
            let expr = self.postfix_only()?;
            let target = self.target(expr)?;
            parts.push(if star {
                Target::Star(Box::new(target))
            } else {
                target
            });
            if !self.eat_op(",") {
                break;
            }
            tuple = true;
            if self.is_word("in") {
                break;
            }
        }
        match parts.pop() {
            Some(only) if !tuple && parts.is_empty() => Ok(only),
            Some(last) => {
                parts.push(last);
                Ok(Target::Tuple(parts))
            }
            None => Err(self.fail("expected a name")),
        }
    }

    /// Read a parsed expression as somewhere to store a value.
    pub(crate) fn target(&mut self, expr: Expr) -> Parsed<Target> {
        use crate::ast::Arg;
        match expr.kind {
            ExprKind::Name(name) => {
                self.assign(&name);
                Ok(Target::Name(name))
            }
            ExprKind::Index(object, index) => Ok(Target::Index(object, index)),
            ExprKind::Tuple(items) | ExprKind::List(items) => {
                let mut parts = Vec::new();
                for item in items {
                    parts.push(match item {
                        Arg::Star(e) => Target::Star(Box::new(self.target(e)?)),
                        Arg::Pos(e) => self.target(e)?,
                        _ => return Err(self.fail("cannot assign to this")),
                    });
                }
                Ok(Target::Tuple(parts))
            }
            ExprKind::Attr(..) => Err(self.fail("attributes cannot be set; use a dict")),
            ExprKind::Slice(..) => Err(self.fail("slices cannot be assigned; build a new list")),
            _ => Err(self.fail("cannot assign to this expression")),
        }
    }
}
