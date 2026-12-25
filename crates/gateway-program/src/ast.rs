// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The syntax tree. Every expression carries its height, which the parser
//! bounds, so walking or dropping a tree never recurses deeply.

use std::rc::Rc;

pub(crate) type Name = Rc<str>;

#[derive(Debug)]
pub(crate) struct Expr {
    pub(crate) kind: ExprKind,
    pub(crate) line: u32,
    pub(crate) height: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    FloorDiv,
    Mod,
    Pow,
    BitOr,
    BitAnd,
    BitXor,
    Shl,
    Shr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    In,
    NotIn,
    Is,
    IsNot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnaryOp {
    Neg,
    Pos,
    Not,
    Invert,
}

/// One argument at a call site.
#[derive(Debug)]
pub(crate) enum Arg {
    Pos(Expr),
    Star(Expr),
    Named(Name, Expr),
    DoubleStar(Expr),
}

/// One `for ... in ... if ...` clause of a comprehension.
#[derive(Debug)]
pub(crate) struct Clause {
    pub(crate) target: Target,
    pub(crate) iter: Expr,
    pub(crate) conds: Vec<Expr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CompKind {
    List,
    Set,
}

/// A piece of an f-string.
#[derive(Debug)]
pub(crate) enum Piece {
    Text(String),
    Value {
        expr: Expr,
        conversion: Option<char>,
        spec: Vec<Piece>,
        /// The source text for `{x=}`.
        label: Option<String>,
    },
}

#[derive(Debug)]
pub(crate) enum ExprKind {
    None,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(Rc<str>),
    FString(Vec<Piece>),
    Name(Name),
    List(Vec<Arg>),
    Tuple(Vec<Arg>),
    Set(Vec<Arg>),
    /// `None` as the key marks a `**mapping` entry.
    Dict(Vec<(Option<Expr>, Expr)>),
    Unary(UnaryOp, Box<Expr>),
    Binary(BinOp, Box<Expr>, Box<Expr>),
    Compare(Box<Expr>, Vec<(CmpOp, Expr)>),
    And(Vec<Expr>),
    Or(Vec<Expr>),
    IfElse(Box<Expr>, Box<Expr>, Box<Expr>),
    Lambda(Rc<FuncDef>),
    Call(Box<Expr>, Vec<Arg>),
    Attr(Box<Expr>, Name),
    Index(Box<Expr>, Box<Expr>),
    Slice(Box<Expr>, [Option<Box<Expr>>; 3]),
    Comp(CompKind, Box<Expr>, Vec<Clause>),
    DictComp(Box<Expr>, Box<Expr>, Vec<Clause>),
    Walrus(Name, Box<Expr>),
}

/// Somewhere a value can be stored.
#[derive(Debug)]
pub(crate) enum Target {
    Name(Name),
    Index(Box<Expr>, Box<Expr>),
    Tuple(Vec<Target>),
    Star(Box<Target>),
}

#[derive(Debug)]
pub(crate) struct Param {
    pub(crate) name: Name,
    pub(crate) default: Option<Expr>,
}

#[derive(Debug)]
pub(crate) struct FuncDef {
    pub(crate) name: Name,
    pub(crate) params: Vec<Param>,
    /// Index of the first keyword-only parameter.
    pub(crate) keyword_only_from: usize,
    pub(crate) star: Option<Name>,
    pub(crate) double_star: Option<Name>,
    pub(crate) body: Vec<Stmt>,
    /// Names assigned in the body: the function's own variables.
    pub(crate) locals: Vec<Name>,
}

#[derive(Debug)]
pub(crate) struct Handler {
    /// Exception names; empty catches everything.
    pub(crate) kinds: Vec<Name>,
    pub(crate) bind: Option<Name>,
    pub(crate) body: Vec<Stmt>,
}

#[derive(Debug)]
pub(crate) struct Stmt {
    pub(crate) kind: StmtKind,
    pub(crate) line: u32,
}

#[derive(Debug)]
pub(crate) enum StmtKind {
    Expr(Expr),
    Assign(Vec<Target>, Expr),
    AugAssign(Target, BinOp, Expr),
    If(Vec<(Expr, Vec<Stmt>)>, Vec<Stmt>),
    For(Target, Expr, Vec<Stmt>, Vec<Stmt>),
    While(Expr, Vec<Stmt>, Vec<Stmt>),
    Def(Rc<FuncDef>),
    Return(Option<Expr>),
    Raise(Option<Expr>),
    Try {
        body: Vec<Stmt>,
        handlers: Vec<Handler>,
        orelse: Vec<Stmt>,
        finally: Vec<Stmt>,
    },
    Assert(Expr, Option<Expr>),
    Del(Vec<Target>),
    /// `(module, member, bound name)`; no member binds the module itself.
    Import(Vec<(Name, Option<Name>, Name)>),
    Pass,
    Break,
    Continue,
}
