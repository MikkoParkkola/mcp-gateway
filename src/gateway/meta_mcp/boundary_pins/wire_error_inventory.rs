// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Where production source can put an error code on the wire, listed before
//! any table of codes exists. Six finders, each over the production walk:
//!
//! - definitions: an integer field (of a struct or an enum variant) or
//!   function parameter whose name is `code`, holds `code` or is `errno`, an
//!   `Option` of an integer included;
//! - calls to a function with a `code` parameter, with the form of the
//!   argument in that place;
//! - struct literals that give a `code` field a value;
//! - `"code"` keys in a macro body (a `json!` object), in a string literal,
//!   or in a string inside a macro (`format!`, `concat!`);
//! - assignments to a field named `code`, and the arms of `to_rpc_code`;
//! - functions whose return type holds a tuple with an integer member, and
//!   the tuples their bodies write at that place.
//!
//! A site's code is read as one of five forms (an integer literal, a named
//! constant, a `to_rpc_code` call, the enclosing function's own `code`
//! parameter, or a copy of a code whose origin the function proves: an
//! immutable binding from a pattern of a type not classed NOT WIRE, or from a
//! tuple of a function classed SOURCE) or as OTHER, the shape that needs a
//! reviewed row. A `match` or `if` whose every arm is a form is read arm by
//! arm. The literals and constants inside an OTHER expression are numbers
//! the site can send, whatever its row says.
//!
//! The reviewed rows live in `wire_error_inventory.tsv`: a class per
//! definition, and per OTHER site a row of one kind (its numbers, a forward of
//! a backend's or a peer's code, a REPLAY of a code the gateway stored, or a
//! COPY-OF naming the type a field read comes from, which the check holds to
//! a type whose `code` is classed SENDS; that the read really is of that type
//! is for the reviewer). A definition or an OTHER site with no row fails, and
//! the failure prints the whole inventory.
//!
//! What this cannot see, as the other pins: a code inside a macro other than
//! by a `"code"` key, a call passed by path, a tuple held in a field or built
//! and used in one function, and a code under a name that does not hold
//! `code`. Calls are matched by name and owner type, not resolved; a method
//! call by its name alone, which the report marks.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

use proc_macro2::{TokenStream, TokenTree};
use syn::spanned::Spanned;
use syn::visit::Visit;

use super::packaged::crate_root;
use super::scan::{Place, Sink, test_only, walk};

const ROOTS: [&str; 3] = ["src/lib.rs", "src/main.rs", "src/bin/provenance-eval.rs"];

/// The integer types a code can be held in.
const INTEGERS: [&str; 12] = [
    "i8", "i16", "i32", "i64", "i128", "isize", "u8", "u16", "u32", "u64", "u128", "usize",
];

/// The reviewed rows: `definition` or `site` rows, tab-separated (see the file's header).
const REVIEWED: &str = include_str!("wire_error_inventory.tsv");

/// How a site writes its code.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Form {
    /// An integer literal, with its value.
    Literal(i64),
    /// A named constant, by its last path segment; its value is read at report time.
    Constant(String),
    /// A `to_rpc_code` call: the number comes from the central map.
    Mapped,
    /// The bare name `code` at this line and column; what it is depends on the
    /// binding it names, resolved after the walk ([`Origin`]).
    Bare { line: usize, column: usize },
    /// Any other expression.
    Other(Rest),
}

/// A literal or named constant written inside an OTHER expression: each is a number
/// the site can send and is checked whatever row the site has.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Inner {
    Literal(i64),
    Constant(String),
}

/// An OTHER expression: a few words for it, the numbers written inside it, and
/// whether it is a read of a field named `code` (the shape a COPY-OF row covers).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Rest {
    desc: String,
    inner: Vec<Inner>,
    field_read: bool,
}

/// Where a definition sits.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum DefKind {
    /// A field of a struct or of an enum variant.
    Field,
    /// A function parameter: its place among the arguments a caller writes.
    Param { index: usize, receiver: bool },
    /// A function whose return type holds a tuple with an integer at `member`.
    Tuple { member: usize },
}

/// An integer field or parameter whose name is `code`, contains `code` or is `errno`, or a
/// function returning a tuple with an integer member.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Definition {
    file: String,
    line: usize,
    /// The struct, `Enum::Variant`, or the impl's type for a method (`-` for a free function).
    owner: String,
    /// The field's name for a field; the function's name for a parameter or a tuple.
    name: String,
    /// The parameter's own name (`code`, `exit_code`, ..); empty for a field or a tuple.
    member: String,
    kind: DefKind,
}

/// A call before it is matched to a definition: the callee's owner, name and every argument's form.
struct Call {
    file: String,
    line: usize,
    func: String,
    owner: Option<String>,
    name: String,
    method: bool,
    /// Each argument's forms (several when it is a `match` read arm by arm).
    args: Vec<Vec<Form>>,
}

/// A place a code is written, with its form.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Site {
    file: String,
    line: usize,
    func: String,
    /// What writes it: `call Owner::name`, `literal Type`, `key`, `assign`, `map arm`,
    /// `tuple fn` (a tuple in a tuple function's body or in a closure handed to its result).
    what: String,
    form: Form,
}

/// Whether a field or parameter name is one the definition finder lists: `code`, a name
/// containing it (`exit_code`, `withheld_code`), or `errno`.
fn listed_name(name: &str) -> bool {
    name.contains("code") || name == "errno"
}

/// The place of the first integer member of a tuple held in `ty`, read through `Option`,
/// `Result`, a reference, parentheses and an outer tuple; a tuple inside any other generic
/// (a `Vec`, a map) is not read.
fn tuple_integer(ty: &syn::Type) -> Option<usize> {
    match ty {
        syn::Type::Tuple(t) => t.elems.iter().position(|e| {
            is_integer(e) || matches!(e, syn::Type::Tuple(_)) && tuple_integer(e).is_some()
        }),
        syn::Type::Reference(r) => tuple_integer(&r.elem),
        syn::Type::Paren(p) => tuple_integer(&p.elem),
        syn::Type::Group(g) => tuple_integer(&g.elem),
        syn::Type::Path(p) => {
            let last = p.path.segments.last()?;
            if last.ident != "Option" && last.ident != "Result" {
                return None;
            }
            let syn::PathArguments::AngleBracketed(args) = &last.arguments else {
                return None;
            };
            // `Result<T, E>`: the ok side only; `Option<T>`: its one argument.
            match args.args.first()? {
                syn::GenericArgument::Type(t) => tuple_integer(t),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Whether `ty` is an integer, a reference to one, or an `Option` of one.
fn is_integer(ty: &syn::Type) -> bool {
    match ty {
        syn::Type::Path(p) => {
            let Some(last) = p.path.segments.last() else {
                return false;
            };
            let ident = last.ident.to_string();
            if INTEGERS.contains(&ident.as_str()) {
                return true;
            }
            let syn::PathArguments::AngleBracketed(args) = &last.arguments else {
                return false;
            };
            ident == "Option"
                && args
                    .args
                    .iter()
                    .any(|a| matches!(a, syn::GenericArgument::Type(t) if is_integer(t)))
        }
        syn::Type::Reference(r) => is_integer(&r.elem),
        syn::Type::Paren(p) => is_integer(&p.elem),
        syn::Type::Group(g) => is_integer(&g.elem),
        _ => false,
    }
}

/// Whether a path segment reads as a constant's name (`INVALID_PARAMS`).
fn is_constant_name(name: &str) -> bool {
    name.chars().any(|c| c.is_ascii_uppercase())
        && name
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// The source line `span` starts on.
fn line(span: proc_macro2::Span) -> usize {
    span.start().line
}

fn last_ident(path: &syn::Path) -> String {
    path.segments
        .last()
        .map(|s| s.ident.to_string())
        .unwrap_or_default()
}

/// A few words for an expression that is none of the four forms.
fn describe(expr: &syn::Expr) -> String {
    match expr {
        syn::Expr::Field(f) => match &f.member {
            syn::Member::Named(name) => format!("{}.{name}", describe(&f.base)),
            syn::Member::Unnamed(i) => format!("{}.{}", describe(&f.base), i.index),
        },
        syn::Expr::Path(p) => p
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect::<Vec<_>>()
            .join("::"),
        syn::Expr::MethodCall(m) => format!("{}.{}(..)", describe(&m.receiver), m.method),
        syn::Expr::Call(c) => format!("{}(..)", describe(&c.func)),
        syn::Expr::Match(_) => "a match".to_owned(),
        syn::Expr::If(_) => "an if".to_owned(),
        syn::Expr::Reference(r) => format!("&{}", describe(&r.expr)),
        syn::Expr::Unary(u) => format!("unary {}", describe(&u.expr)),
        _ => "an expression".to_owned(),
    }
}

/// The form a code expression is written in. A cast or parentheses are read through.
fn form_of(expr: &syn::Expr) -> Form {
    match expr {
        syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Int(n),
            ..
        }) => n
            .base10_parse::<i64>()
            .map_or_else(|_| other(expr), Form::Literal),
        syn::Expr::Unary(u) if matches!(u.op, syn::UnOp::Neg(_)) => match form_of(&u.expr) {
            Form::Literal(n) => Form::Literal(-n),
            _ => other(expr),
        },
        syn::Expr::Path(p) => {
            let last = last_ident(&p.path);
            if p.path.segments.len() == 1 && last == "code" {
                let at = p.path.segments[0].ident.span().start();
                Form::Bare {
                    line: at.line,
                    column: at.column,
                }
            } else if is_constant_name(&last) {
                Form::Constant(last)
            } else {
                other(expr)
            }
        }
        syn::Expr::MethodCall(m) if m.method == "to_rpc_code" => Form::Mapped,
        syn::Expr::Call(c) if matches!(c.func.as_ref(), syn::Expr::Path(p) if last_ident(&p.path) == "to_rpc_code") => {
            Form::Mapped
        }
        syn::Expr::Paren(p) => form_of(&p.expr),
        syn::Expr::Group(g) => form_of(&g.expr),
        syn::Expr::Cast(c) => form_of(&c.expr),
        _ => other(expr),
    }
}

/// `expr` as OTHER, with the literals and constants written inside it.
fn other(expr: &syn::Expr) -> Form {
    let mut inner = InnerNumbers::default();
    syn::visit::Visit::visit_expr(&mut inner, expr);
    Form::Other(Rest {
        desc: describe(expr),
        inner: inner.0,
        field_read: is_code_field_read(expr),
    })
}

/// Whether `expr` reads a field named `code` (`e.code`, `&error.code`, `*x.code as i32`).
fn is_code_field_read(expr: &syn::Expr) -> bool {
    match expr {
        syn::Expr::Field(f) => matches!(&f.member, syn::Member::Named(n) if n == "code"),
        syn::Expr::Paren(p) => is_code_field_read(&p.expr),
        syn::Expr::Group(g) => is_code_field_read(&g.expr),
        syn::Expr::Reference(r) => is_code_field_read(&r.expr),
        syn::Expr::Cast(c) => is_code_field_read(&c.expr),
        syn::Expr::Unary(u) if matches!(u.op, syn::UnOp::Deref(_)) => is_code_field_read(&u.expr),
        _ => false,
    }
}

/// Every integer literal (a negated one as negative) and named constant inside an expression.
#[derive(Default)]
struct InnerNumbers(Vec<Inner>);

impl<'ast> syn::visit::Visit<'ast> for InnerNumbers {
    fn visit_expr(&mut self, expr: &'ast syn::Expr) {
        match form_of_leaf(expr) {
            Some(found) => self.0.push(found),
            None => syn::visit::visit_expr(self, expr),
        }
    }
}

/// A literal, a negated literal or a constant path, read as one number; `None` for the rest.
fn form_of_leaf(expr: &syn::Expr) -> Option<Inner> {
    match expr {
        syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Int(n),
            ..
        }) => n.base10_parse::<i64>().ok().map(Inner::Literal),
        syn::Expr::Unary(u) if matches!(u.op, syn::UnOp::Neg(_)) => match form_of_leaf(&u.expr)? {
            Inner::Literal(n) => Some(Inner::Literal(-n)),
            Inner::Constant(_) => None,
        },
        syn::Expr::Path(p) if is_constant_name(&last_ident(&p.path)) => {
            Some(Inner::Constant(last_ident(&p.path)))
        }
        _ => None,
    }
}

/// The forms a site's code takes. A `match` or `if`/`else` whose every arm ends in one of the
/// allowed forms gives each arm's form; one arm of any other shape makes the whole one OTHER.
fn forms_of(expr: &syn::Expr) -> Vec<Form> {
    let arms: Option<Vec<&syn::Expr>> = match expr {
        syn::Expr::Match(m) => Some(m.arms.iter().map(|a| a.body.as_ref()).collect()),
        syn::Expr::If(branch) => branch.else_branch.as_ref().map(|(_, other)| {
            let mut tails: Vec<&syn::Expr> = block_tail(&branch.then_branch).into_iter().collect();
            tails.push(other.as_ref());
            tails
        }),
        syn::Expr::Block(block) => block_tail(&block.block).map(|t| vec![t]),
        syn::Expr::Paren(p) => return forms_of(&p.expr),
        _ => None,
    };
    let Some(arms) = arms else {
        return vec![form_of(expr)];
    };
    let forms: Vec<Form> = arms.into_iter().flat_map(forms_of).collect();
    if forms.is_empty() || forms.iter().any(|f| matches!(f, Form::Other(_))) {
        vec![other(expr)]
    } else {
        forms
    }
}

/// The tail expression of a block, if it ends in one.
fn block_tail(block: &syn::Block) -> Option<&syn::Expr> {
    match block.stmts.last() {
        Some(syn::Stmt::Expr(tail, None)) => Some(tail),
        _ => None,
    }
}

/// OTHER for text the inventory cannot parse as an expression.
fn opaque(desc: String) -> Form {
    Form::Other(Rest {
        desc,
        inner: Vec::new(),
        field_read: false,
    })
}

/// The form of the tokens after a `"code":` key in a macro body, up to the next comma.
fn key_form(value: &[TokenTree]) -> Form {
    let text: TokenStream = value.iter().cloned().collect();
    syn::parse2::<syn::Expr>(text.clone())
        .map_or_else(|_| opaque(text.to_string()), |e| form_of(&e))
}

/// Every `"code": <value>` pair in `tokens`, nested groups included, and every `"code":` key
/// inside a string token (a JSON body written as text in `format!` or `concat!`): (line, form).
fn keys_in(tokens: TokenStream, out: &mut Vec<(usize, Form)>) {
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    for (at, tree) in trees.iter().enumerate() {
        match tree {
            TokenTree::Group(group) => keys_in(group.stream(), out),
            TokenTree::Literal(lit) if lit.to_string() == "\"code\"" => {
                let Some(TokenTree::Punct(colon)) = trees.get(at + 1) else {
                    continue;
                };
                if colon.as_char() != ':' {
                    continue;
                }
                let value: Vec<TokenTree> = trees[at + 2..]
                    .iter()
                    .take_while(|t| !matches!(t, TokenTree::Punct(p) if p.as_char() == ','))
                    .cloned()
                    .collect();
                out.push((line(lit.span()), key_form(&value)));
            }
            TokenTree::Literal(lit) => {
                if let Ok(text) = syn::parse_str::<syn::LitStr>(&lit.to_string()) {
                    for form in text_keys(&text.value()) {
                        out.push((line(lit.span()), form));
                    }
                }
            }
            _ => {}
        }
    }
}

/// The value form of each `"code":` key in a string literal (a JSON body written as text):
/// a number written there is a literal, anything else (a `{}` placeholder, a word) is OTHER.
fn text_keys(text: &str) -> Vec<Form> {
    text.match_indices("\"code\"")
        .filter_map(|(at, key)| {
            let rest = text[at + key.len()..]
                .trim_start()
                .strip_prefix(':')?
                .trim_start();
            let end = rest
                .char_indices()
                .find(|&(i, c)| !(c.is_ascii_digit() || (i == 0 && c == '-')))
                .map_or(rest.len(), |(i, _)| i);
            Some(rest[..end].parse::<i64>().map_or_else(
                |_| {
                    opaque(format!(
                        "text {}",
                        rest.chars().take(12).collect::<String>()
                    ))
                },
                Form::Literal,
            ))
        })
        .collect()
}

/// A constant's value as written: a number, another constant's name, or something the inventory does not read.
#[derive(Clone, Debug)]
enum ConstValue {
    Number(i64),
    Alias(String),
    Unread,
}

/// What the walk collects; matched and reported after it ends.
#[derive(Default)]
struct Inventory {
    definitions: Vec<Definition>,
    /// Constant name -> each value it is given (a name defined twice keeps both).
    constants: BTreeMap<String, Vec<ConstValue>>,
    calls: Vec<Call>,
    sites: Vec<Site>,
    /// (file, function) pairs whose function has a `code` parameter.
    forwarders: BTreeSet<(String, String)>,
    /// Every (file, function name) the walk saw, `code` parameter or not.
    functions: BTreeSet<(String, String)>,
    /// (file, function) -> the integer member of the tuple it returns.
    tuple_fns: BTreeMap<(String, String), usize>,
    /// (file, line, column) of a bare `code` -> the binding it names.
    origins: BTreeMap<(String, usize, usize), Origin>,
}

impl Inventory {
    /// A function's listed parameters, its tuple return if any, and the bindings of `code`
    /// in its body (`body` is `None` for a trait method with no default).
    fn function(
        &mut self,
        file: &str,
        owner: &str,
        sig: &syn::Signature,
        body: Option<&syn::Block>,
    ) {
        let name = sig.ident.to_string();
        self.functions.insert((file.to_owned(), name.clone()));
        let mut receiver = false;
        let mut index = 0;
        for input in &sig.inputs {
            match input {
                syn::FnArg::Receiver(_) => receiver = true,
                syn::FnArg::Typed(typed) => {
                    if let syn::Pat::Ident(p) = typed.pat.as_ref()
                        && listed_name(&p.ident.to_string())
                        && is_integer(&typed.ty)
                    {
                        self.definitions.push(Definition {
                            file: file.to_owned(),
                            line: line(typed.span()),
                            owner: owner.to_owned(),
                            name: name.clone(),
                            member: p.ident.to_string(),
                            kind: DefKind::Param { index, receiver },
                        });
                        if p.ident == "code" {
                            self.forwarders.insert((file.to_owned(), name.clone()));
                        }
                    }
                    index += 1;
                }
            }
        }
        if let syn::ReturnType::Type(_, ty) = &sig.output
            && let Some(member) = tuple_integer(ty)
        {
            self.definitions.push(Definition {
                file: file.to_owned(),
                line: line(sig.ident.span()),
                owner: owner.to_owned(),
                name: name.clone(),
                member: String::new(),
                kind: DefKind::Tuple { member },
            });
            self.tuple_fns
                .insert((file.to_owned(), name.clone()), member);
        }
        if let Some(body) = body {
            let mut walk = Bindings::new(file, sig);
            syn::visit::Visit::visit_block(&mut walk, body);
            self.origins.extend(walk.found);
            for (owner, callee, member, line, form) in walk.closure_tuples {
                self.sites.push(Site {
                    file: file.to_owned(),
                    line,
                    func: walk.func.clone(),
                    what: format!(
                        "tuple from {}::{callee} member {member} (closure)",
                        owner.as_deref().unwrap_or("-")
                    ),
                    form,
                });
            }
        }
    }

    fn fields(&mut self, file: &str, owner: &str, fields: &syn::Fields) {
        for field in fields {
            let Some(ident) = field.ident.as_ref() else {
                continue;
            };
            if listed_name(&ident.to_string()) && is_integer(&field.ty) {
                self.definitions.push(Definition {
                    file: file.to_owned(),
                    line: line(field.span()),
                    owner: owner.to_owned(),
                    name: ident.to_string(),
                    member: String::new(),
                    kind: DefKind::Field,
                });
            }
        }
    }

    fn constant(&mut self, name: &syn::Ident, expr: &syn::Expr) {
        let value = match form_of(expr) {
            Form::Literal(n) => ConstValue::Number(n),
            Form::Constant(other) => ConstValue::Alias(other),
            _ => ConstValue::Unread,
        };
        self.constants
            .entry(name.to_string())
            .or_default()
            .push(value);
    }

    fn site(&mut self, at: &Place, line: usize, what: String, form: Form) {
        self.sites.push(Site {
            file: at.file.clone(),
            line,
            func: at.func.clone().unwrap_or_else(|| "-".to_owned()),
            what,
            form,
        });
    }
}

/// What a bare `code` names: the nearest binding of that name in scope.
#[derive(Clone, Debug)]
enum Origin {
    /// The function's own integer parameter `code`.
    Param,
    /// The `code` field of a struct or variant pattern, with the pattern's path.
    Pattern { path: String, mutable: bool },
    /// A tuple pattern's member bound from a direct call (the head of a method chain).
    Tuple {
        owner: Option<String>,
        callee: String,
        member: usize,
        mutable: bool,
    },
    /// `let code = <expr>`, with the initialiser's form.
    Let { init: Form, mutable: bool },
    /// Bound some other way, in a few words.
    Elsewhere(String),
}

/// The call that starts `expr`: read through `?`, `.await` and parentheses, and down a method
/// chain to its first call, so `v.f()?.g(..)` starts with `f`. (owner, name).
fn head_call(expr: &syn::Expr) -> Option<(Option<String>, String)> {
    match expr {
        syn::Expr::Try(t) => head_call(&t.expr),
        syn::Expr::Await(a) => head_call(&a.base),
        syn::Expr::Paren(p) => head_call(&p.expr),
        syn::Expr::MethodCall(m) => {
            head_call(&m.receiver).or_else(|| Some((None, m.method.to_string())))
        }
        syn::Expr::Call(c) => {
            let syn::Expr::Path(p) = c.func.as_ref() else {
                return None;
            };
            let segments: Vec<String> = p
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect();
            let (name, before) = segments.split_last()?;
            Some((before.last().cloned(), name.clone()))
        }
        _ => None,
    }
}

/// The closures handed to the calls of a method chain after its head (`.unwrap_or_else(|| ..)`).
fn chain_closures(expr: &syn::Expr) -> Vec<&syn::ExprClosure> {
    match expr {
        syn::Expr::Try(t) => chain_closures(&t.expr),
        syn::Expr::Await(a) => chain_closures(&a.base),
        syn::Expr::Paren(p) => chain_closures(&p.expr),
        syn::Expr::MethodCall(m) => {
            let mut found = chain_closures(&m.receiver);
            found.extend(m.args.iter().filter_map(|a| match a {
                syn::Expr::Closure(c) => Some(c),
                _ => None,
            }));
            found
        }
        _ => Vec::new(),
    }
}

/// How a pattern part is reached: from a `let` or a match on `init`, inside a struct
/// pattern's `code` field, at a tuple member, or somewhere else.
#[derive(Clone, Copy)]
enum Reach<'a> {
    Top(Option<&'a syn::Expr>),
    Field(&'a syn::Path),
    Member(Option<&'a syn::Expr>, usize),
    Nested,
}

fn path_text(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

/// The binding of `code` in `pat`, if it binds one, with its origin.
fn binding_in(pat: &syn::Pat, reach: Reach<'_>) -> Option<Origin> {
    match pat {
        syn::Pat::Ident(p) if p.ident == "code" => {
            let mutable = p.mutability.is_some();
            Some(match reach {
                Reach::Top(init) => Origin::Let {
                    init: init.map_or_else(|| opaque("no initialiser".to_owned()), form_of),
                    mutable,
                },
                Reach::Field(path) => Origin::Pattern {
                    path: path_text(path),
                    mutable,
                },
                Reach::Member(Some(init), member) => match head_call(init) {
                    Some((owner, callee)) => Origin::Tuple {
                        owner,
                        callee,
                        member,
                        mutable,
                    },
                    None => Origin::Elsewhere("a tuple member not from a call".to_owned()),
                },
                Reach::Member(None, _) | Reach::Nested => {
                    Origin::Elsewhere("a nested pattern".to_owned())
                }
            })
        }
        syn::Pat::Ident(p) => p
            .subpat
            .as_ref()
            .and_then(|(_, sub)| binding_in(sub, Reach::Nested)),
        syn::Pat::Struct(s) => s.fields.iter().find_map(|field| {
            let is_code = matches!(&field.member, syn::Member::Named(n) if n == "code");
            binding_in(
                &field.pat,
                if is_code {
                    Reach::Field(&s.path)
                } else {
                    Reach::Nested
                },
            )
        }),
        syn::Pat::Tuple(t) => t.elems.iter().enumerate().find_map(|(i, elem)| {
            let next = match reach {
                Reach::Top(init) => Reach::Member(init, i),
                _ => Reach::Nested,
            };
            binding_in(elem, next)
        }),
        // `Some((code, m))` and `Ok((code, m))` read through to the tuple inside.
        syn::Pat::TupleStruct(ts) => {
            let wraps =
                matches!(last_ident(&ts.path).as_str(), "Some" | "Ok") && ts.elems.len() == 1;
            ts.elems
                .iter()
                .find_map(|elem| binding_in(elem, if wraps { reach } else { Reach::Nested }))
        }
        syn::Pat::Reference(r) => binding_in(&r.pat, reach),
        syn::Pat::Paren(p) => binding_in(&p.pat, reach),
        syn::Pat::Type(t) => binding_in(&t.pat, reach),
        syn::Pat::Or(o) => o.cases.iter().find_map(|case| binding_in(case, reach)),
        syn::Pat::Slice(s) => s.elems.iter().find_map(|e| binding_in(e, Reach::Nested)),
        _ => None,
    }
}

/// One function body's bindings of `code`, scope by scope: every bare `code` it reads is
/// recorded with the nearest binding (`found`), and a tuple written in a closure handed to a
/// tuple call's chain is kept for the tuple sites (`closure_tuples`). A nested item is its own
/// function and is not entered.
struct Bindings {
    file: String,
    func: String,
    scopes: Vec<Option<Origin>>,
    found: Vec<((String, usize, usize), Origin)>,
    closure_tuples: Vec<(Option<String>, String, usize, usize, Form)>,
}

impl Bindings {
    fn new(file: &str, sig: &syn::Signature) -> Self {
        let param = sig.inputs.iter().find_map(|input| match input {
            syn::FnArg::Typed(t) => match t.pat.as_ref() {
                syn::Pat::Ident(p) if p.ident == "code" => Some(if is_integer(&t.ty) {
                    Origin::Param
                } else {
                    Origin::Elsewhere("a parameter that is not an integer".to_owned())
                }),
                _ => None,
            },
            syn::FnArg::Receiver(_) => None,
        });
        Self {
            file: file.to_owned(),
            func: sig.ident.to_string(),
            scopes: vec![param],
            found: Vec::new(),
            closure_tuples: Vec::new(),
        }
    }

    fn nearest(&self) -> Origin {
        self.scopes
            .iter()
            .rev()
            .find_map(Clone::clone)
            .unwrap_or_else(|| Origin::Elsewhere("not bound in this function".to_owned()))
    }

    fn record(&mut self, at: proc_macro2::LineColumn) {
        let origin = self.nearest();
        self.found
            .push(((self.file.clone(), at.line, at.column), origin));
    }

    /// Bind `pat` in the innermost scope, if it binds `code`.
    fn bind(&mut self, pat: &syn::Pat, init: Option<&syn::Expr>) {
        if let Some(origin) = binding_in(pat, Reach::Top(init)) {
            if let (
                Origin::Tuple {
                    owner,
                    callee,
                    member,
                    ..
                },
                Some(init),
            ) = (&origin, init)
            {
                for closure in chain_closures(init) {
                    if let syn::Expr::Tuple(t) = closure.body.as_ref()
                        && let Some(value) = t.elems.iter().nth(*member)
                    {
                        for form in forms_of(value) {
                            self.closure_tuples.push((
                                owner.clone(),
                                callee.clone(),
                                *member,
                                line(value.span()),
                                form,
                            ));
                        }
                    }
                }
            }
            if let Some(top) = self.scopes.last_mut() {
                *top = Some(origin);
            }
        }
    }

    /// The `let` parts of an `if` or `while` condition, chains with `&&` included, bound in
    /// the scope the caller pushed; the other parts are read as expressions.
    fn condition(&mut self, cond: &syn::Expr) {
        match cond {
            syn::Expr::Let(l) => {
                self.visit_expr(&l.expr);
                self.bind(&l.pat, Some(l.expr.as_ref()));
            }
            syn::Expr::Binary(b) if matches!(b.op, syn::BinOp::And(_)) => {
                self.condition(&b.left);
                self.condition(&b.right);
            }
            other => self.visit_expr(other),
        }
    }

    fn scoped(&mut self, inside: impl FnOnce(&mut Self)) {
        self.scopes.push(None);
        inside(self);
        self.scopes.pop();
    }

    /// `code` bound in the innermost scope by a shape that proves no origin.
    fn shadow(&mut self, how: &str) {
        if let Some(top) = self.scopes.last_mut() {
            *top = Some(Origin::Elsewhere(how.to_owned()));
        }
    }
}

/// `code` named among a macro's tokens (`json!({ "code": code })`), nested groups included.
fn code_idents(tokens: TokenStream, out: &mut Vec<proc_macro2::LineColumn>) {
    for tree in tokens {
        match tree {
            TokenTree::Group(group) => code_idents(group.stream(), out),
            TokenTree::Ident(ident) if ident == "code" => out.push(ident.span().start()),
            _ => {}
        }
    }
}

impl<'ast> syn::visit::Visit<'ast> for Bindings {
    fn visit_item(&mut self, _item: &'ast syn::Item) {}

    fn visit_block(&mut self, block: &'ast syn::Block) {
        self.scoped(|walk| {
            for stmt in &block.stmts {
                walk.visit_stmt(stmt);
            }
        });
    }

    fn visit_local(&mut self, local: &'ast syn::Local) {
        if let Some(init) = &local.init {
            self.visit_expr(&init.expr);
            if let Some((_, diverge)) = &init.diverge {
                self.visit_expr(diverge);
            }
        }
        self.bind(&local.pat, local.init.as_ref().map(|i| i.expr.as_ref()));
    }

    fn visit_expr_match(&mut self, m: &'ast syn::ExprMatch) {
        self.visit_expr(&m.expr);
        for arm in &m.arms {
            self.scoped(|walk| {
                walk.bind(&arm.pat, Some(m.expr.as_ref()));
                if let Some((_, guard)) = &arm.guard {
                    walk.visit_expr(guard);
                }
                walk.visit_expr(&arm.body);
            });
        }
    }

    fn visit_expr_if(&mut self, branch: &'ast syn::ExprIf) {
        self.scoped(|walk| {
            walk.condition(&branch.cond);
            walk.visit_block(&branch.then_branch);
        });
        if let Some((_, other)) = &branch.else_branch {
            self.visit_expr(other);
        }
    }

    fn visit_expr_while(&mut self, w: &'ast syn::ExprWhile) {
        self.scoped(|walk| {
            walk.condition(&w.cond);
            walk.visit_block(&w.body);
        });
    }

    fn visit_expr_for_loop(&mut self, f: &'ast syn::ExprForLoop) {
        self.visit_expr(&f.expr);
        self.scoped(|walk| {
            if binding_in(&f.pat, Reach::Nested).is_some() {
                walk.shadow("a for pattern");
            }
            walk.visit_block(&f.body);
        });
    }

    fn visit_expr_closure(&mut self, c: &'ast syn::ExprClosure) {
        self.scoped(|walk| {
            if c.inputs
                .iter()
                .any(|p| binding_in(p, Reach::Nested).is_some())
            {
                walk.shadow("a closure parameter");
            }
            walk.visit_expr(&c.body);
        });
    }

    fn visit_expr_path(&mut self, p: &'ast syn::ExprPath) {
        if p.qself.is_none() && p.path.is_ident("code") {
            self.record(p.path.segments[0].ident.span().start());
        }
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        let mut at = Vec::new();
        code_idents(mac.tokens.clone(), &mut at);
        for place in at {
            self.record(place);
        }
    }
}

impl Sink for Inventory {
    fn item(&mut self, at: &Place, item: &syn::Item) {
        let file = at.file.as_str();
        match item {
            syn::Item::Struct(s) => self.fields(file, &s.ident.to_string(), &s.fields),
            syn::Item::Enum(e) => {
                for variant in &e.variants {
                    self.fields(
                        file,
                        &format!("{}::{}", e.ident, variant.ident),
                        &variant.fields,
                    );
                }
            }
            syn::Item::Fn(f) => self.function(file, "-", &f.sig, Some(&f.block)),
            syn::Item::Const(c) => self.constant(&c.ident, &c.expr),
            syn::Item::Impl(imp) => {
                let owner = match imp.self_ty.as_ref() {
                    syn::Type::Path(p) => last_ident(&p.path),
                    _ => "-".to_owned(),
                };
                for member in &imp.items {
                    match member {
                        syn::ImplItem::Fn(f) if !test_only(&f.attrs) => {
                            self.function(file, &owner, &f.sig, Some(&f.block));
                        }
                        syn::ImplItem::Const(c) if !test_only(&c.attrs) => {
                            self.constant(&c.ident, &c.expr);
                        }
                        _ => {}
                    }
                }
            }
            syn::Item::Trait(t) => {
                for member in &t.items {
                    if let syn::TraitItem::Fn(f) = member
                        && !test_only(&f.attrs)
                    {
                        self.function(file, &t.ident.to_string(), &f.sig, f.default.as_ref());
                    }
                }
            }
            _ => {}
        }
    }

    fn stmt(&mut self, at: &Place, stmt: &syn::Stmt) {
        if let syn::Stmt::Macro(mac) = stmt {
            let mut keys = Vec::new();
            keys_in(mac.mac.tokens.clone(), &mut keys);
            for (line, form) in keys {
                self.site(at, line, "key".to_owned(), form);
            }
        }
    }

    fn expr(&mut self, at: &Place, expr: &syn::Expr) {
        match expr {
            syn::Expr::Call(call) => {
                let syn::Expr::Path(p) = call.func.as_ref() else {
                    return;
                };
                let segments: Vec<String> = p
                    .path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect();
                let Some((name, before)) = segments.split_last() else {
                    return;
                };
                self.calls.push(Call {
                    file: at.file.clone(),
                    line: line(call.span()),
                    func: at.func.clone().unwrap_or_else(|| "-".to_owned()),
                    owner: before.last().cloned(),
                    name: name.clone(),
                    method: false,
                    args: call.args.iter().map(forms_of).collect(),
                });
            }
            syn::Expr::MethodCall(m) => self.calls.push(Call {
                file: at.file.clone(),
                line: line(m.method.span()),
                func: at.func.clone().unwrap_or_else(|| "-".to_owned()),
                owner: None,
                name: m.method.to_string(),
                method: true,
                args: m.args.iter().map(forms_of).collect(),
            }),
            syn::Expr::Struct(lit) => {
                for field in &lit.fields {
                    if matches!(&field.member, syn::Member::Named(n) if n == "code") {
                        for form in forms_of(&field.expr) {
                            let what = format!("literal {}", last_ident(&lit.path));
                            self.site(at, line(field.span()), what, form);
                        }
                    }
                }
            }
            // A tuple written in a function that returns one with an integer member: its
            // member at that place is a site (whether the function is SOURCE is its row's).
            syn::Expr::Tuple(t) => {
                let key = (at.file.clone(), at.func.clone().unwrap_or_default());
                if let Some(&member) = self.tuple_fns.get(&key)
                    && let Some(value) = t.elems.iter().nth(member)
                {
                    for form in forms_of(value) {
                        let what = format!("tuple member {member}");
                        self.site(at, line(value.span()), what, form);
                    }
                }
            }
            syn::Expr::Assign(assign) => {
                let to_code = match assign.left.as_ref() {
                    syn::Expr::Field(f) => {
                        matches!(&f.member, syn::Member::Named(n) if n == "code")
                    }
                    syn::Expr::Unary(u) => {
                        matches!(u.op, syn::UnOp::Deref(_))
                            && matches!(u.expr.as_ref(), syn::Expr::Path(p) if p.path.is_ident("code"))
                    }
                    _ => false,
                };
                if to_code {
                    for form in forms_of(&assign.right) {
                        self.site(at, line(assign.span()), "assign".to_owned(), form);
                    }
                }
            }
            syn::Expr::Macro(mac) => {
                let mut keys = Vec::new();
                keys_in(mac.mac.tokens.clone(), &mut keys);
                for (line, form) in keys {
                    self.site(at, line, "key".to_owned(), form);
                }
            }
            syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(text),
                ..
            }) => {
                for form in text_keys(&text.value()) {
                    self.site(at, line(text.span()), "key in text".to_owned(), form);
                }
            }
            syn::Expr::Match(m)
                if at.file == "src/error_origin.rs"
                    && at.func.as_deref() == Some("to_rpc_code") =>
            {
                for arm in &m.arms {
                    for form in forms_of(&arm.body) {
                        self.site(at, line(arm.body.span()), "map arm".to_owned(), form);
                    }
                }
            }
            _ => {}
        }
    }
}

/// Whether `call` can reach the function `def` (a `code` parameter), and the argument index it fills.
fn reaches(inv: &Inventory, call: &Call, def: &Definition) -> Option<usize> {
    let DefKind::Param { index, receiver } = def.kind else {
        return None;
    };
    // Only a parameter named exactly `code` forwards; the other listed names are definitions only.
    if call.name != def.name || def.member != "code" {
        return None;
    }
    if call.method {
        return receiver.then_some(index);
    }
    let owner_fits = match call.owner.as_deref() {
        Some("Self") => def.file == call.file && def.owner != "-",
        Some(o) if o.starts_with(|c: char| c.is_ascii_uppercase()) => def.owner == o,
        // A bare or module-path call names a free function. One of that name in
        // the caller's own file without a `code` parameter is the one it calls.
        _ => {
            def.owner == "-"
                && (def.file == call.file
                    || !inv
                        .functions
                        .contains(&(call.file.clone(), call.name.clone())))
        }
    };
    // `Type::method(&value, ..)` writes the receiver as the first argument.
    owner_fits.then_some(if receiver { index + 1 } else { index })
}

/// A definition's key in the reviewed rows and the report.
fn def_key(def: &Definition) -> String {
    let kind = match def.kind {
        DefKind::Field => "field".to_owned(),
        DefKind::Param { index, .. } => format!("param {index} {}", def.member),
        DefKind::Tuple { member } => format!("tuple {member}"),
    };
    format!("{}\t{}\t{}\t{kind}", def.file, def.owner, def.name)
}

/// A constant's number, following another constant's name a few times; `None` when two definitions disagree.
fn value_of(inv: &Inventory, name: &str, hops: usize) -> Option<i64> {
    let values = inv.constants.get(name)?;
    let mut found = None;
    for value in values {
        let number = match value {
            ConstValue::Number(n) => Some(*n),
            ConstValue::Alias(other) if hops > 0 => value_of(inv, other, hops - 1),
            _ => None,
        }?;
        if found.is_some_and(|f| f != number) {
            return None;
        }
        found = Some(number);
    }
    found
}

/// A site's code as judged after the walk, with the bindings and the class rows known.
enum Judged {
    /// A number the site sends: its text, and its value when it could be read.
    Number(String, Option<i64>),
    /// A `to_rpc_code` call.
    Mapped,
    /// The enclosing function's own `code` parameter, inside a function that has one.
    Forwarded,
    /// A bare `code` whose origin the function proves (COPY.1): where it comes from.
    Copied(String),
    /// Anything else: needs a reviewed row. `copy_of` says whether a COPY-OF row may cover it.
    Other { rest: Rest, copy_of: bool },
}

fn number(inv: &Inventory, form: &Form) -> Option<Judged> {
    match form {
        Form::Literal(n) => Some(Judged::Number(format!("literal {n}"), Some(*n))),
        Form::Constant(name) => {
            let value = value_of(inv, name, 4);
            let text = value.map_or_else(
                || format!("constant {name} (value not read)"),
                |n| format!("constant {name} = {n}"),
            );
            Some(Judged::Number(text, value))
        }
        _ => None,
    }
}

/// Whether the struct or variant named by `path` has a `code` field none of whose
/// definitions is classed NOT WIRE.
fn copy_eligible(inv: &Inventory, classes: &BTreeMap<String, String>, path: &str) -> bool {
    let fields = code_fields(inv, path);
    !fields.is_empty()
        && fields
            .iter()
            .all(|d| classes.get(&def_key(d)).map(String::as_str) != Some("NOT WIRE"))
}

fn judge(inv: &Inventory, classes: &BTreeMap<String, String>, site: &Site) -> Judged {
    let other = |desc: &str| Judged::Other {
        rest: Rest {
            desc: desc.to_owned(),
            inner: Vec::new(),
            field_read: false,
        },
        copy_of: false,
    };
    match &site.form {
        Form::Literal(_) | Form::Constant(_) => {
            number(inv, &site.form).unwrap_or_else(|| other("a number"))
        }
        Form::Mapped => Judged::Mapped,
        Form::Other(rest) => Judged::Other {
            rest: rest.clone(),
            copy_of: rest.field_read,
        },
        Form::Bare { line, column } => {
            let Some(origin) = inv.origins.get(&(site.file.clone(), *line, *column)) else {
                return other("code, not inside a function body");
            };
            match origin {
                Origin::Param
                    if inv
                        .forwarders
                        .contains(&(site.file.clone(), site.func.clone())) =>
                {
                    Judged::Forwarded
                }
                Origin::Param => other("code, the parameter of another function"),
                Origin::Pattern { mutable: true, .. } => other("code, bound mut by a pattern"),
                Origin::Pattern { path, .. } if copy_eligible(inv, classes, path) => {
                    Judged::Copied(format!("pattern {path}"))
                }
                Origin::Pattern { path, .. } => other(&format!(
                    "code, from a pattern of {path}, not an eligible type"
                )),
                Origin::Tuple { mutable: true, .. } => other("code, bound mut from a tuple"),
                Origin::Tuple {
                    owner,
                    callee,
                    member,
                    ..
                } => {
                    let source = inv.definitions.iter().any(|d| {
                        d.kind == DefKind::Tuple { member: *member }
                            && d.name == *callee
                            && owner.as_ref().is_none_or(|o| {
                                !o.starts_with(|c: char| c.is_ascii_uppercase()) || *o == d.owner
                            })
                            && classes.get(&def_key(d)).map(String::as_str) == Some("SOURCE")
                    });
                    if source {
                        Judged::Copied(format!("tuple from {callee}"))
                    } else {
                        other(&format!(
                            "code, from a tuple of {callee}, not classed SOURCE"
                        ))
                    }
                }
                // The site is the `let`'s own expression, read as OTHER (SUB.1 searches it);
                // a COPY-OF row may cover it only when the binding is immutable and it is a field read.
                Origin::Let { init, mutable } => {
                    let rest = match init {
                        Form::Other(rest) => rest.clone(),
                        allowed => Rest {
                            desc: "a let of a number".to_owned(),
                            inner: match number(inv, allowed) {
                                Some(Judged::Number(_, Some(n))) => vec![Inner::Literal(n)],
                                _ => Vec::new(),
                            },
                            field_read: false,
                        },
                    };
                    let copy_of = !mutable && rest.field_read;
                    let desc = format!(
                        "let {}code = {}",
                        if *mutable { "mut " } else { "" },
                        rest.desc
                    );
                    Judged::Other {
                        rest: Rest { desc, ..rest },
                        copy_of,
                    }
                }
                Origin::Elsewhere(how) => other(&format!("code, {how}")),
            }
        }
    }
}

fn judged_text(judged: &Judged) -> String {
    match judged {
        Judged::Number(text, _) => text.clone(),
        Judged::Mapped => "to_rpc_code".to_owned(),
        Judged::Forwarded => "forwarded code".to_owned(),
        Judged::Copied(from) => format!("copied, {from}"),
        Judged::Other { rest, .. } => format!("OTHER {}", rest.desc),
    }
}

/// Every site, the call sites matched to their definition; the bare name `code` outside a
/// function with that parameter is OTHER.
fn all_sites(inv: &Inventory) -> Vec<(Option<String>, Site)> {
    let mut sites: Vec<(Option<String>, Site)> = inv
        .sites
        .iter()
        .map(|s| (owning_def(inv, s), s.clone()))
        .collect();
    for call in &inv.calls {
        for def in &inv.definitions {
            let Some(at) = reaches(inv, call, def) else {
                continue;
            };
            let Some(forms) = call.args.get(at) else {
                continue;
            };
            // A method call is matched by its name alone, so the report says so.
            let how = if call.method {
                "method (by name)"
            } else {
                "call"
            };
            for form in forms {
                sites.push((
                    Some(def_key(def)),
                    Site {
                        file: call.file.clone(),
                        line: call.line,
                        func: call.func.clone(),
                        what: format!("{how} {}::{}", def.owner, def.name),
                        form: form.clone(),
                    },
                ));
            }
        }
    }
    sites.sort_by(|a, b| a.1.cmp(&b.1));
    sites
}

/// The definition a non-call site belongs to: the tuple function for a tuple member, the
/// struct or variant's `code` field for a literal (the first of that name).
fn owning_def(inv: &Inventory, site: &Site) -> Option<String> {
    if site.what.starts_with("tuple member") {
        return inv
            .definitions
            .iter()
            .find(|d| {
                matches!(d.kind, DefKind::Tuple { .. })
                    && d.file == site.file
                    && d.name == site.func
            })
            .map(def_key);
    }
    let ty = site.what.strip_prefix("literal ")?;
    code_fields(inv, ty).first().map(|d| def_key(d))
}

/// The `code` field definitions of a struct or variant whose last name is `ty`.
fn code_fields<'a>(inv: &'a Inventory, ty: &str) -> Vec<&'a Definition> {
    let tail = ty.rsplit("::").next().unwrap_or(ty);
    inv.definitions
        .iter()
        .filter(|d| {
            d.kind == DefKind::Field
                && d.name == "code"
                && d.owner.rsplit("::").next() == Some(tail)
        })
        .collect()
}

/// A reviewed site row: its kind (`numbers`, `forward`, `REPLAY`, `COPY-OF`) and its detail
/// (the numbers, where a replayed code was stored, or the type a copy is read from).
struct SiteRow {
    kind: String,
    detail: String,
}

/// The reviewed rows: definition classes by `def_key`, site rows by (file, function, what),
/// and every row that is neither shape.
fn reviewed(
    text: &str,
) -> (
    BTreeMap<String, String>,
    BTreeMap<String, SiteRow>,
    Vec<String>,
) {
    let mut definitions = BTreeMap::new();
    let mut sites = BTreeMap::new();
    let mut malformed = Vec::new();
    for row in text
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let cols: Vec<&str> = row.split('\t').collect();
        match cols.as_slice() {
            ["definition", file, owner, name, kind, class, _reason] => {
                definitions.insert(
                    format!("{file}\t{owner}\t{name}\t{kind}"),
                    (*class).to_owned(),
                );
            }
            ["site", file, func, what, kind, detail, _reason] => {
                sites.insert(
                    format!("{file}\t{func}\t{what}"),
                    SiteRow {
                        kind: (*kind).to_owned(),
                        detail: (*detail).to_owned(),
                    },
                );
            }
            _ => malformed.push(format!("malformed row: {row}")),
        }
    }
    (definitions, sites, malformed)
}

/// The classes a definition row may carry: a tuple function is SOURCE or NOT WIRE, a field or
/// parameter SENDS, FORWARDS or NOT WIRE.
fn class_fits(def: &Definition, class: &str) -> bool {
    match def.kind {
        DefKind::Tuple { .. } => matches!(class, "SOURCE" | "NOT WIRE"),
        DefKind::Field | DefKind::Param { .. } => {
            matches!(class, "SENDS" | "FORWARDS" | "NOT WIRE")
        }
    }
}

/// Why a number fails against the table, if it does; `None` when no table is given (the
/// table is a later step) or the number is in it.
fn number_fails(number: Option<i64>, text: &str, table: Option<&BTreeSet<i64>>) -> Option<String> {
    let table = table?;
    match number {
        Some(n) if table.contains(&n) => None,
        Some(n) => Some(format!("{text}: {n} is no table entry")),
        None => Some(format!("{text}: its value is not read")),
    }
}

/// What is wrong with an OTHER site under `row` (none when the row covers it), with SUB.1: every
/// number written inside the expression is checked against the table whatever the row says.
fn other_fails(
    inv: &Inventory,
    classes: &BTreeMap<String, String>,
    rest: &Rest,
    copy_of: bool,
    row: Option<&SiteRow>,
    table: Option<&BTreeSet<i64>>,
) -> Vec<String> {
    let mut wrong: Vec<String> = rest
        .inner
        .iter()
        .filter_map(|inner| match inner {
            Inner::Literal(n) => number_fails(Some(*n), &format!("inside {}", rest.desc), table),
            Inner::Constant(name) => number_fails(
                value_of(inv, name, 4),
                &format!("{name} inside {}", rest.desc),
                table,
            ),
        })
        .collect();
    let Some(row) = row else {
        return wrong;
    };
    match row.kind.as_str() {
        "forward" => {}
        "REPLAY" if row.detail.trim().is_empty() || row.detail == "-" => {
            wrong.push("a REPLAY row must name where the stored code was written".to_owned());
        }
        "REPLAY" => {}
        "COPY-OF" if !copy_of => wrong.push(format!(
            "a COPY-OF row covers only an immutable read of a field named code, not {}",
            rest.desc
        )),
        "COPY-OF" => {
            // Eligible: a `code` field classed SENDS, or the backend's own error of the pass-through.
            let fields = code_fields(inv, &row.detail);
            let eligible = fields.iter().any(|d| {
                let class = classes.get(&def_key(d)).map(String::as_str);
                class == Some("SENDS")
                    || (d.owner.ends_with("BackendJsonRpc") && class != Some("NOT WIRE"))
            });
            if !eligible {
                wrong.push(format!(
                    "a COPY-OF row names {}, which has no code field classed SENDS",
                    row.detail
                ));
            }
        }
        "numbers" => {
            let numbers: Vec<&str> = row
                .detail
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if numbers.is_empty() {
                wrong.push("a numbers row records no number".to_owned());
            }
            for text in numbers {
                let value = text.parse::<i64>().ok().or_else(|| value_of(inv, text, 4));
                wrong.extend(number_fails(value, &format!("row number {text}"), table));
            }
        }
        other => wrong.push(format!("a site row of no class: {other}")),
    }
    wrong
}

/// What one reading of the inventory against the reviewed rows found.
struct Report {
    /// The whole inventory, one line per definition and site.
    text: String,
    /// Definitions with no class row.
    unclassed: usize,
    /// OTHER sites with no reviewed row: the fail-fast's count.
    needs_row: usize,
    /// Rows that are wrong, and numbers that fail against the table when one is given.
    wrong: Vec<String>,
}

/// Read the inventory against `rows`, and against `table` (the numbers the table holds) when
/// one is given; the production row gives none until the table exists.
fn report(inv: &Inventory, rows: &str, table: Option<&BTreeSet<i64>>) -> Report {
    let (classes, site_rows, mut wrong) = reviewed(rows);
    let mut out = String::new();
    let mut unclassed = 0;
    let _ = writeln!(out, "== definitions ({})", inv.definitions.len());
    for def in &inv.definitions {
        let key = def_key(def);
        let class = classes.get(&key).map_or("NO ROW", String::as_str);
        if class == "NO ROW" {
            unclassed += 1;
        } else if !class_fits(def, class) {
            wrong.push(format!("class {class} does not fit: {key}"));
        }
        let _ = writeln!(out, "definition\t{key}\t{class}\t:{}", def.line);
    }
    let sites = all_sites(inv);
    let mut needs_row = 0;
    let mut per_def: BTreeMap<String, usize> = BTreeMap::new();
    let _ = writeln!(out, "== sites ({})", sites.len());
    for (def, site) in &sites {
        // A site of a definition classed NOT WIRE is not a wire site.
        if def
            .as_ref()
            .is_some_and(|k| classes.get(k).is_some_and(|c| c == "NOT WIRE"))
        {
            continue;
        }
        let key = format!("{}\t{}\t{}", site.file, site.func, site.what);
        let judged = judge(inv, &classes, site);
        let mut mark = String::new();
        match &judged {
            Judged::Number(text, value) => {
                if let Some(why) = number_fails(*value, text, table) {
                    wrong.push(format!("{key}: {why}"));
                }
            }
            Judged::Other { rest, copy_of } => {
                let row = site_rows.get(&key);
                if row.is_none() {
                    needs_row += 1;
                    *per_def
                        .entry(def.clone().unwrap_or_else(|| site.what.clone()))
                        .or_default() += 1;
                    mark = if *copy_of {
                        "NEEDS ROW (COPY-OF fits)"
                    } else {
                        "NEEDS ROW"
                    }
                    .to_owned();
                }
                for why in other_fails(inv, &classes, rest, *copy_of, row, table) {
                    wrong.push(format!("{key}: {why}"));
                }
            }
            Judged::Mapped | Judged::Forwarded | Judged::Copied(_) => {}
        }
        let _ = writeln!(
            out,
            "site\t{key}\t{}\t:{}\t{mark}",
            judged_text(&judged),
            site.line
        );
    }
    let _ = writeln!(out, "== OTHER sites with no row, by definition or kind");
    for (key, n) in &per_def {
        let _ = writeln!(out, "{n}\t{key}");
    }
    let _ = writeln!(out, "== wrong ({})", wrong.len());
    for line in &wrong {
        let _ = writeln!(out, "{line}");
    }
    Report {
        text: out,
        unclassed,
        needs_row,
        wrong,
    }
}

fn scan(root: &Path, roots: &[&str]) -> Inventory {
    let mut inv = Inventory::default();
    walk(root, roots, &mut inv).expect("the walk reads every module");
    inv
}

/// Every definition is classed, every OTHER site has a reviewed row, and no row is wrong. Red
/// by design until the rows are written: the failure message is the whole inventory.
#[test]
#[ignore = "red until every definition is classed and every wire site has a reviewed row; the last row-writing change removes this ignore"]
fn every_wire_error_code_site_is_inventoried() {
    let inv = scan(crate_root(), &ROOTS);
    let found = report(&inv, REVIEWED, None);
    assert!(
        found.unclassed == 0 && found.needs_row == 0 && found.wrong.is_empty(),
        "wire error inventory: {} definitions with no class row, {} OTHER sites with no reviewed row, {} wrong\n{}",
        found.unclassed,
        found.needs_row,
        found.wrong.len(),
        found.text
    );
}

/// The inventory of `source` as a one-file crate.
fn inventory_of(source: &str) -> Inventory {
    let root = super::backend_json_rpc_builders::one_file_crate(source);
    scan(root.path(), &["src/lib.rs"])
}

/// Each site of `source` as (what, judged form) under `rows`.
fn judged(source: &str, rows: &str) -> Vec<(String, String)> {
    let inv = inventory_of(source);
    let (classes, _, _) = reviewed(rows);
    all_sites(&inv)
        .into_iter()
        .map(|(_, s)| {
            let text = judged_text(&judge(&inv, &classes, &s));
            (s.what, text)
        })
        .collect()
}

fn has(seen: &[(String, String)], what: &str, form: &str) -> bool {
    seen.iter().any(|(w, f)| w == what && f == form)
}

/// Each finder sees its shape and each allowed form reads as itself; anything else is OTHER,
/// and a test module is not production source.
#[test]
fn the_finders_read_each_form() {
    let source = r#"
        const BASE: i32 = -32000;
        const ALIAS: i32 = BASE;
        struct Refusal { code: i32, note: String }
        enum Wire { Rpc { code: Option<i64> } }
        fn build(code: i32, message: &str) -> Refusal { Refusal { code, note: message.into() } }
        struct Reply;
        impl Reply { fn error(id: u8, code: i32) -> Self { let _ = (id, code); Reply } }
        fn callers(e: &Refusal, err: &Error) {
            build(-32001, "a");
            build(ALIAS, "b");
            build(err.to_rpc_code(), "c");
            build(e.code, "d");
            Reply::error(1, 7);
            let _ = json!({ "error": { "code": -32002, "message": "x" } });
            let _ = "{\"code\": -32003}";
            let mut r = Refusal { code: 5, note: String::new() };
            r.code = -32004;
        }
        fn stray(x: i32) { build(code, "e"); let _ = x; }
        #[cfg(test)]
        mod tests { fn t() { super::build(1, "t"); } }
    "#;
    let inv = inventory_of(source);
    let definitions: Vec<String> = inv.definitions.iter().map(def_key).collect();
    assert_eq!(
        definitions,
        [
            "src/lib.rs\tRefusal\tcode\tfield",
            "src/lib.rs\tWire::Rpc\tcode\tfield",
            "src/lib.rs\t-\tbuild\tparam 0 code",
            "src/lib.rs\tReply\terror\tparam 1 code",
        ]
    );
    let seen = judged(source, "");
    let expected = [
        ("literal Refusal", "forwarded code"),
        ("call -::build", "literal -32001"),
        ("call -::build", "constant ALIAS = -32000"),
        ("call -::build", "to_rpc_code"),
        ("call -::build", "OTHER e.code"),
        ("call Reply::error", "literal 7"),
        ("key", "literal -32002"),
        ("key in text", "literal -32003"),
        ("literal Refusal", "literal 5"),
        ("assign", "literal -32004"),
        ("call -::build", "OTHER code, not bound in this function"),
    ];
    for (what, form) in expected {
        assert!(
            has(&seen, what, form),
            "no {what} read as {form}: {seen:#?}"
        );
    }
    assert_eq!(
        seen.len(),
        expected.len(),
        "one site each, none from the test module: {seen:#?}"
    );
}

/// A class row and a site row clear what they name; a function classed NOT WIRE takes its
/// callers out of the sites.
#[test]
fn reviewed_rows_clear_what_they_name() {
    let inv = inventory_of("fn note(code: i32) { let _ = code; } fn f(e: &E) { note(e.code); }");
    let counts = |rows: &str| {
        let found = report(&inv, rows, None);
        (found.unclassed, found.needs_row, found.wrong.len())
    };
    assert_eq!(counts(""), (1, 1, 0));
    assert_eq!(
        counts("definition\tsrc/lib.rs\t-\tnote\tparam 0 code\tNOT WIRE\ta metric\n"),
        (0, 0, 0)
    );
    assert_eq!(
        counts(
            "definition\tsrc/lib.rs\t-\tnote\tparam 0 code\tSENDS\tsent\n\
             site\tsrc/lib.rs\tf\tcall -::note\tforward\t-\ta peer's code\n"
        ),
        (0, 0, 0)
    );
    // A parameter cannot be SOURCE, and a site row needs a kind the check knows.
    assert_eq!(
        counts(
            "definition\tsrc/lib.rs\t-\tnote\tparam 0 code\tSOURCE\tx\n\
             site\tsrc/lib.rs\tf\tcall -::note\tmaybe\t-\tx\n"
        ),
        (0, 0, 2)
    );
}

/// W-a: an integer field or parameter whose name holds `code`, or is `errno`, is a definition,
/// an `Option` of an integer included; another name or another type is not.
#[test]
fn names_holding_code_are_definitions() {
    let inv = inventory_of(
        "struct Held { retry_code: i32, kept_code: Option<i32>, code_len: usize, errno: i32, label: String, code_text: String }
         fn quit(exit_code: i32, count: u8) {}",
    );
    let keys: Vec<String> = inv.definitions.iter().map(def_key).collect();
    assert_eq!(
        keys,
        [
            "src/lib.rs\tHeld\tretry_code\tfield",
            "src/lib.rs\tHeld\tkept_code\tfield",
            "src/lib.rs\tHeld\tcode_len\tfield",
            "src/lib.rs\tHeld\terrno\tfield",
            "src/lib.rs\t-\tquit\tparam 0 exit_code",
        ]
    );
}

/// T-a: a function whose return type holds a tuple with an integer member is a definition,
/// signed or not, through `Option`, `Result` and a reference; a tuple with no integer, or one
/// inside a `Vec`, is not.
#[test]
fn integer_tuple_returns_are_definitions() {
    let inv = inventory_of(
        "fn a() -> Option<(i32, String)> { None }
         fn b() -> (u16, String) { (0, String::new()) }
         fn c() -> Result<(String, i64), E> { Err(E) }
         fn d() -> (String, bool) { (String::new(), true) }
         fn e() -> Vec<(String, usize)> { Vec::new() }
         fn f() -> &'static (u8, u8) { &(1, 2) }",
    );
    let keys: Vec<String> = inv.definitions.iter().map(def_key).collect();
    assert_eq!(
        keys,
        [
            "src/lib.rs\t-\ta\ttuple 0",
            "src/lib.rs\t-\tb\ttuple 0",
            "src/lib.rs\t-\tc\ttuple 1",
            "src/lib.rs\t-\tf\ttuple 0",
        ]
    );
    let unclassed = report(&inv, "", None).unclassed;
    assert_eq!(unclassed, 4, "a tuple function with no row fails");
}

/// T-b: a SOURCE function's body tuples give their member's numbers as sites; a computed
/// member is OTHER and needs a row.
#[test]
fn a_source_body_gives_its_numbers() {
    let source = "const DENY: i32 = -32600;
        fn refusal(hard: bool) -> Option<(i32, String)> {
            if hard { Some((-32002, String::new())) } else { Some((DENY, String::new())) }
        }
        fn shifted(base: i32) -> (i32, String) { (base + 1, String::new()) }";
    let rows = "definition\tsrc/lib.rs\t-\trefusal\ttuple 0\tSOURCE\tr\n\
                definition\tsrc/lib.rs\t-\tshifted\ttuple 0\tSOURCE\tr\n";
    let seen = judged(source, rows);
    assert!(has(&seen, "tuple member 0", "literal -32002"), "{seen:#?}");
    assert!(
        has(&seen, "tuple member 0", "constant DENY = -32600"),
        "{seen:#?}"
    );
    assert!(
        has(&seen, "tuple member 0", "OTHER an expression"),
        "{seen:#?}"
    );
    let found = report(&inventory_of(source), rows, None);
    assert_eq!(found.needs_row, 1, "{}", found.text);
}

/// T-c and the callers' shapes: a code bound from a SOURCE function's tuple is a copy, by a
/// `let` with `?`, an `if let`, and a chain whose closure tuple is read as a site; bound `mut`,
/// or from a function classed NOT WIRE, it is OTHER.
#[test]
fn a_code_from_a_source_tuple_is_a_copy() {
    let source = "fn refusal() -> Option<(i32, String)> { Some((-32002, String::new())) }
        struct Denied { code: i32 }
        fn plain() -> Option<Denied> { let (code, _m) = refusal()?; Some(Denied { code }) }
        fn guarded() { if let Some((code, _m)) = refusal() { let _ = Denied { code }; } }
        fn fallback() { let (code, _m) = refusal().unwrap_or_else(|| (-32600, String::new())); let _ = Denied { code }; }
        fn reassigned() { let (mut code, _m) = refusal().unwrap_or_default(); code = -32016; let _ = Denied { code }; }";
    let field = "definition\tsrc/lib.rs\tDenied\tcode\tfield\tSENDS\tr\n";
    let source_row = format!("{field}definition\tsrc/lib.rs\t-\trefusal\ttuple 0\tSOURCE\tr\n");
    let seen = judged(source, &source_row);
    let copies = seen
        .iter()
        .filter(|(w, f)| w == "literal Denied" && f == "copied, tuple from refusal")
        .count();
    assert_eq!(copies, 3, "plain, guarded and fallback: {seen:#?}");
    assert!(
        has(
            &seen,
            "literal Denied",
            "OTHER code, bound mut from a tuple"
        ),
        "{seen:#?}"
    );
    assert!(
        has(
            &seen,
            "tuple from -::refusal member 0 (closure)",
            "literal -32600"
        ),
        "{seen:#?}"
    );
    let not_wire = format!("{field}definition\tsrc/lib.rs\t-\trefusal\ttuple 0\tNOT WIRE\tr\n");
    let seen = judged(source, &not_wire);
    assert!(
        has(
            &seen,
            "literal Denied",
            "OTHER code, from a tuple of refusal, not classed SOURCE"
        ),
        "{seen:#?}"
    );
}

/// The rows that class `Wire::Rpc`'s `code` as SENDS, for the copy fixtures.
const WIRE_SENDS: &str = "definition\tsrc/lib.rs\tWire::Rpc\tcode\tfield\tSENDS\tr\n";

/// C-a, the deciding pair: the same variant built twice, once from a helper's result (OTHER,
/// needs a row) and once from a code its own pattern bound (a copy, no row).
#[test]
fn a_rebuild_from_a_pattern_needs_no_row_a_helper_does() {
    let source = "enum Wire { Rpc { code: i32, text: String } }
        fn pick() -> i32 { 3 }
        fn picked() -> Wire { Wire::Rpc { code: pick(), text: String::new() } }
        fn rebuilt(w: Wire) -> Wire { match w { Wire::Rpc { code, .. } => Wire::Rpc { code, text: String::new() } } }";
    let seen = judged(source, WIRE_SENDS);
    assert!(has(&seen, "literal Rpc", "OTHER pick(..)"), "{seen:#?}");
    assert!(
        has(&seen, "literal Rpc", "copied, pattern Wire::Rpc"),
        "{seen:#?}"
    );
    assert_eq!(report(&inventory_of(source), WIRE_SENDS, None).needs_row, 1);
}

/// C-b: a code bound by a `let` of a call, by a pattern of a type classed NOT WIRE, by a `mut`
/// pattern, or shadowed by an inner `let` under a copying pattern, is OTHER.
#[test]
fn a_copy_needs_an_immutable_binding_of_an_eligible_type() {
    let source = "enum Wire { Rpc { code: i32 } }
        struct Status { code: i32 }
        fn pick() -> i32 { 3 }
        fn from_let() -> Wire { let code = pick(); Wire::Rpc { code } }
        fn from_status(s: Status) -> Wire { let Status { code } = s; Wire::Rpc { code } }
        fn from_mut(w: Wire) -> Wire { match w { Wire::Rpc { mut code } => { code = -32016; Wire::Rpc { code } } } }
        fn shadowed(w: Wire) -> Wire { match w { Wire::Rpc { code } => { let code = pick(); Wire::Rpc { code } } } }";
    let rows = format!("{WIRE_SENDS}definition\tsrc/lib.rs\tStatus\tcode\tfield\tNOT WIRE\tr\n");
    let seen = judged(source, &rows);
    let lets = seen
        .iter()
        .filter(|(_, f)| f == "OTHER let code = pick(..)")
        .count();
    assert_eq!(lets, 2, "from_let and shadowed: {seen:#?}");
    assert!(
        has(
            &seen,
            "literal Rpc",
            "OTHER code, from a pattern of Status, not an eligible type"
        ),
        "{seen:#?}"
    );
    assert!(
        has(&seen, "literal Rpc", "OTHER code, bound mut by a pattern"),
        "{seen:#?}"
    );
}

/// The wrong-row count for `source` under `rows`, with the numbers checked against `table`.
fn wrong_count(source: &str, rows: &str, table: Option<&BTreeSet<i64>>) -> usize {
    report(&inventory_of(source), rows, table).wrong.len()
}

/// C-c: a field read is OTHER; a COPY-OF row naming a type classed SENDS covers it and its
/// immutable alias; one naming a NOT WIRE type or a type with no `code` field fails; a `mut`
/// alias takes no COPY-OF row at all.
#[test]
fn a_field_read_takes_a_checked_copy_of_row() {
    let source = "enum Wire { Rpc { code: i32 } }
        struct Peer { code: i32 }
        struct Quit { code: i32 }
        fn read(p: &Peer) -> Wire { Wire::Rpc { code: p.code } }
        fn alias(p: &Peer) -> Wire { let code = p.code; Wire::Rpc { code } }
        fn alias_mut(p: &Peer) -> Wire { let mut code = p.code; code = -32016; Wire::Rpc { code } }";
    let base = format!(
        "{WIRE_SENDS}definition\tsrc/lib.rs\tPeer\tcode\tfield\tSENDS\tr\n\
         definition\tsrc/lib.rs\tQuit\tcode\tfield\tNOT WIRE\tr\n"
    );
    let row = |func: &str, ty: &str| {
        format!("{base}site\tsrc/lib.rs\t{func}\tliteral Rpc\tCOPY-OF\t{ty}\tr\n")
    };
    assert_eq!(report(&inventory_of(source), &base, None).needs_row, 3);
    assert_eq!(wrong_count(source, &row("read", "Peer"), None), 0);
    assert_eq!(wrong_count(source, &row("alias", "Peer"), None), 0);
    assert_eq!(
        wrong_count(source, &row("read", "Quit"), None),
        1,
        "a NOT WIRE type"
    );
    assert_eq!(
        wrong_count(source, &row("read", "Nowhere"), None),
        1,
        "no code field"
    );
    assert_eq!(
        wrong_count(source, &row("alias_mut", "Peer"), None),
        1,
        "a mut alias"
    );
}

/// C-d: a REPLAY row must say where the stored code was written.
#[test]
fn a_replay_row_names_its_store() {
    let source = "enum Wire { Rpc { code: i32 } }
        fn replay(v: &Value) -> Wire { Wire::Rpc { code: v.read() } }";
    let row = |detail: &str| {
        format!("{WIRE_SENDS}site\tsrc/lib.rs\treplay\tliteral Rpc\tREPLAY\t{detail}\tr\n")
    };
    assert_eq!(wrong_count(source, &row("the request cache"), None), 0);
    assert_eq!(wrong_count(source, &row("-"), None), 1);
}

/// C-e (SUB.1): every number written inside an OTHER expression is checked against the table,
/// whatever its row; an index is read as a number too, on purpose.
#[test]
fn numbers_inside_a_reviewed_expression_are_checked() {
    let source = "const INTERNAL: i32 = -32603;
        enum Wire { Rpc { code: i32 } }
        fn stored(v: Option<i32>) -> Wire { Wire::Rpc { code: v.unwrap_or(INTERNAL) } }
        fn stored_bad(v: Option<i32>) -> Wire { Wire::Rpc { code: v.unwrap_or(-32016) } }
        fn indexed(v: &[i32]) -> Wire { Wire::Rpc { code: v.get(0).copied().unwrap_or(INTERNAL) } }";
    let table = BTreeSet::from([-32603]);
    let row = |func: &str| {
        format!("{WIRE_SENDS}site\tsrc/lib.rs\t{func}\tliteral Rpc\tREPLAY\tthe cache\tr\n")
    };
    // `stored` judged alone: the source up to `stored_bad`, so no other function's numbers count.
    let alone = &source[..source.find("fn stored_bad").expect("stored_bad")];
    assert_eq!(wrong_count(alone, &row("stored"), Some(&table)), 0);
    // The index taken out of the code's expression first is no number of it: the rewrite passes.
    let rewritten = format!(
        "{alone}\n        fn first_of(v: &[i32]) -> Wire {{ let first = v.get(0); \
         Wire::Rpc {{ code: first.copied().unwrap_or(INTERNAL) }} }}"
    );
    let both = format!(
        "{}site\tsrc/lib.rs\tfirst_of\tliteral Rpc\tREPLAY\tthe cache\tr\n",
        row("stored")
    );
    assert_eq!(
        wrong_count(&rewritten, &both, Some(&table)),
        0,
        "the let-first rewrite passes"
    );
    // `stored_bad` fails on -32016 under its row; `indexed` fails on the index 0.
    let all = format!(
        "{}site\tsrc/lib.rs\tstored_bad\tliteral Rpc\tREPLAY\tthe cache\tr\n\
         site\tsrc/lib.rs\tindexed\tliteral Rpc\tREPLAY\tthe cache\tr\n",
        row("stored")
    );
    assert_eq!(wrong_count(source, &all, Some(&table)), 2);
}

/// INV.1 covers integer codes only: a literal whose type's `code` field is no integer (a
/// `String`, an enum) writes no wire code and is no site; its integer twin is one.
#[test]
fn a_literal_whose_code_is_no_integer_is_no_site() {
    let source = r#"
        enum Kind { Busy }
        struct Finding { code: String }
        struct Refused { code: Kind }
        struct Wire { code: i32 }
        fn send(text: &str, n: i32) -> Vec<String> {
            let _ = Finding { code: text.to_owned() };
            let _ = Refused { code: Kind::Busy };
            let _ = Wire { code: n.abs() };
            Vec::new()
        }
    "#;
    let seen = judged(source, "");
    let whats: Vec<&str> = seen.iter().map(|(what, _)| what.as_str()).collect();
    assert!(
        !whats.contains(&"literal Finding") && !whats.contains(&"literal Refused"),
        "no site for a code that is no integer: {seen:?}"
    );
    assert!(
        whats.contains(&"literal Wire"),
        "the integer twin is a site: {seen:?}"
    );
}

/// M-a (MATCH.1): a `match` whose arms are all allowed forms gives one site per arm; one arm
/// of another shape makes the whole of it OTHER.
#[test]
fn a_match_of_forms_is_read_arm_by_arm() {
    let source = "const DENY: i32 = -32600;
        enum Wire { Rpc { code: i32 } }
        fn pick() -> i32 { 3 }
        fn by_arm(hard: bool) -> Wire { Wire::Rpc { code: match hard { true => -32002, false => DENY } } }
        fn by_call(hard: bool) -> Wire { Wire::Rpc { code: match hard { true => -32002, false => pick() } } }";
    let seen = judged(source, WIRE_SENDS);
    assert!(has(&seen, "literal Rpc", "literal -32002"), "{seen:#?}");
    assert!(
        has(&seen, "literal Rpc", "constant DENY = -32600"),
        "{seen:#?}"
    );
    assert!(has(&seen, "literal Rpc", "OTHER a match"), "{seen:#?}");
    assert_eq!(seen.len(), 3, "{seen:#?}");
}

/// A JSON body written as a string inside `format!` or `concat!` has its `"code"` keys read.
#[test]
fn code_keys_in_a_macro_string_are_read() {
    let source = r##"fn answer(id: u8) -> String { format!(r#"{{"id":{id},"error":{{"code":-32601}}}}"#) }
        const FRAME: &str = concat!("data: ", r#"{"error":{"code":-32603}}"#);"##;
    let seen = judged(source, "");
    assert!(has(&seen, "key", "literal -32601"), "{seen:#?}");
    assert!(has(&seen, "key", "literal -32603"), "{seen:#?}");
}

/// T2.3, one fixture per shape that passes its own `code` on: a free function, a method with
/// a receiver, and a constructor called through `Self`. Inside a function with that parameter
/// each is a forward; the same call in a function without one is OTHER. (The fixtures per
/// FORWARDS definition follow the rows, once the classes exist.)
#[test]
fn a_forwarded_code_is_read_in_each_shape() {
    let source = "fn send(code: i32) {}
        fn relay_free(code: i32) { send(code); }
        struct Gate;
        impl Gate {
            fn emit(&self, code: i32) {}
            fn relay_method(&self, code: i32) { self.emit(code); }
            fn build(code: i32) -> Self { Gate }
            fn relay_self(code: i32) -> Self { Self::build(code) }
            fn stray(&self) -> Self { Self::build(code) }
        }";
    let seen = judged(source, "");
    assert!(has(&seen, "call -::send", "forwarded code"), "{seen:#?}");
    assert!(
        has(&seen, "method (by name) Gate::emit", "forwarded code"),
        "{seen:#?}"
    );
    assert!(
        has(&seen, "call Gate::build", "forwarded code"),
        "{seen:#?}"
    );
    assert!(
        has(
            &seen,
            "call Gate::build",
            "OTHER code, not bound in this function"
        ),
        "{seen:#?}"
    );
}
