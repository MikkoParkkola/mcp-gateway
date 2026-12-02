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
            // A member holding an integer tuple through Option, Result, a reference or another
            // tuple counts as well as a direct one: `(Option<(i32,)>,)`.
            is_integer(e) || tuple_integer(e).is_some()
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
            // `Option<T>`: its one argument; `Result<T, E>`: either side (TUPLE.1 covers a tuple
            // inside a Result whichever side holds it).
            args.args.iter().find_map(|arg| match arg {
                syn::GenericArgument::Type(t) => tuple_integer(t),
                _ => None,
            })
        }
        _ => None,
    }
}

/// Whether `ty` is a `Result` whose two sides both hold an integer tuple, at different members.
fn sides_differ(ty: &syn::Type) -> bool {
    let syn::Type::Path(p) = ty else {
        return false;
    };
    let Some(last) = p.path.segments.last() else {
        return false;
    };
    let syn::PathArguments::AngleBracketed(args) = &last.arguments else {
        return false;
    };
    let members: Vec<usize> = args
        .args
        .iter()
        .filter_map(|arg| match arg {
            syn::GenericArgument::Type(t) => tuple_integer(t),
            _ => None,
        })
        .collect();
    last.ident == "Result" && members.windows(2).any(|pair| pair[0] != pair[1])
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

/// The form a code expression is written in. Parentheses are read through; a cast keeps a
/// forwarded or mapped code's form, but a number under a cast is OTHER, since the cast can change
/// the value sent.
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
            // `<T>::code` (a qualified self) names an associated item, never the local `code`.
            if p.qself.is_none() && p.path.segments.len() == 1 && last == "code" {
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
        syn::Expr::Cast(c) => match form_of(&c.expr) {
            form @ (Form::Bare { .. } | Form::Mapped) => form,
            _ => other(expr),
        },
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

/// A literal, a negated literal or a constant path, read as one number; `None` for the rest. A
/// parenthesised literal is read through (`-(32600)` is -32600); an integer too large for `i64`
/// is kept by its text as a number whose value is not read, so a table check fails it.
fn form_of_leaf(expr: &syn::Expr) -> Option<Inner> {
    match expr {
        syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Int(n),
            ..
        }) => Some(n.base10_parse::<i64>().map_or_else(
            |_| Inner::Constant(n.base10_digits().to_owned()),
            Inner::Literal,
        )),
        syn::Expr::Paren(p) => form_of_leaf(&p.expr),
        syn::Expr::Unary(u) if matches!(u.op, syn::UnOp::Neg(_)) => match form_of_leaf(&u.expr) {
            Some(Inner::Literal(n)) => Some(Inner::Literal(-n)),
            // A negated constant or expression sends the opposite of what is inside it: a number
            // whose value is not read here, so a table fails it (never read with the wrong sign).
            Some(Inner::Constant(name)) => Some(Inner::Constant(format!("-{name}"))),
            None => Some(Inner::Constant("-(expression)".to_owned())),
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

/// The form of the value after a `"code":` key in a macro body: the shortest run of tokens up
/// to a comma that parses as one expression, so a comma inside `<..>` does not end it; OTHER
/// when no such run parses.
fn key_form(value: &[TokenTree]) -> Form {
    let commas = value
        .iter()
        .enumerate()
        .filter(|(_, t)| matches!(t, TokenTree::Punct(p) if p.as_char() == ','))
        .map(|(i, _)| i);
    for end in commas.chain([value.len()]) {
        let text: TokenStream = value[..end].iter().cloned().collect();
        if let Ok(expr) = syn::parse2::<syn::Expr>(text) {
            return form_of(&expr);
        }
    }
    let first: TokenStream = value
        .iter()
        .take_while(|t| !matches!(t, TokenTree::Punct(p) if p.as_char() == ','))
        .cloned()
        .collect();
    opaque(first.to_string())
}

/// Whether a literal token is the string `code`, written plain or raw (`r#"code"#`).
fn is_code_key(lit: &proc_macro2::Literal) -> bool {
    syn::parse_str::<syn::LitStr>(&lit.to_string()).is_ok_and(|s| s.value() == "code")
}

/// Every `"code": <value>` pair in `tokens`, nested groups included, and every `"code":` key
/// inside a string token (a JSON body written as text in `format!` or `concat!`): (line, form).
fn keys_in(tokens: TokenStream, out: &mut Vec<(usize, Form)>) {
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    for (at, tree) in trees.iter().enumerate() {
        match tree {
            TokenTree::Group(group) => keys_in(group.stream(), out),
            TokenTree::Literal(lit) if is_code_key(lit) => {
                let Some(TokenTree::Punct(colon)) = trees.get(at + 1) else {
                    continue;
                };
                if colon.as_char() != ':' {
                    continue;
                }
                let value = &trees[at + 2..];
                out.push((line(lit.span()), key_form(value)));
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
            // A number is whole only where the JSON value ends (`"code":-32{suffix}` is no number).
            let whole = rest[end..]
                .chars()
                .next()
                .is_none_or(|c| c.is_whitespace() || matches!(c, ',' | '}' | ']'));
            Some(match rest[..end].parse::<i64>() {
                Ok(n) if whole => Form::Literal(n),
                _ => opaque(format!(
                    "text {}",
                    rest.chars().take(12).collect::<String>()
                )),
            })
        })
        .collect()
}

/// Whether an assignment's left side is a field named `code` or `*code`, parentheses read
/// through (`(error.code) = v`, `(*code) += v`).
fn assigns_code(left: &syn::Expr) -> bool {
    match left {
        syn::Expr::Paren(p) => assigns_code(&p.expr),
        syn::Expr::Field(f) => matches!(&f.member, syn::Member::Named(n) if n == "code"),
        syn::Expr::Unary(u) => {
            // `*(code)` dereferences `code` too.
            let mut target = u.expr.as_ref();
            while let syn::Expr::Paren(p) = target {
                target = &p.expr;
            }
            matches!(u.op, syn::UnOp::Deref(_))
                && matches!(target, syn::Expr::Path(p) if p.path.is_ident("code"))
        }
        _ => false,
    }
}

/// Whether `op` assigns as it computes (`+=`, `-=`, `|=`, ...).
fn is_compound_assign(op: &syn::BinOp) -> bool {
    use syn::BinOp as B;
    matches!(
        op,
        B::AddAssign(_)
            | B::SubAssign(_)
            | B::MulAssign(_)
            | B::DivAssign(_)
            | B::RemAssign(_)
            | B::BitXorAssign(_)
            | B::BitAndAssign(_)
            | B::BitOrAssign(_)
            | B::ShlAssign(_)
            | B::ShrAssign(_)
    )
}

#[path = "wire_error_inventory_finder.rs"]
mod finder;
