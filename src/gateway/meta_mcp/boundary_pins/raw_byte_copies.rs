// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Where raw config input bytes leave the wiping type (T7c, a guard). The
//! census is bounded by named holders: the struct fields and enum variants
//! whose declared type holds a `RawBytes`. Every production expression that
//! takes such a field and converts it out (`to_vec`, `to_owned`, `into`,
//! `into_owned`, a collect, `Vec::from`, `String::from_utf8` or its lossy
//! form) is counted under its function. Within one expression the census
//! follows the bindings a closure takes from a holder, nested closures too,
//! and counts their conversions. The gateway converts raw bytes out on
//! purpose twice, both in the history's stored version files.
//!
//! Not counted (the limit, for review): a holder's bytes taken into a local
//! binding, a function's return value or a match arm and converted there.
//! A variant payload is checked as a holder, never followed as a source.

use std::collections::{BTreeMap, BTreeSet};

use super::packaged::crate_root;
use super::scan::{Place, ROOTS, Sink, segment_names, walk};

/// Every declaration that holds raw input bytes: (type, field or variant).
const HOLDERS: [(&str, &str); 7] = [
    ("RawInputs", "gateway_yaml"),
    ("RawInputs", "grants"),
    ("RawInputs", "env_files"),
    ("RawInputs", "capabilities"),
    ("RawInputs", "consumed"),
    ("LockedRead", "bytes"),
    ("GrantsRead", "Served"),
];

/// The field names a holder access can be read through.
fn holder_field(name: &str) -> bool {
    HOLDERS
        .iter()
        .any(|(owner, field)| *field == name && *owner != "GrantsRead")
}

/// The methods that turn a borrow into an owned buffer.
const CONVERSIONS: [&str; 5] = ["to_vec", "to_owned", "into", "into_owned", "collect"];

/// Zero-argument views a borrow passes through on its way to a conversion.
const VIEWS: [&str; 7] = [
    "as_ref",
    "as_bytes",
    "as_deref",
    "as_slice",
    "iter",
    "iter_mut",
    "into_iter",
];

/// `expr` with its borrows, parentheses, views and `raw_slice(..)` taken off.
fn strip(mut expr: &syn::Expr) -> &syn::Expr {
    loop {
        expr = match expr {
            syn::Expr::Reference(r) => &r.expr,
            syn::Expr::Paren(p) => &p.expr,
            syn::Expr::Unary(u) if matches!(u.op, syn::UnOp::Deref(_)) => &u.expr,
            syn::Expr::MethodCall(m)
                if m.args.is_empty() && VIEWS.iter().any(|v| m.method == v) =>
            {
                &m.receiver
            }
            syn::Expr::Call(c) if c.args.len() == 1 && call_named(c, "raw_slice") => &c.args[0],
            _ => return expr,
        };
    }
}

/// Whether `call`'s path ends in `name`.
fn call_named(call: &syn::ExprCall, name: &str) -> bool {
    let syn::Expr::Path(path) = &*call.func else {
        return false;
    };
    segment_names(path).last().is_some_and(|last| last == name)
}

/// Every name a pattern binds.
fn bound(pat: &syn::Pat, into: &mut BTreeSet<String>) {
    match pat {
        syn::Pat::Ident(p) => {
            into.insert(p.ident.to_string());
        }
        syn::Pat::Tuple(t) => t.elems.iter().for_each(|p| bound(p, into)),
        syn::Pat::TupleStruct(t) => t.elems.iter().for_each(|p| bound(p, into)),
        syn::Pat::Struct(s) => s.fields.iter().for_each(|f| bound(&f.pat, into)),
        syn::Pat::Slice(s) => s.elems.iter().for_each(|p| bound(p, into)),
        syn::Pat::Or(o) => o.cases.iter().for_each(|p| bound(p, into)),
        syn::Pat::Reference(r) => bound(&r.pat, into),
        syn::Pat::Type(t) => bound(&t.pat, into),
        syn::Pat::Paren(p) => bound(&p.pat, into),
        _ => {}
    }
}

/// Whether a declared type holds a `RawBytes` anywhere in its tree.
fn holds_raw(ty: &syn::Type) -> bool {
    match ty {
        syn::Type::Path(p) => p.path.segments.iter().any(|segment| {
            segment.ident == "RawBytes"
                || matches!(&segment.arguments, syn::PathArguments::AngleBracketed(args)
                    if args.args.iter().any(|a| matches!(a, syn::GenericArgument::Type(t) if holds_raw(t))))
        }),
        syn::Type::Tuple(t) => t.elems.iter().any(holds_raw),
        syn::Type::Reference(r) => holds_raw(&r.elem),
        syn::Type::Array(a) => holds_raw(&a.elem),
        syn::Type::Slice(s) => holds_raw(&s.elem),
        syn::Type::Paren(p) => holds_raw(&p.elem),
        syn::Type::Group(g) => holds_raw(&g.elem),
        _ => false,
    }
}

/// (file, enclosing fn) -> how many copies.
#[derive(Default)]
struct Copies(BTreeMap<(String, String), usize>);

impl Sink for Copies {
    fn expr(&mut self, at: &Place, expr: &syn::Expr) {
        if copies_raw(expr) {
            let func = at.func.clone().unwrap_or_default();
            *self.0.entry((at.file.clone(), func)).or_default() += 1;
        }
    }
}

/// T7: one function copies raw input bytes out of the wiping type, the
/// history's stored version files, and it does so once.
#[test]
fn raw_input_bytes_are_copied_out_only_for_the_history() {
    let mut copies = Copies::default();
    walk(crate_root(), &ROOTS, &mut copies).expect("the walk reads every module");
    let want = BTreeMap::from([(
        (
            "src/config_reload/history.rs".to_owned(),
            "version_files".to_owned(),
        ),
        1,
    )]);
    assert_eq!(copies.0, want);
}
