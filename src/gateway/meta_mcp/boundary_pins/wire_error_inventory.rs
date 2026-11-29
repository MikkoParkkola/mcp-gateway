// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Where production source can put an error code on the wire, listed before
//! any table of codes exists. Five finders, each over the production walk:
//!
//! - definitions: a struct field, an enum-variant field or a function
//!   parameter named `code` whose type is an integer (or an `Option` of one);
//! - calls to a function with such a parameter, with the form of the argument
//!   in that place;
//! - struct literals that give a `code` field a value;
//! - `"code"` keys inside a macro body (a `json!` object) or a string literal;
//! - assignments to a field named `code`, and the arms of `to_rpc_code`.
//!
//! Each site's code is read as one of four forms (an integer literal, a named
//! constant, a `to_rpc_code` call, or the enclosing function's own `code`
//! parameter passed on) or as OTHER, the shape that needs a reviewed row.
//! The reviewed rows live in `wire_error_inventory.tsv`; a definition or an
//! OTHER site with no row fails, and the failure prints the whole inventory.
//!
//! What this cannot see, as the other pins: a code inside a macro other than
//! by a `"code"` key, a call passed by path, and a code under another name.
//! Calls are matched by name and owner type, not resolved, so two functions
//! of one name in one owner are read as one.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

use proc_macro2::{TokenStream, TokenTree};
use syn::spanned::Spanned;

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
    /// The bare name `code`: the enclosing function's own parameter if it has one.
    Forwarded,
    /// Any other expression, described in a few words.
    Other(String),
}

/// Where a `code` definition sits.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum DefKind {
    /// A field of a struct or of an enum variant.
    Field,
    /// A function parameter: its place among the arguments a caller writes.
    Param { index: usize, receiver: bool },
}

/// A field or parameter named `code` of an integer type.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Definition {
    file: String,
    line: usize,
    /// The struct, `Enum::Variant`, or the impl's type for a method (`-` for a free function).
    owner: String,
    /// `code` for a field; the function's name for a parameter.
    name: String,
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
    args: Vec<Form>,
}

/// A place a code is written, with its form.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Site {
    file: String,
    line: usize,
    func: String,
    /// What writes it: `call Owner::name`, `literal Type`, `key`, `assign`, `map arm`.
    what: String,
    form: Form,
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
            .map_or_else(|_| Form::Other(n.to_string()), Form::Literal),
        syn::Expr::Unary(u) if matches!(u.op, syn::UnOp::Neg(_)) => match form_of(&u.expr) {
            Form::Literal(n) => Form::Literal(-n),
            Form::Constant(_) => Form::Other(format!("-{}", describe(&u.expr))),
            _ => Form::Other(describe(expr)),
        },
        syn::Expr::Path(p) => {
            let last = last_ident(&p.path);
            if p.path.segments.len() == 1 && last == "code" {
                Form::Forwarded
            } else if is_constant_name(&last) {
                Form::Constant(last)
            } else {
                Form::Other(describe(expr))
            }
        }
        syn::Expr::MethodCall(m) if m.method == "to_rpc_code" => Form::Mapped,
        syn::Expr::Call(c) if matches!(c.func.as_ref(), syn::Expr::Path(p) if last_ident(&p.path) == "to_rpc_code") => {
            Form::Mapped
        }
        syn::Expr::Paren(p) => form_of(&p.expr),
        syn::Expr::Group(g) => form_of(&g.expr),
        syn::Expr::Cast(c) => form_of(&c.expr),
        _ => Form::Other(describe(expr)),
    }
}

/// The form of the tokens after a `"code":` key in a macro body, up to the next comma.
fn key_form(value: &[TokenTree]) -> Form {
    match value {
        [TokenTree::Literal(lit)] => syn::parse_str::<syn::Expr>(&lit.to_string())
            .map_or_else(|_| Form::Other(lit.to_string()), |e| form_of(&e)),
        [TokenTree::Punct(minus), TokenTree::Literal(lit)] if minus.as_char() == '-' => {
            syn::parse_str::<syn::Expr>(&format!("-{lit}"))
                .map_or_else(|_| Form::Other(format!("-{lit}")), |e| form_of(&e))
        }
        _ => {
            let text: TokenStream = value.iter().cloned().collect();
            syn::parse2::<syn::Expr>(text.clone())
                .map_or_else(|_| Form::Other(text.to_string()), |e| form_of(&e))
        }
    }
}

/// Every `"code": <value>` pair in `tokens`, nested groups included: (line, form).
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
                    Form::Other(format!(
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
}

impl Inventory {
    fn signature(&mut self, file: &str, owner: &str, sig: &syn::Signature) {
        self.functions
            .insert((file.to_owned(), sig.ident.to_string()));
        let mut receiver = false;
        let mut index = 0;
        for input in &sig.inputs {
            match input {
                syn::FnArg::Receiver(_) => receiver = true,
                syn::FnArg::Typed(typed) => {
                    let named_code =
                        matches!(typed.pat.as_ref(), syn::Pat::Ident(p) if p.ident == "code");
                    if named_code && is_integer(&typed.ty) {
                        self.definitions.push(Definition {
                            file: file.to_owned(),
                            line: line(typed.span()),
                            owner: owner.to_owned(),
                            name: sig.ident.to_string(),
                            kind: DefKind::Param { index, receiver },
                        });
                        self.forwarders
                            .insert((file.to_owned(), sig.ident.to_string()));
                    }
                    index += 1;
                }
            }
        }
    }

    fn fields(&mut self, file: &str, owner: String, fields: &syn::Fields) {
        for field in fields {
            if field.ident.as_ref().is_some_and(|i| i == "code") && is_integer(&field.ty) {
                self.definitions.push(Definition {
                    file: file.to_owned(),
                    line: line(field.span()),
                    owner: owner.clone(),
                    name: "code".to_owned(),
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

/// The forms an arm of `to_rpc_code` can give: an `if`'s branches are read through, as is a block's tail.
fn arm_forms(expr: &syn::Expr) -> Vec<Form> {
    match expr {
        syn::Expr::If(branch) => {
            let mut forms = block_forms(&branch.then_branch);
            if let Some((_, other)) = &branch.else_branch {
                forms.extend(arm_forms(other));
            }
            forms
        }
        syn::Expr::Block(block) => block_forms(&block.block),
        _ => vec![form_of(expr)],
    }
}

fn block_forms(block: &syn::Block) -> Vec<Form> {
    match block.stmts.last() {
        Some(syn::Stmt::Expr(tail, None)) => arm_forms(tail),
        _ => vec![Form::Other("a block with no tail".to_owned())],
    }
}

impl Sink for Inventory {
    fn item(&mut self, at: &Place, item: &syn::Item) {
        let file = at.file.as_str();
        match item {
            syn::Item::Struct(s) => self.fields(file, s.ident.to_string(), &s.fields),
            syn::Item::Enum(e) => {
                for variant in &e.variants {
                    self.fields(
                        file,
                        format!("{}::{}", e.ident, variant.ident),
                        &variant.fields,
                    );
                }
            }
            syn::Item::Fn(f) => self.signature(file, "-", &f.sig),
            syn::Item::Const(c) => self.constant(&c.ident, &c.expr),
            syn::Item::Impl(imp) => {
                let owner = match imp.self_ty.as_ref() {
                    syn::Type::Path(p) => last_ident(&p.path),
                    _ => "-".to_owned(),
                };
                for member in &imp.items {
                    match member {
                        syn::ImplItem::Fn(f) if !test_only(&f.attrs) => {
                            self.signature(file, &owner, &f.sig);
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
                        self.signature(file, &t.ident.to_string(), &f.sig);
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
                    args: call.args.iter().map(form_of).collect(),
                });
            }
            syn::Expr::MethodCall(m) => self.calls.push(Call {
                file: at.file.clone(),
                line: line(m.method.span()),
                func: at.func.clone().unwrap_or_else(|| "-".to_owned()),
                owner: None,
                name: m.method.to_string(),
                method: true,
                args: m.args.iter().map(form_of).collect(),
            }),
            syn::Expr::Struct(lit) => {
                for field in &lit.fields {
                    if matches!(&field.member, syn::Member::Named(n) if n == "code") {
                        let what = format!("literal {}", last_ident(&lit.path));
                        self.site(at, line(field.span()), what, form_of(&field.expr));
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
                    self.site(
                        at,
                        line(assign.span()),
                        "assign".to_owned(),
                        form_of(&assign.right),
                    );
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
                    for form in arm_forms(&arm.body) {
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
    if call.name != def.name {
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
        DefKind::Param { index, .. } => format!("param {index}"),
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

fn form_text(inv: &Inventory, form: &Form) -> String {
    match form {
        Form::Literal(n) => format!("literal {n}"),
        Form::Constant(name) => match value_of(inv, name, 4) {
            Some(n) => format!("constant {name} = {n}"),
            None => format!("constant {name} (value not read)"),
        },
        Form::Mapped => "to_rpc_code".to_owned(),
        Form::Forwarded => "forwarded code".to_owned(),
        Form::Other(what) => format!("OTHER {what}"),
    }
}

/// Every site, the call sites matched to their definition; the bare name `code` outside a
/// function with that parameter is OTHER.
fn all_sites(inv: &Inventory) -> Vec<(Option<String>, Site)> {
    let mut sites: Vec<(Option<String>, Site)> =
        inv.sites.iter().map(|s| (None, s.clone())).collect();
    for call in &inv.calls {
        for def in &inv.definitions {
            let Some(at) = reaches(inv, call, def) else {
                continue;
            };
            let Some(form) = call.args.get(at) else {
                continue;
            };
            sites.push((
                Some(def_key(def)),
                Site {
                    file: call.file.clone(),
                    line: call.line,
                    func: call.func.clone(),
                    what: format!("call {}::{}", def.owner, def.name),
                    form: form.clone(),
                },
            ));
        }
    }
    for (_, site) in &mut sites {
        if site.form == Form::Forwarded
            && !inv
                .forwarders
                .contains(&(site.file.clone(), site.func.clone()))
        {
            site.form = Form::Other("code, not a parameter of this function".to_owned());
        }
    }
    sites.sort_by(|a, b| a.1.cmp(&b.1));
    sites
}

/// The reviewed rows' keys: definition rows by `def_key`, site rows by (file, function, what).
fn reviewed(text: &str) -> (BTreeMap<String, String>, BTreeSet<String>) {
    let mut definitions = BTreeMap::new();
    let mut sites = BTreeSet::new();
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
            ["site", file, func, what, _numbers, _reason] => {
                sites.insert(format!("{file}\t{func}\t{what}"));
            }
            _ => {
                sites.insert(format!("malformed row: {row}"));
            }
        }
    }
    (definitions, sites)
}

/// The inventory as text, and how many definitions and OTHER sites have no reviewed row.
fn report(inv: &Inventory, rows: &str) -> (String, usize, usize) {
    let (classes, site_rows) = reviewed(rows);
    let mut out = String::new();
    let mut unclassed = 0;
    let _ = writeln!(out, "== definitions ({})", inv.definitions.len());
    for def in &inv.definitions {
        let key = def_key(def);
        let class = classes.get(&key).map_or("NO ROW", String::as_str);
        unclassed += usize::from(class == "NO ROW");
        let _ = writeln!(out, "definition\t{key}\t{class}\t:{}", def.line);
    }
    let sites = all_sites(inv);
    let mut needs_row = 0;
    let mut per_def: BTreeMap<String, usize> = BTreeMap::new();
    let _ = writeln!(out, "== sites ({})", sites.len());
    for (def, site) in &sites {
        // Callers of a function classed NOT WIRE are not sites.
        if def
            .as_ref()
            .is_some_and(|k| classes.get(k).is_some_and(|c| c == "NOT WIRE"))
        {
            continue;
        }
        let key = format!("{}\t{}\t{}", site.file, site.func, site.what);
        let other = matches!(site.form, Form::Other(_));
        let mark = if other && !site_rows.contains(&key) {
            needs_row += 1;
            *per_def
                .entry(def.clone().unwrap_or_else(|| site.what.clone()))
                .or_default() += 1;
            "NEEDS ROW"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "site\t{key}\t{}\t:{}\t{mark}",
            form_text(inv, &site.form),
            site.line
        );
    }
    let _ = writeln!(out, "== OTHER sites with no row, by definition or kind");
    for (key, n) in &per_def {
        let _ = writeln!(out, "{n}\t{key}");
    }
    for malformed in site_rows
        .iter()
        .filter(|k| k.starts_with("malformed row: "))
    {
        let _ = writeln!(out, "{malformed}");
    }
    (out, unclassed, needs_row)
}

fn scan(root: &Path, roots: &[&str]) -> Inventory {
    let mut inv = Inventory::default();
    walk(root, roots, &mut inv).expect("the walk reads every module");
    inv
}

/// Every `code` definition is classed and every site that is none of the four forms has a
/// reviewed row. The failure message is the whole inventory.
#[test]
fn every_wire_error_code_site_is_inventoried() {
    let inv = scan(crate_root(), &ROOTS);
    let (text, unclassed, needs_row) = report(&inv, REVIEWED);
    assert!(
        unclassed == 0 && needs_row == 0,
        "wire error inventory: {unclassed} definitions with no class row, {needs_row} OTHER sites with no reviewed row\n{text}"
    );
}

/// The inventory of `source` as a one-file crate.
fn inventory_of(source: &str) -> Inventory {
    let root = super::backend_json_rpc_builders::one_file_crate(source);
    scan(root.path(), &["src/lib.rs"])
}

/// Each finder sees its shape and each of the four forms reads as itself; anything else is
/// OTHER, and a test module is not production source.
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
            "src/lib.rs\t-\tbuild\tparam 0",
            "src/lib.rs\tReply\terror\tparam 1",
        ]
    );
    let seen: Vec<(String, String)> = all_sites(&inv)
        .into_iter()
        .map(|(_, s)| (s.what, form_text(&inv, &s.form)))
        .collect();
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
        (
            "call -::build",
            "OTHER code, not a parameter of this function",
        ),
    ];
    for (what, form) in expected {
        assert!(
            seen.iter().any(|(w, f)| w == what && f == form),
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
        let (_, unclassed, needs_row) = report(&inv, rows);
        (unclassed, needs_row)
    };
    assert_eq!(counts(""), (1, 1));
    assert_eq!(
        counts("definition\tsrc/lib.rs\t-\tnote\tparam 0\tNOT WIRE\ta metric\n"),
        (0, 0)
    );
    assert_eq!(
        counts(
            "definition\tsrc/lib.rs\t-\tnote\tparam 0\tSENDS\tsent\n\
             site\tsrc/lib.rs\tf\tcall -::note\tforward\ta peer's code\n"
        ),
        (0, 0)
    );
}
