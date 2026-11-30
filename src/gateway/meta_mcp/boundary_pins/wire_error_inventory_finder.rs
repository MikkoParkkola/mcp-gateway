// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The wire error inventory's walk: what each finder records while it reads the production source.

use super::*;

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
#[derive(Clone, Debug, PartialEq)]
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

/// Whether a chain keeps its head call's tuple: every step after the head either passes the
/// tuple through (`?`, `.await`, `.unwrap()`, `.expect(..)`, `.clone()`, `.ok()`, `.as_ref()`)
/// or is a fallback (`unwrap_or_else`, `or_else`, `map_or_else`) whose closures all end in a
/// tuple literal, read as a body tuple. Any other step can supply or change the code.
fn chain_keeps_origin(expr: &syn::Expr) -> bool {
    match expr {
        syn::Expr::Try(t) => chain_keeps_origin(&t.expr),
        syn::Expr::Await(a) => chain_keeps_origin(&a.base),
        syn::Expr::Paren(p) => chain_keeps_origin(&p.expr),
        syn::Expr::Call(_) => true,
        syn::Expr::MethodCall(m) if head_call(&m.receiver).is_none() => true,
        syn::Expr::MethodCall(m) => {
            let name = m.method.to_string();
            let step_keeps = match name.as_str() {
                "unwrap" | "expect" | "clone" | "ok" | "as_ref" => true,
                "unwrap_or_else" | "or_else" | "map_or_else" => m
                    .args
                    .iter()
                    .all(|arg| matches!(arg, syn::Expr::Closure(c) if ends_in_tuples(&c.body))),
                _ => false,
            };
            step_keeps && chain_keeps_origin(&m.receiver)
        }
        _ => false,
    }
}

/// Whether every value `expr` can end in is a tuple literal.
fn ends_in_tuples(expr: &syn::Expr) -> bool {
    match expr {
        syn::Expr::Tuple(_) => true,
        syn::Expr::Paren(p) => ends_in_tuples(&p.expr),
        syn::Expr::Block(b) => block_tail(&b.block).is_some_and(ends_in_tuples),
        syn::Expr::If(i) => {
            block_tail(&i.then_branch).is_some_and(ends_in_tuples)
                && i.else_branch
                    .as_ref()
                    .is_some_and(|(_, e)| ends_in_tuples(e))
        }
        syn::Expr::Match(m) => m.arms.iter().all(|arm| ends_in_tuples(&arm.body)),
        _ => false,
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
                    Some((owner, callee)) if chain_keeps_origin(init) => Origin::Tuple {
                        owner,
                        callee,
                        member,
                        mutable,
                    },
                    Some(_) => Origin::Elsewhere(
                        "a tuple member past a chain step that can change it".to_owned(),
                    ),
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
        // Every alternative must bind `code` the same way: one alternative cannot lend its
        // origin to another.
        syn::Pat::Or(o) => {
            let mut origins = o.cases.iter().filter_map(|case| binding_in(case, reach));
            let first = origins.next()?;
            Some(if origins.all(|other| other == first) {
                first
            } else {
                Origin::Elsewhere("or-pattern alternatives of different origins".to_owned())
            })
        }
        syn::Pat::Slice(s) => s.elems.iter().find_map(|e| binding_in(e, Reach::Nested)),
        _ => None,
    }
}

/// Whether an assignment's left side is a field named `code` or `*code`.
fn assigns_code(left: &syn::Expr) -> bool {
    match left {
        syn::Expr::Field(f) => matches!(&f.member, syn::Member::Named(n) if n == "code"),
        syn::Expr::Unary(u) => {
            matches!(u.op, syn::UnOp::Deref(_))
                && matches!(u.expr.as_ref(), syn::Expr::Path(p) if p.path.is_ident("code"))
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
                if assigns_code(&assign.left) {
                    for form in forms_of(&assign.right) {
                        self.site(at, line(assign.span()), "assign".to_owned(), form);
                    }
                }
            }
            // A compound assignment (`x.code += 1`) changes the code by an amount: OTHER, read whole.
            syn::Expr::Binary(b) if is_compound_assign(&b.op) && assigns_code(&b.left) => {
                self.site(at, line(b.span()), "assign".to_owned(), other(expr));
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

#[path = "wire_error_inventory_report.rs"]
mod report;
