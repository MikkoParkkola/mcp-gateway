// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Every way production code creates a caller identity is a reviewed row in
//! `identity_sources.tsv`, keyed by (file, owner, kind): each call of a
//! checked constructor or the certificate parser and each struct literal of
//! the three identity types, with its count; each macro that names one of
//! them; and each of the three files that define them, with a hash of its
//! exact bytes. A new site, a changed count or
//! fingerprint, a stale row or a row with no reason fails.
//!
//! Refused outright, whatever the table says: renaming one of the types by
//! `use .. as` or `type`, a qualified path (`<GrantSubject>::new`), a child
//! module or `include!` in a defining module, and any macro outside a fixed
//! list in a defining module or in an impl of one of the types.
//!
//! Outside the defining modules the compiler is the guard for fields: they are
//! private, and privacy is checked after macro expansion. Inside them the
//! file hash is, so any edit there is a reviewed row.

use std::collections::BTreeMap;

use super::fragments::{Table, shown};
use super::packaged::crate_root;
use super::scan::{Place, Sink, expr_attrs, item_attrs, test_only, walk};

const ROOTS: [&str; 3] = ["src/lib.rs", "src/main.rs", "src/bin/provenance-eval.rs"];

/// (file, owner, kind) -> count, or the file hash for kind `file`.
pub(super) type Rows = BTreeMap<(String, String, String), String>;

/// What one scan found: the rows, and the forms refused outright.
#[derive(Default, Debug)]
pub(super) struct Scan {
    pub(super) rows: Rows,
    pub(super) refused: Vec<String>,
}

/// Each identity type with the constructors that create one.
const TYPES: [(&str, &[&str]); 3] = [
    ("VerifiedIdentity", &["checked"]),
    ("GrantSubject", &["new"]),
    ("CertIdentity", &["from_verified_peer", "from_der", "parse"]),
];

/// The modules that define the types: their fields are visible here only.
const LEAVES: [&str; 3] = [
    "src/key_server/oidc/verified.rs",
    "src/identity_grants/subject.rs",
    "src/mtls/identity/cert.rs",
];

/// The only macros allowed in a defining module or an impl of one of the
/// types: none of them can reach a field through an expansion written
/// elsewhere.
/// The crates a listed macro name may be imported from.
const MACRO_ROOTS: [&str; 4] = ["std", "core", "alloc", "tracing"];

const MACROS: [&str; 15] = [
    "format",
    "write",
    "writeln",
    "vec",
    "debug_assert",
    "assert",
    "assert_eq",
    "matches",
    "concat",
    "stringify",
    "debug",
    "info",
    "warn",
    "error",
    "trace",
];

fn is_type(name: &str) -> bool {
    TYPES.iter().any(|(t, _)| *t == name)
}

/// Scan one production file, `file` relative to the crate root.
pub(super) fn scan_file(file: &str, parsed: &syn::File, scan: &mut Scan) {
    let leaf = LEAVES.contains(&file);
    let mut visitor = Visitor {
        file,
        leaf,
        near_fields: leaf,
        shadowed: Vec::new(),
        at: OwnerStack::default(),
        scan,
    };
    Walker(&mut visitor).items(&parsed.items);
    // A shadowed macro name matters only where it can reach identity fields.
    if visitor.near_fields {
        let shadowed = std::mem::take(&mut visitor.shadowed);
        visitor.scan.refused.extend(shadowed);
    }
}

/// Where an identity scanner stands while it descends a file: the names of
/// the items around it, and the self type of the impl it is in. Shared by
/// every scanner that names an owner as `Type::fn`.
#[derive(Default)]
struct OwnerStack {
    stack: Vec<String>,
    impl_ty: Option<String>,
}

impl OwnerStack {
    /// The enclosing names joined by `::`; `<module>` at a file's top level.
    fn owner(&self) -> String {
        if self.stack.is_empty() {
            return "<module>".to_owned();
        }
        self.stack.join("::")
    }

    /// Step into `block`: its self type becomes the current impl type. The
    /// return value is the one to put back on the way out.
    fn enter_impl(&mut self, block: &syn::ItemImpl) -> Option<String> {
        self.impl_ty
            .replace(last_ident(&block.self_ty).unwrap_or_default())
    }
}

/// One scanner's rules. The shared [`Walker`] does the descent (modules,
/// impls and their members, test-only code left out, the owner kept up to
/// date) and calls these hooks on the production nodes it meets.
trait Rules {
    /// The owner stack the walker keeps for this scanner.
    fn at(&mut self) -> &mut OwnerStack;
    /// A production item, before the walker goes inside it.
    fn item(&mut self, _item: &syn::Item) {}
    /// An impl block, once its self type is the current one.
    fn impl_entered(&mut self, _block: &syn::ItemImpl) {}
    fn impl_item_type(&mut self, _item: &syn::ImplItemType) {}
    fn trait_item_type(&mut self, _item: &syn::TraitItemType) {}
    fn expr_path(&mut self, _path: &syn::ExprPath) {}
    fn expr_struct(&mut self, _lit: &syn::ExprStruct) {}
    /// A macro call; the walker does not look inside its tokens.
    fn macro_call(&mut self, _mac: &syn::Macro) {}
}

/// The descent every owner-naming scanner shares, driving a [`Rules`].
struct Walker<'r, R: Rules>(&'r mut R);

impl<R: Rules> Walker<'_, R> {
    /// Walk a file's top-level items.
    fn items(&mut self, items: &[syn::Item]) {
        for item in items {
            self.enter(item);
        }
    }

    fn enter(&mut self, item: &syn::Item) {
        if test_only(item_attrs(item)) {
            return;
        }
        self.0.item(item);
        match item {
            syn::Item::Mod(module) => {
                if let Some((_, inner)) = &module.content {
                    self.0.at().stack.push(name(&module.ident));
                    self.items(inner);
                    self.0.at().stack.pop();
                }
            }
            syn::Item::Impl(block) => self.enter_impl(block),
            _ => {
                self.0.at().stack.push(item_name(item));
                syn::visit::visit_item(self, item);
                self.0.at().stack.pop();
            }
        }
    }

    /// Each production member of an impl is walked with `Type::member` as
    /// its owner; the previous impl type is put back afterwards.
    fn enter_impl(&mut self, block: &syn::ItemImpl) {
        let outer = self.0.at().enter_impl(block);
        self.0.impl_entered(block);
        let self_ty = self.0.at().impl_ty.clone().unwrap_or_default();
        for member in &block.items {
            let (attrs, label) = match member {
                syn::ImplItem::Const(c) => (&c.attrs, name(&c.ident)),
                syn::ImplItem::Fn(f) => (&f.attrs, name(&f.sig.ident)),
                syn::ImplItem::Type(t) => (&t.attrs, name(&t.ident)),
                syn::ImplItem::Macro(m) => (&m.attrs, format!("{}!", path_text(&m.mac.path))),
                _ => continue,
            };
            if test_only(&block.attrs) || test_only(attrs) {
                continue;
            }
            self.0.at().stack.push(format!("{self_ty}::{label}"));
            syn::visit::visit_impl_item(self, member);
            self.0.at().stack.pop();
        }
        self.0.at().impl_ty = outer;
    }
}

impl<'ast, R: Rules> syn::visit::Visit<'ast> for Walker<'_, R> {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        self.enter(item);
    }

    fn visit_impl_item_type(&mut self, item: &'ast syn::ImplItemType) {
        self.0.impl_item_type(item);
        syn::visit::visit_impl_item_type(self, item);
    }

    fn visit_trait_item_type(&mut self, item: &'ast syn::TraitItemType) {
        self.0.trait_item_type(item);
        syn::visit::visit_trait_item_type(self, item);
    }

    fn visit_stmt(&mut self, stmt: &'ast syn::Stmt) {
        let attrs: &[syn::Attribute] = match stmt {
            syn::Stmt::Local(l) => &l.attrs,
            syn::Stmt::Macro(m) => &m.attrs,
            syn::Stmt::Expr(e, _) => expr_attrs(e),
            syn::Stmt::Item(_) => &[],
        };
        if !test_only(attrs) {
            syn::visit::visit_stmt(self, stmt);
        }
    }

    fn visit_expr(&mut self, expr: &'ast syn::Expr) {
        if !test_only(expr_attrs(expr)) {
            syn::visit::visit_expr(self, expr);
        }
    }

    fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
        self.0.expr_path(path);
        syn::visit::visit_expr_path(self, path);
    }

    fn visit_expr_struct(&mut self, lit: &'ast syn::ExprStruct) {
        self.0.expr_struct(lit);
        syn::visit::visit_expr_struct(self, lit);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        self.0.macro_call(mac);
    }
}

struct Visitor<'a> {
    file: &'a str,
    leaf: bool,
    /// The file defines an identity type or holds an impl of one.
    near_fields: bool,
    shadowed: Vec<String>,
    at: OwnerStack,
    scan: &'a mut Scan,
}

impl Visitor<'_> {
    fn owner(&self) -> String {
        self.at.owner()
    }

    fn count(&mut self, kind: &str) {
        let key = (self.file.to_owned(), self.owner(), kind.to_owned());
        let n = self
            .scan
            .rows
            .get(&key)
            .map_or(0, |v| v.parse::<usize>().unwrap_or(0));
        self.scan.rows.insert(key, (n + 1).to_string());
    }

    /// A listed macro name brought in from outside std or tracing: refused
    /// only if this file is near identity fields (see [`scan_file`]).
    fn shadow(&mut self, what: &str) {
        self.shadowed.push(format!("{}: {what}", self.file));
    }

    /// Whether an alias of `ty` reaches an identity type's associated
    /// functions: `ty` is a path ending in one (or `Self` in an impl of one),
    /// or a projection `<Q as Tr>::T` whose `Q` names one anywhere. A tuple
    /// or reference that only holds one has no constructor to reach.
    fn aliases_identity(&self, ty: &syn::Type) -> bool {
        match ty {
            syn::Type::Path(p) => {
                p.qself
                    .as_ref()
                    .is_some_and(|q| self.mentions_identity(&q.ty))
                    || p.path.segments.last().is_some_and(|s| {
                        let n = name(&s.ident);
                        is_type(&n)
                            || (n == "Self" && self.at.impl_ty.as_deref().is_some_and(is_type))
                    })
            }
            syn::Type::Group(g) => self.aliases_identity(&g.elem),
            syn::Type::Paren(p) => self.aliases_identity(&p.elem),
            _ => false,
        }
    }

    fn mentions_identity(&self, ty: &syn::Type) -> bool {
        let mut found = false;
        let mut mentions = Mentions {
            in_identity_impl: self.at.impl_ty.as_deref().is_some_and(is_type),
            found: &mut found,
        };
        syn::visit::Visit::visit_type(&mut mentions, ty);
        found
    }

    fn refuse(&mut self, what: &str) {
        let at = format!("{}: {what} in `{}`", self.file, self.owner());
        self.scan.refused.push(at);
    }

    /// The identity type a path's first segment names: the type itself, or
    /// `Self` inside an impl of one.
    fn named_type(&self, segment: &syn::PathSegment) -> Option<String> {
        let name = name(&segment.ident);
        if is_type(&name) {
            return Some(name);
        }
        (name == "Self")
            .then(|| self.at.impl_ty.clone())
            .flatten()
            .filter(|t| is_type(t))
    }

    fn rules_for_item(&mut self, item: &syn::Item) {
        use syn::Item as I;
        match item {
            I::Mod(m) => {
                if self.leaf {
                    self.refuse(&format!("child module `{}` of a defining module", m.ident));
                }
            }
            I::Use(u) => self.use_tree(&[], &u.tree),
            I::Type(t) => {
                if self.aliases_identity(&t.ty) {
                    self.refuse(&format!(
                        "type alias `{}` reaches an identity type",
                        t.ident
                    ));
                }
            }
            I::ExternCrate(e) => {
                if let Some((_, alias)) = &e.rename
                    && MACRO_ROOTS.contains(&name(alias).as_str())
                {
                    self.shadow(&format!(
                        "crate `{}` renamed to the trusted root `{alias}`",
                        e.ident
                    ));
                }
            }
            I::Macro(m) => {
                if let Some(ident) = &m.ident
                    && MACROS.contains(&name(ident).as_str())
                {
                    self.refuse(&format!(
                        "macro `{ident}` defined under a listed macro name"
                    ));
                }
            }
            _ => {}
        }
    }

    fn impl_rules(&mut self, block: &syn::ItemImpl) {
        if self.at.impl_ty.as_deref().is_some_and(is_type) && !test_only(&block.attrs) {
            self.near_fields = true;
        }
    }

    /// `prefix` is the path the tree is imported from, its first segment
    /// telling a std or tracing macro from a crate one.
    fn use_tree(&mut self, prefix: &[String], tree: &syn::UseTree) {
        match tree {
            syn::UseTree::Path(p) => {
                let mut deeper = prefix.to_vec();
                deeper.push(name(&p.ident));
                self.use_tree(&deeper, &p.tree);
            }
            syn::UseTree::Group(g) => {
                for inner in &g.items {
                    self.use_tree(prefix, inner);
                }
            }
            syn::UseTree::Rename(r) => {
                if MACRO_ROOTS.contains(&name(&r.rename).as_str()) {
                    self.shadow(&format!(
                        "`{}` renamed to the trusted root `{}`",
                        r.ident, r.rename
                    ));
                }
                if is_type(&name(&r.ident)) {
                    self.refuse(&format!("`{}` imported as `{}`", r.ident, r.rename));
                }
                if MACROS.contains(&name(&r.rename).as_str()) {
                    self.shadow(&format!(
                        "`{}` imported under the listed macro name `{}`",
                        r.ident, r.rename
                    ));
                }
            }
            syn::UseTree::Name(n) => {
                let from_std = prefix
                    .first()
                    .is_some_and(|root| MACRO_ROOTS.contains(&root.as_str()));
                if MACROS.contains(&name(&n.ident).as_str()) && !from_std {
                    self.shadow(&format!(
                        "listed macro name `{}` imported from `{}`",
                        n.ident,
                        prefix.join("::")
                    ));
                }
            }
            syn::UseTree::Glob(_) => {
                self.shadow(&format!("glob import from `{}`", prefix.join("::")));
            }
        }
    }
}

impl Rules for Visitor<'_> {
    fn at(&mut self) -> &mut OwnerStack {
        &mut self.at
    }

    fn item(&mut self, item: &syn::Item) {
        self.rules_for_item(item);
    }

    fn impl_entered(&mut self, block: &syn::ItemImpl) {
        self.impl_rules(block);
    }

    fn impl_item_type(&mut self, item: &syn::ImplItemType) {
        if self.aliases_identity(&item.ty) {
            self.refuse(&format!(
                "associated type `{}` aliases an identity type",
                item.ident
            ));
        }
    }

    fn trait_item_type(&mut self, item: &syn::TraitItemType) {
        if let Some((_, ty)) = &item.default
            && self.aliases_identity(ty)
        {
            self.refuse(&format!(
                "associated type `{}` aliases an identity type",
                item.ident
            ));
        }
    }

    fn expr_path(&mut self, path: &syn::ExprPath) {
        if let Some(q) = &path.qself
            && self.mentions_identity(&q.ty)
        {
            self.refuse("a qualified path to an identity type");
        }
        let segs: Vec<&syn::PathSegment> = path.path.segments.iter().collect();
        if let [.., ty, ctor] = segs[..]
            && path.qself.is_none()
            && let Some(ty) = self.named_type(ty)
        {
            let ctor = name(&ctor.ident);
            let listed = TYPES
                .iter()
                .any(|(t, ctors)| *t == ty && ctors.contains(&ctor.as_str()));
            if listed {
                self.count(&ctor);
            }
        }
    }

    fn expr_struct(&mut self, lit: &syn::ExprStruct) {
        if lit
            .path
            .segments
            .last()
            .and_then(|s| self.named_type(s))
            .is_some()
        {
            self.count("literal");
        }
    }

    fn macro_call(&mut self, mac: &syn::Macro) {
        let near_fields = self.leaf || self.at.impl_ty.as_deref().is_some_and(is_type);
        let segments: Vec<String> = mac.path.segments.iter().map(|s| name(&s.ident)).collect();
        let last = segments.last().cloned().unwrap_or_default();
        let trusted = MACROS.contains(&last.as_str())
            && match segments.as_slice() {
                [_] => true,
                [root, _] => MACRO_ROOTS.contains(&root.as_str()),
                _ => false,
            };
        if last == "include" || calls_include(mac) {
            // Refused for what it is; not also as an unlisted macro.
            self.refuse("`include!` reads in code the walk does not see");
        } else if near_fields && !trusted {
            self.refuse(&format!(
                "macro `{}!` near identity fields",
                path_text(&mac.path)
            ));
        }
        let in_impl = self.at.impl_ty.as_deref().is_some_and(is_type);
        if names_identity(mac, in_impl) {
            self.count("macro");
        }
    }
}

/// Hands each production file the shared walk reaches to [`scan_file`].
struct Files(Scan);

impl Sink for Files {
    fn file(&mut self, at: &Place, file: &syn::File) {
        scan_file(&at.file, file, &mut self.0);
        if LEAVES.contains(&at.file.as_str()) {
            let path = crate_root().join(&at.file);
            let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            let key = (at.file.clone(), "<file>".to_owned(), "file".to_owned());
            self.0.rows.insert(key, file_fingerprint(&bytes));
        }
    }
}

/// The scan of every production file of this crate.
pub(super) fn crate_scan() -> Scan {
    let mut files = Files(Scan::default());
    walk(crate_root(), &ROOTS, &mut files).expect("the walk reads every module");
    files.0
}

/// An identifier's name with any raw prefix removed: `r#checked` is `checked`.
pub(super) fn name(ident: &syn::Ident) -> String {
    syn::ext::IdentExt::unraw(ident).to_string()
}

/// The last identifier of a type written as a path (`a::B<C>` -> `B`).
pub(super) fn last_ident(ty: &syn::Type) -> Option<String> {
    match ty {
        syn::Type::Path(p) => p.path.segments.last().map(|s| name(&s.ident)),
        syn::Type::Group(g) => last_ident(&g.elem),
        syn::Type::Paren(p) => last_ident(&p.elem),
        _ => None,
    }
}

fn path_text(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|s| name(&s.ident))
        .collect::<Vec<_>>()
        .join("::")
}

/// The owner name an item gives the code inside it.
pub(super) fn item_name(item: &syn::Item) -> String {
    use syn::Item as I;
    match item {
        I::Const(i) => name(&i.ident),
        I::Enum(i) => name(&i.ident),
        I::ExternCrate(i) => name(&i.ident),
        I::Fn(i) => name(&i.sig.ident),
        I::Macro(i) => i.ident.as_ref().map_or_else(
            || format!("{}!", path_text(&i.mac.path)),
            ToString::to_string,
        ),
        I::Static(i) => name(&i.ident),
        I::Struct(i) => name(&i.ident),
        I::Trait(i) => name(&i.ident),
        I::TraitAlias(i) => name(&i.ident),
        I::Type(i) => name(&i.ident),
        I::Union(i) => name(&i.ident),
        _ => "<item>".to_owned(),
    }
}

/// Whether `ty` names an identity type anywhere in it (a generic argument,
/// a qualified path), or `Self` inside an impl of one.
struct Mentions<'a> {
    in_identity_impl: bool,
    found: &'a mut bool,
}

impl<'ast> syn::visit::Visit<'ast> for Mentions<'_> {
    fn visit_path_segment(&mut self, segment: &'ast syn::PathSegment) {
        let n = name(&segment.ident);
        if is_type(&n) || (self.in_identity_impl && n == "Self") {
            *self.found = true;
        }
        syn::visit::visit_path_segment(self, segment);
    }
}

/// Whether a macro's tokens hold an `include!` call, at any depth.
fn calls_include(mac: &syn::Macro) -> bool {
    let buffer = syn::buffer::TokenBuffer::new2(mac.tokens.clone());
    let mut stack = vec![buffer.begin()];
    while let Some(mut cursor) = stack.pop() {
        while !cursor.eof() {
            if let Some((ident, next)) = cursor.ident() {
                if name(&ident) == "include"
                    && next.punct().is_some_and(|(p, _)| p.as_char() == '!')
                {
                    return true;
                }
                cursor = next;
            } else if let Some((inside, _, _, next)) = cursor.any_group() {
                stack.push(inside);
                cursor = next;
            } else if let Some((_, next)) = cursor.token_tree() {
                cursor = next;
            } else {
                break;
            }
        }
    }
    false
}

/// Whether a macro's tokens name an identity type, or `Self` inside an impl
/// of one. Tokens inside groups are searched too.
fn names_identity(mac: &syn::Macro, in_impl: bool) -> bool {
    let buffer = syn::buffer::TokenBuffer::new2(mac.tokens.clone());
    let mut stack = vec![buffer.begin()];
    while let Some(mut cursor) = stack.pop() {
        while !cursor.eof() {
            if let Some((ident, next)) = cursor.ident() {
                let name = name(&ident);
                if is_type(&name) || (in_impl && name == "Self") {
                    return true;
                }
                cursor = next;
            } else if let Some((inside, _, _, next)) = cursor.any_group() {
                stack.push(inside);
                cursor = next;
            } else if let Some((_, next)) = cursor.token_tree() {
                cursor = next;
            } else {
                break;
            }
        }
    }
    false
}

/// The fingerprint of a defining module: a hash of its exact bytes, so any
/// edit to the file, whitespace and test sections included, is a reviewed row.
pub(super) fn file_fingerprint(bytes: &[u8]) -> String {
    hex::encode(<sha2::Sha256 as sha2::Digest>::digest(bytes))
}

/// (file, owner, kind) -> (value, the table file listing it).
type Listed = BTreeMap<(String, String, String), (String, String)>;

/// The reviewed rows (file, owner, kind, value, reason), and the malformed ones.
fn listed(table: &Table) -> (Listed, Vec<String>) {
    let mut rows = Listed::new();
    let mut bad = Vec::new();
    for (path, line) in table.rows() {
        let at = shown(path);
        let cols: Vec<&str> = line.split('\t').collect();
        let [file, owner, kind, value, reason] = cols[..] else {
            bad.push(format!("not five columns in {at}: {line}"));
            continue;
        };
        if reason.trim().is_empty() {
            bad.push(format!("no reason in {at}: {line}"));
        }
        let key = (file.to_owned(), owner.to_owned(), kind.to_owned());
        if let Some((_, earlier)) = rows.insert(key, (value.to_owned(), at.clone())) {
            bad.push(format!(
                "repeated key in {earlier} and {at}: {file}\t{owner}\t{kind}"
            ));
        }
    }
    (rows, bad)
}

/// What differs between a scan and the reviewed table: refused forms,
/// malformed rows, changed values, unlisted sites and stale rows.
pub(super) fn differences(found: &Scan, table: &Table, pin: &str) -> Vec<String> {
    let (want, bad) = listed(table);
    let mut wrong: Vec<String> = found.refused.clone();
    wrong.extend(bad);
    let mut add = Vec::new();
    for (key, value) in &found.rows {
        match want.get(key) {
            Some((listed, _)) if listed == value => {}
            Some((listed, at)) => wrong.push(format!(
                "{listed} -> {value}, review and edit this row in {at}: {}\t{}\t{}",
                key.0, key.1, key.2
            )),
            None => add.push(format!(
                "{}\t{}\t{}\t{value}\t<reason>",
                key.0, key.1, key.2
            )),
        }
    }
    for (key, (_, at)) in want.iter().filter(|(k, _)| !found.rows.contains_key(*k)) {
        wrong.push(format!(
            "stale, remove from {at}: {}\t{}\t{}",
            key.0, key.1, key.2
        ));
    }
    if !add.is_empty() {
        wrong.push(format!(
            "rows to add ({}; put these in your fragment {pin}.d/<ticket>.tsv):",
            add.len()
        ));
        wrong.extend(add);
    }
    wrong
}

// A child, so it reuses this scanner's walker and roots without widening them.
#[path = "own_store_mints.rs"]
mod own_store_mints;

#[path = "identity_sources_tests.rs"]
mod tests;
