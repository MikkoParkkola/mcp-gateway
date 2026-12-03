// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! N1: the own-store read-back token is built in exactly two places, the two
//! read-back methods in the events records module, and nowhere else.
//!
//! Outside that module its private field already stops every construction,
//! so this pin guards the inside. Each production construction expression is
//! counted under its owner (`Type::fn` inside an impl, the item's own name
//! elsewhere). Refused on sight, whatever the count: a type alias or a
//! renamed import reaching the token, any impl of it (trait or inherent, so
//! no `From` or `Default` either), a derive on it, a macro in the records
//! module that is not on its trusted list or whose tokens name it or its
//! field, a macro of a trusted std name brought in from anywhere but std, a
//! `#[path]` child of records, and an `allow` or `expect` of `unsafe_code` in
//! a file that names it.
//!
//! A macro that pastes the name together from pieces can no longer run in
//! records unless someone adds it to the trusted list, a reviewed change.

use super::super::{
    packaged::crate_root,
    scan::{Place, Sink, walk},
};
use super::{OwnerStack, ROOTS, Rules, Walker, name, path_text};

/// The token this pin is about, and the field that seals it.
const TOKEN: &str = "ReadFromOwnStore";
const FIELD: &str = "_sealed";

/// The one file allowed to build it, and the two owners there.
const HOME: &str = "src/events/records.rs";
const OWNERS: [&str; 2] = ["StoredIdentity::verified", "LiveBinding::oidc_identity"];

/// Derives the design lets a source token carry: none. Design r3 3.1 rules out
/// Clone, Default and Deserialize, and r4 R2 adds Copy and Debug.
const ALLOWED_DERIVES: [&str; 0] = [];

/// Erratum A3.1, narrowed by the lead (confirm 3): records may invoke these
/// std macros only by a std, core or alloc path (`std::format!`,
/// `core::matches!`), never bare, so a `macro_rules!` inherited or emitted
/// under the bare name cannot stand in for one. Anywhere in the crate,
/// importing a macro under one of these names from elsewhere is still
/// refused, whatever the import form.
const STD_TRUSTED: [&str; 2] = ["format", "matches"];
const STD_ROOTS: [&str; 3] = ["std", "core", "alloc"];
/// Trusted only when invoked by exactly this path.
const PATH_TRUSTED: [&str; 1] = ["tracing::warn"];
/// Crate macros records may invoke, each with the sha256 of its definition's
/// tokens: none today. Editing one changes its hash, a reviewed row change.
const CRATE_TRUSTED: [(&str, &str); 0] = [];

/// What one scan found: every construction as (file, owner), and every form
/// refused outright.
#[derive(Default, Debug)]
struct Mints {
    built: Vec<(String, String)>,
    refused: Vec<String>,
}

struct Visitor<'a> {
    file: &'a str,
    /// The records module or a file below it: where a macro could reach the
    /// field.
    home: bool,
    at: OwnerStack,
    mints: &'a mut Mints,
}

impl Visitor<'_> {
    /// Record a form N1 refuses on sight, with the file and owner it sits in.
    fn reject(&mut self, form: &str) {
        let line = format!("{} [{}]: {form}", self.file, self.at.owner());
        self.mints.refused.push(line);
    }

    fn inside_token_impl(&self) -> bool {
        self.at.impl_ty.as_deref() == Some(TOKEN)
    }

    /// A path segment is the token when it spells the name, or is `Self`
    /// within one of the token's own impls.
    fn spells_token(&self, segment: &syn::PathSegment) -> bool {
        let word = name(&segment.ident);
        word == TOKEN || (word == "Self" && self.inside_token_impl())
    }

    /// Whether any path inside `ty` (generic arguments and projections
    /// included) spells the token.
    fn type_reaches_token(&self, ty: &syn::Type) -> bool {
        let mut seen = SpellsToken {
            in_token_impl: self.inside_token_impl(),
            hit: false,
        };
        syn::visit::Visit::visit_type(&mut seen, ty);
        seen.hit
    }
}

/// Finds the token's name anywhere in a type.
struct SpellsToken {
    in_token_impl: bool,
    hit: bool,
}

impl<'ast> syn::visit::Visit<'ast> for SpellsToken {
    fn visit_path_segment(&mut self, segment: &'ast syn::PathSegment) {
        let word = name(&segment.ident);
        if word == TOKEN || (self.in_token_impl && word == "Self") {
            self.hit = true;
        }
        syn::visit::visit_path_segment(self, segment);
    }
}

impl Rules for Visitor<'_> {
    fn at(&mut self) -> &mut OwnerStack {
        &mut self.at
    }

    /// Aliases, renamed imports and derives are judged where they are
    /// declared, before the walk goes inside.
    fn item(&mut self, item: &syn::Item) {
        match item {
            syn::Item::Type(alias) if self.type_reaches_token(&alias.ty) => {
                self.reject(&format!("`type {}` stands for the token", alias.ident));
            }
            syn::Item::Use(import) => self.check_import(&[], &import.tree),
            syn::Item::Struct(def) if name(&def.ident) == TOKEN => {
                let derived: Vec<String> = super::super::scan::derives_in(&def.attrs)
                    .into_iter()
                    .filter(|word| !ALLOWED_DERIVES.contains(&word.as_str()))
                    .collect();
                if !derived.is_empty() {
                    self.reject(&format!("the token carries derives {derived:?}"));
                }
            }
            syn::Item::Macro(def) => self.check_macro_definition(def),
            syn::Item::ExternCrate(krate) => self.check_extern_crate(krate),
            syn::Item::Mod(module) if self.home && trusted_root(&name(&module.ident)) => {
                self.reject(&format!(
                    "module `{}` in records shadows a root",
                    module.ident
                ));
            }
            syn::Item::Mod(module) if self.home && redirected(&module.attrs) => {
                self.reject(&format!(
                    "child module `{}` of records loaded from a #[path]",
                    module.ident
                ));
            }
            _ => {}
        }
    }

    /// No impl of the token at all: an inherent one could add a minting
    /// method, and a trait one (`From`, `Default`, ...) a minting conversion.
    fn impl_entered(&mut self, block: &syn::ItemImpl) {
        if !self.inside_token_impl() {
            return;
        }
        let kind = block
            .trait_
            .as_ref()
            .map_or_else(|| "inherent".to_owned(), |(_, path, _)| path_text(path));
        self.reject(&format!("an impl of the token ({kind})"));
    }

    fn impl_item_type(&mut self, item: &syn::ImplItemType) {
        if self.type_reaches_token(&item.ty) {
            self.reject(&format!(
                "associated `type {}` stands for the token",
                item.ident
            ));
        }
    }

    /// Every struct expression that builds the token, in any spelling the
    /// parser sees (qualified, `Self`, inside parentheses, with `..base`),
    /// counts once under the owner it sits in.
    fn expr_struct(&mut self, lit: &syn::ExprStruct) {
        if lit
            .path
            .segments
            .last()
            .is_some_and(|s| self.spells_token(s))
        {
            let at = (self.file.to_owned(), self.at.owner());
            self.mints.built.push(at);
        }
    }

    /// In the records module a macro could expand to a construction the
    /// count never sees. Every invocation there must be on the trusted list
    /// (A3.1), and the tokens of every one, trusted or not, must not hold the
    /// token's name or its field.
    fn macro_call(&mut self, mac: &syn::Macro) {
        if !self.home {
            return;
        }
        if !trusted_invocation(&mac.path) {
            self.reject(&format!(
                "macro `{}!` is not on records' trusted list",
                path_text(&mac.path)
            ));
        }
        for inner in nested_calls(&mac.tokens) {
            if !trusted_words(&inner) {
                self.reject(&format!(
                    "macro `{}!` inside `{}!` is not on records' trusted list",
                    inner.join("::"),
                    path_text(&mac.path)
                ));
            }
        }
        // A macro's tokens are opaque to the item checks, so an import, module
        // or extern crate written inside them could rebind a trusted name
        // unseen: none is allowed there.
        for keyword in binding_keywords(&mac.tokens) {
            self.reject(&format!(
                "`{keyword}` inside `{}!`, where N1 cannot judge it",
                path_text(&mac.path)
            ));
        }
        let text = mac.tokens.to_string();
        if text.contains(TOKEN) || text.contains(FIELD) {
            self.reject(&format!(
                "macro `{}!` writes the token or its field",
                path_text(&mac.path)
            ));
        }
    }
}

impl Visitor<'_> {
    /// Imports, judged with `from`, the path walked so far. A rename of the
    /// token hides its constructions from the count. Under the resolution
    /// rule (A3.1) a trusted std name may come only from std, core or alloc,
    /// by a plain or a renaming import; and in records a glob from anywhere
    /// else, or a rename onto a root a trusted path starts with, is refused.
    fn check_import(&mut self, from: &[String], tree: &syn::UseTree) {
        let std_root = from
            .first()
            .is_some_and(|r| STD_ROOTS.contains(&r.as_str()));
        match tree {
            syn::UseTree::Path(step) => {
                let mut longer = from.to_vec();
                longer.push(name(&step.ident));
                self.check_import(&longer, &step.tree);
            }
            syn::UseTree::Group(group) => {
                for inner in &group.items {
                    self.check_import(from, inner);
                }
            }
            syn::UseTree::Rename(r) => {
                let (was, now) = (bound(&r.ident, from), name(&r.rename));
                if was == TOKEN {
                    self.reject(&format!("the token imported as `{now}`"));
                }
                if STD_TRUSTED.contains(&now.as_str()) && !(std_root && was == now) {
                    self.reject(&format!(
                        "`{was}` from `{}` imported as the trusted std name `{now}`",
                        from.join("::")
                    ));
                }
                if self.home && trusted_root(&now) {
                    self.reject(&format!("`{was}` imported as the root `{now}`"));
                }
            }
            syn::UseTree::Name(n) => {
                let word = bound(&n.ident, from);
                if STD_TRUSTED.contains(&word.as_str()) && !std_root {
                    self.reject(&format!(
                        "the trusted std name `{word}` imported from `{}`",
                        from.join("::")
                    ));
                }
                if self.home && trusted_root(&word) {
                    self.reject(&format!(
                        "the root `{word}` bound in records by an import from `{}`",
                        from.join("::")
                    ));
                }
            }
            syn::UseTree::Glob(_) if self.home && !std_root => {
                self.reject(&format!(
                    "glob import from `{}` in records",
                    from.join("::")
                ));
            }
            syn::UseTree::Glob(_) => {}
        }
    }

    /// A `macro_rules!` under a trusted std name would stand in for std
    /// anywhere it is in scope. A listed crate macro must match its pinned
    /// hash, and its body must not write the token or its field.
    fn check_macro_definition(&mut self, def: &syn::ItemMacro) {
        let Some(ident) = &def.ident else {
            return;
        };
        let word = name(ident);
        if STD_TRUSTED.contains(&word.as_str()) {
            self.reject(&format!("`macro_rules! {word}` takes a trusted std name"));
        }
        if CRATE_TRUSTED.iter().any(|(listed, _)| *listed == word) {
            let body = def.mac.tokens.to_string();
            if body.contains(TOKEN) || body.contains(FIELD) {
                self.reject(&format!("trusted crate macro `{word}` writes the token"));
            }
        }
        if let Some(drift) = crate_macro_drift(&CRATE_TRUSTED, &word, &def.mac) {
            self.reject(&drift);
        }
    }

    /// `#[macro_use] extern crate` brings every macro of that crate in under
    /// its own names, so outside std, core and alloc it is refused; renaming
    /// a crate onto a trusted root would redirect a trusted path.
    fn check_extern_crate(&mut self, krate: &syn::ItemExternCrate) {
        let word = name(&krate.ident);
        let macro_use = krate
            .attrs
            .iter()
            .any(|a| applies(&a.meta, &mut |m| m.path().is_ident("macro_use")));
        if macro_use && !STD_ROOTS.contains(&word.as_str()) {
            self.reject(&format!("`#[macro_use] extern crate {word}`"));
        }
        if let Some((_, alias)) = &krate.rename
            && trusted_root(&name(alias))
        {
            self.reject(&format!("crate `{word}` renamed to the root `{alias}`"));
        }
    }
}

/// The name an import leaf binds: its own, or for `self` (as in
/// `use a::tracing::{self};`) the segment it stands for.
fn bound(ident: &syn::Ident, from: &[String]) -> String {
    let word = name(ident);
    if word == "self" {
        return from.last().cloned().unwrap_or(word);
    }
    word
}

/// A root a trusted macro path starts with, or a std root.
fn trusted_root(word: &str) -> bool {
    STD_ROOTS.contains(&word)
        || PATH_TRUSTED
            .iter()
            .any(|p| p.split("::").next() == Some(word))
}

/// The item keywords that bind a name (`use`, `mod`, `extern`) anywhere in
/// `tokens`, at any depth. String literals are their own tokens, so a word
/// inside one is not seen.
fn binding_keywords(tokens: &proc_macro2::TokenStream) -> Vec<String> {
    let mut found = Vec::new();
    for tree in tokens.clone() {
        match tree {
            proc_macro2::TokenTree::Group(group) => found.extend(binding_keywords(&group.stream())),
            proc_macro2::TokenTree::Ident(word)
                if ["use", "mod", "extern"].iter().any(|k| word == k) =>
            {
                found.push(word.to_string());
            }
            _ => {}
        }
    }
    found
}

/// Every macro call written inside `tokens`, at any depth of nesting, as its
/// path segments: a name (with any `a::b::` before it), a lone `!`, then a
/// delimited group. `a != b` is no call: its `!` is joined to the `=`.
fn nested_calls(tokens: &proc_macro2::TokenStream) -> Vec<Vec<String>> {
    use proc_macro2::{Spacing, TokenTree};
    let trees: Vec<TokenTree> = tokens.clone().into_iter().collect();
    let mut calls = Vec::new();
    for (i, tree) in trees.iter().enumerate() {
        if let TokenTree::Group(group) = tree {
            calls.extend(nested_calls(&group.stream()));
        }
        let (Some(TokenTree::Ident(last)), Some(TokenTree::Punct(bang)), Some(TokenTree::Group(_))) =
            (trees.get(i), trees.get(i + 1), trees.get(i + 2))
        else {
            continue;
        };
        if bang.as_char() != '!' || bang.spacing() != Spacing::Alone {
            continue;
        }
        let mut words = vec![last.to_string()];
        let mut at = i;
        while at >= 3 {
            let colons = |t: &TokenTree| matches!(t, TokenTree::Punct(p) if p.as_char() == ':');
            match (&trees[at - 3], &trees[at - 2], &trees[at - 1]) {
                (TokenTree::Ident(seg), a, b) if colons(a) && colons(b) => {
                    words.insert(0, seg.to_string());
                    at -= 3;
                }
                _ => break,
            }
        }
        calls.push(words);
    }
    calls
}

/// Whether records may invoke the macro at `path` (A3.1).
fn trusted_invocation(path: &syn::Path) -> bool {
    let words: Vec<String> = path.segments.iter().map(|s| name(&s.ident)).collect();
    trusted_words(&words)
}

/// The trusted-list rule on a macro path given as its segments.
fn trusted_words(words: &[String]) -> bool {
    let listed = match words {
        // A bare name is trusted only for a hash-pinned crate macro; a std
        // macro must carry its std, core or alloc path.
        [one] => CRATE_TRUSTED.iter().any(|(c, _)| *c == one.as_str()),
        [root, one] => STD_ROOTS.contains(&root.as_str()) && STD_TRUSTED.contains(&one.as_str()),
        _ => false,
    };
    listed || PATH_TRUSTED.contains(&words.join("::").as_str())
}

/// A listed crate macro whose definition no longer matches its pinned hash.
fn crate_macro_drift(list: &[(&str, &str)], word: &str, mac: &syn::Macro) -> Option<String> {
    let (_, pinned) = list.iter().find(|(listed, _)| *listed == word)?;
    let now = super::file_fingerprint(mac.tokens.to_string().as_bytes());
    (now != *pinned)
        .then(|| format!("trusted crate macro `{word}` changed: pinned {pinned}, now {now}"))
}

/// A `#[path]` on a module, bare or under any depth of `cfg_attr` (A3.2).
fn redirected(attrs: &[syn::Attribute]) -> bool {
    attrs
        .iter()
        .any(|a| applies(&a.meta, &mut |m| m.path().is_ident("path")))
}

/// Whether `meta`, or an attribute it applies through `cfg_attr` (nested at
/// any depth, several attributes per `cfg_attr`), satisfies `test`. The
/// condition, a `cfg_attr`'s first entry, is not an attribute and is skipped.
fn applies(meta: &syn::Meta, test: &mut dyn FnMut(&syn::Meta) -> bool) -> bool {
    if test(meta) {
        return true;
    }
    let syn::Meta::List(list) = meta else {
        return false;
    };
    if !list.path.is_ident("cfg_attr") {
        return false;
    }
    let parser = syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated;
    // A `cfg_attr` N1 cannot read counts as applying the attribute: rustc may
    // still apply it, so a parse miss must fail the pin, not pass it.
    list.parse_args_with(parser).map_or(true, |entries| {
        entries.iter().skip(1).any(|inner| applies(inner, test))
    })
}

/// Scan one production file: `file` is relative to the crate root and
/// `text` is its source, which decides whether the file names the token.
fn scan_file(file: &str, text: &str, parsed: &syn::File, mints: &mut Mints) {
    {
        let mut visitor = Visitor {
            file,
            home: file == HOME || file.starts_with("src/events/records/"),
            at: OwnerStack::default(),
            mints: &mut *mints,
        };
        Walker(&mut visitor).items(&parsed.items);
    }
    // The crate denies unsafe code, but a deny can be lifted locally; in a
    // file that names the token, lifting it could conjure one from bytes.
    if text.contains(TOKEN) {
        let mut lifted = UnsafeLifted(Vec::new());
        syn::visit::Visit::visit_file(&mut lifted, parsed);
        for lint in lifted.0 {
            mints.refused.push(format!(
                "{file}: `{lint}(unsafe_code)` in a file that names the token"
            ));
        }
    }
}

/// Every attribute in a file that lifts `unsafe_code`: an `allow` or `expect`
/// naming it, bare or applied through `cfg_attr` at any depth.
struct UnsafeLifted(Vec<String>);

impl<'ast> syn::visit::Visit<'ast> for UnsafeLifted {
    fn visit_attribute(&mut self, attr: &'ast syn::Attribute) {
        let mut lint = None;
        let lifted = applies(&attr.meta, &mut |m| {
            let lifting = (m.path().is_ident("allow") || m.path().is_ident("expect"))
                && m.require_list().is_ok_and(|l| {
                    l.tokens.clone().into_iter().any(
                        |t| matches!(&t, proc_macro2::TokenTree::Ident(i) if i == "unsafe_code"),
                    )
                });
            if lifting {
                lint = Some(path_text(m.path()));
            }
            lifting
        });
        if let Some(lint) = lint {
            self.0.push(lint);
        } else if lifted {
            // A cfg_attr N1 could not read: refused as if it lifted the ban.
            self.0.push("cfg_attr".to_owned());
        }
        syn::visit::visit_attribute(self, attr);
    }
}

/// Feeds each production file the shared walk reaches to [`scan_file`].
struct Files(Mints);

impl Sink for Files {
    fn file(&mut self, at: &Place, parsed: &syn::File) {
        let path = crate_root().join(&at.file);
        let text =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        scan_file(&at.file, &text, parsed, &mut self.0);
    }
}

/// Every construction and refused form in this crate's production code.
fn crate_mints() -> Mints {
    let mut files = Files(Mints::default());
    walk(crate_root(), &ROOTS, &mut files).expect("the walk reads every module");
    files.0
}

/// N1's verdict on a scan: each refused form, each construction anywhere
/// but the two owners, and each owner that does not build the token exactly
/// once. Empty means the boundary holds.
fn problems(mints: &Mints) -> Vec<String> {
    let mut out = mints.refused.clone();
    for (file, owner) in &mints.built {
        if file != HOME || !OWNERS.contains(&owner.as_str()) {
            out.push(format!(
                "{file}: the token is built in `{owner}`, outside {OWNERS:?}"
            ));
        }
    }
    for owner in OWNERS {
        let times = mints
            .built
            .iter()
            .filter(|(file, at)| file == HOME && at == owner)
            .count();
        if times != 1 {
            out.push(format!(
                "{HOME}: `{owner}` builds the token {times} times, not once"
            ));
        }
    }
    out
}

#[path = "own_store_mints_tests.rs"]
mod tests;
