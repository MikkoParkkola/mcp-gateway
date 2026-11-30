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
//! module whose tokens name it or its field, and an `allow` or `expect` of
//! `unsafe_code` in a file that names it.
//!
//! Boundary: a macro that pastes the name together from pieces never writes
//! either word, so it is invisible here; review carries that case, and the
//! private field confines it to the records module.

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
            syn::Item::Use(import) => self.check_import(&import.tree),
            syn::Item::Struct(def) if name(&def.ident) == TOKEN => {
                let derived: Vec<String> = super::super::scan::derives_in(&def.attrs)
                    .into_iter()
                    .filter(|word| !ALLOWED_DERIVES.contains(&word.as_str()))
                    .collect();
                if !derived.is_empty() {
                    self.reject(&format!("the token carries derives {derived:?}"));
                }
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
    /// count never sees, so one whose tokens hold the token's name or its
    /// field is refused there.
    fn macro_call(&mut self, mac: &syn::Macro) {
        let text = mac.tokens.to_string();
        if self.home && (text.contains(TOKEN) || text.contains(FIELD)) {
            self.reject(&format!(
                "macro `{}!` writes the token or its field",
                path_text(&mac.path)
            ));
        }
    }
}

impl Visitor<'_> {
    /// A `use .. as` that renames the token would hide its constructions
    /// from the count, so it is refused.
    fn check_import(&mut self, tree: &syn::UseTree) {
        match tree {
            syn::UseTree::Path(step) => self.check_import(&step.tree),
            syn::UseTree::Group(group) => {
                for inner in &group.items {
                    self.check_import(inner);
                }
            }
            syn::UseTree::Rename(r) if name(&r.ident) == TOKEN => {
                self.reject(&format!("the token imported as `{}`", r.rename));
            }
            _ => {}
        }
    }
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
/// naming it, bare or inside a `cfg_attr`.
struct UnsafeLifted(Vec<String>);

impl<'ast> syn::visit::Visit<'ast> for UnsafeLifted {
    fn visit_attribute(&mut self, attr: &'ast syn::Attribute) {
        let lint = path_text(attr.path());
        if let syn::Meta::List(list) = &attr.meta {
            let words = list.tokens.to_string();
            let lifts = match lint.as_str() {
                "allow" | "expect" => true,
                "cfg_attr" => words.contains("allow") || words.contains("expect"),
                _ => false,
            };
            if lifts && words.contains("unsafe_code") {
                self.0.push(lint);
            }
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
