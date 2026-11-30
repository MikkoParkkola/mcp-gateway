// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! W13's reader (the mechanism erratum, M1 to M4): every source parsed and
//! walked at any depth, with the owner names widened by every alias. W13
//! reads UNEXPANDED source: a surface made by any macro, `macro_rules`,
//! attribute or derive, is carried by review, not by W13 (the M3 limit).

use std::collections::BTreeSet;

use proc_macro2::{TokenStream, TokenTree};
use quote::ToTokens as _;
use syn::visit::Visit;

use crate::test_source_text::test_only;

/// The owner types, before aliases.
pub(super) const OWNERS: [&str; 3] = ["WipedBytes", "WipedText", "RawBytes"];

/// Whether any identifier in `tokens`, at any depth, is one of `names`. A
/// path matches by any segment, its last one included (M2).
pub(super) fn names_in(tokens: TokenStream, names: &BTreeSet<String>) -> bool {
    tokens.into_iter().any(|tree| match tree {
        TokenTree::Ident(ident) => names.contains(&ident.to_string()),
        TokenTree::Group(group) => names_in(group.stream(), names),
        _ => false,
    })
}

/// Whether `tokens`, at any depth, hold an identifier in `words`.
fn holds_word(tokens: TokenStream, words: &[&str]) -> bool {
    tokens.into_iter().any(|tree| match tree {
        TokenTree::Ident(ident) => words.contains(&ident.to_string().as_str()),
        TokenTree::Group(group) => holds_word(group.stream(), words),
        _ => false,
    })
}

/// The owner names (M2): the owners, plus every name a `use .. as` or a
/// `type` alias binds to one of them anywhere in `files`, followed to a
/// fixed point so an alias of an alias counts.
pub(super) fn owner_names(files: &[syn::File]) -> BTreeSet<String> {
    struct Aliases<'n> {
        names: &'n BTreeSet<String>,
        found: Vec<String>,
    }
    impl<'ast> Visit<'ast> for Aliases<'_> {
        fn visit_use_rename(&mut self, node: &'ast syn::UseRename) {
            if self.names.contains(&node.ident.to_string()) {
                self.found.push(node.rename.to_string());
            }
        }
        fn visit_item_type(&mut self, node: &'ast syn::ItemType) {
            if names_in(node.ty.to_token_stream(), self.names) {
                self.found.push(node.ident.to_string());
            }
            syn::visit::visit_item_type(self, node);
        }
    }
    let mut names: BTreeSet<String> = OWNERS.iter().map(|n| (*n).to_owned()).collect();
    loop {
        let mut aliases = Aliases {
            names: &names,
            found: Vec::new(),
        };
        for file in files {
            aliases.visit_file(file);
        }
        let before = names.len();
        let found = aliases.found;
        names.extend(found);
        if names.len() == before {
            return names;
        }
    }
}

/// A `macro_rules!` definition: its name and the SHA-256 of its printed
/// tokens.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct MacroDef {
    pub(super) name: String,
    pub(super) hash: String,
}

/// What one walk of a file found (M1), each entry a printed header or path.
#[derive(Default, Debug)]
pub(super) struct Found {
    /// (c): impls whose self type or trait path names an owner.
    pub(super) impls: Vec<String>,
    /// (a), the body limit: such impls inside a function body or block.
    pub(super) body_impls: Vec<String>,
    /// (f): unsafe blocks, fns, impls, traits and extern blocks naming one.
    pub(super) unsafes: Vec<String>,
    /// (b): child modules, `#[path]` attributes and includes.
    pub(super) children: Vec<String>,
    /// (b): a `use` that binds an include macro under another name.
    pub(super) include_renames: Vec<String>,
    /// (d): an allow or expect whose lint list holds `unsafe_code`.
    pub(super) unsafe_allows: Vec<String>,
    /// M3: `macro_rules!` definitions that can emit a dangerous form.
    pub(super) dangerous_defs: Vec<MacroDef>,
    /// M3: the name of every `macro_rules!` definition, so a call can be
    /// told local or from another crate.
    pub(super) macro_names: Vec<String>,
    /// M3: macro calls with an owner name among their tokens: (the macro's
    /// last path segment, whether the tokens also hold `impl` or `unsafe`).
    pub(super) owner_calls: Vec<(String, bool)>,
}

/// The tokens that make a `macro_rules!` body able to emit a W13 form (M3).
const DANGEROUS: [&str; 8] = [
    "impl", "unsafe", "include", "path", "allow", "expect", "type", "use",
];

struct Walker<'n> {
    names: &'n BTreeSet<String>,
    bodies: usize,
    found: Found,
}

impl Walker<'_> {
    fn names(&self, tokens: TokenStream) -> bool {
        names_in(tokens, self.names)
    }

    /// An unsafe item or block: recorded when it names an owner anywhere.
    fn unsafe_item(&mut self, what: &str, tokens: TokenStream) {
        if self.names(tokens.clone()) {
            self.found.unsafes.push(format!("{what}: {tokens}"));
        }
    }
}

/// The last segment of `path`, as text.
fn last(path: &syn::Path) -> String {
    path.segments
        .last()
        .map(|s| s.ident.to_string())
        .unwrap_or_default()
}

impl<'ast> Visit<'ast> for Walker<'_> {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if test_only(&node.attrs) {
            return;
        }
        self.found.children.push(format!("mod {}", node.ident));
        syn::visit::visit_item_mod(self, node);
    }

    fn visit_block(&mut self, node: &'ast syn::Block) {
        self.bodies += 1;
        syn::visit::visit_block(self, node);
        self.bodies -= 1;
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        if test_only(&node.attrs) {
            return;
        }
        let of = node
            .trait_
            .as_ref()
            .map(|(_, path, _)| path.to_token_stream());
        let mut header = node.self_ty.to_token_stream();
        header.extend(of.clone().unwrap_or_default());
        if self.names(header) {
            let text = format!(
                "impl {} for {}",
                of.unwrap_or_default(),
                node.self_ty.to_token_stream()
            );
            if self.bodies > 0 {
                self.found.body_impls.push(text.clone());
            }
            self.found.impls.push(text);
        }
        if node.unsafety.is_some() {
            self.unsafe_item("unsafe impl", node.to_token_stream());
        }
        syn::visit::visit_item_impl(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if test_only(&node.attrs) {
            return;
        }
        if node.sig.unsafety.is_some() {
            self.unsafe_item("unsafe fn", node.to_token_stream());
        }
        syn::visit::visit_item_fn(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if test_only(&node.attrs) {
            return;
        }
        if node.sig.unsafety.is_some() {
            self.unsafe_item("unsafe fn", node.to_token_stream());
        }
        syn::visit::visit_impl_item_fn(self, node);
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        if node.sig.unsafety.is_some() {
            self.unsafe_item("unsafe fn", node.to_token_stream());
        }
        syn::visit::visit_trait_item_fn(self, node);
    }

    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        if node.unsafety.is_some() {
            self.unsafe_item("unsafe trait", node.to_token_stream());
        }
        syn::visit::visit_item_trait(self, node);
    }

    fn visit_item_foreign_mod(&mut self, node: &'ast syn::ItemForeignMod) {
        // Every extern block is unsafe to declare; its items, `safe fn`
        // included, are judged together.
        self.unsafe_item("extern block", node.to_token_stream());
        syn::visit::visit_item_foreign_mod(self, node);
    }

    fn visit_expr_unsafe(&mut self, node: &'ast syn::ExprUnsafe) {
        self.unsafe_item("unsafe block", node.to_token_stream());
        syn::visit::visit_expr_unsafe(self, node);
    }

    fn visit_use_rename(&mut self, node: &'ast syn::UseRename) {
        if node.ident == "include" {
            let text = format!("{} as {}", node.ident, node.rename);
            self.found.include_renames.push(text);
        }
    }

    fn visit_attribute(&mut self, node: &'ast syn::Attribute) {
        let tokens = node.meta.to_token_stream();
        let path = last(node.path());
        let lint = matches!(path.as_str(), "allow" | "expect")
            || (path == "cfg_attr" && holds_word(tokens.clone(), &["allow", "expect"]));
        if lint && holds_word(tokens.clone(), &["unsafe_code"]) {
            self.found.unsafe_allows.push(tokens.to_string());
        }
        if path == "path" || (path == "cfg_attr" && holds_word(tokens.clone(), &["path"])) {
            self.found.children.push(format!("#[{tokens}]"));
        }
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        let name = last(&node.path);
        if name == "include" {
            let text = format!("{}!", node.path.to_token_stream());
            self.found.children.push(text);
        }
        if name != "macro_rules" && self.names(node.tokens.clone()) {
            let emits = holds_word(node.tokens.clone(), &["impl", "unsafe"]);
            self.found.owner_calls.push((name, emits));
        }
    }

    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        if test_only(&node.attrs) {
            return;
        }
        if last(&node.mac.path) == "macro_rules" {
            let body = node.mac.tokens.clone();
            let name = node
                .ident
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_default();
            self.found.macro_names.push(name.clone());
            if holds_word(body.clone(), &DANGEROUS) || self.names(body) {
                let hash = super::surface_hash(&node.to_token_stream().to_string());
                self.found.dangerous_defs.push(MacroDef { name, hash });
            }
        }
        syn::visit::visit_item_macro(self, node);
    }
}

/// Walk one parsed file with `names` (M1).
pub(super) fn walk(file: &syn::File, names: &BTreeSet<String>) -> Found {
    let mut walker = Walker {
        names,
        bodies: 0,
        found: Found::default(),
    };
    walker.visit_file(file);
    walker.found
}

/// One production source: its path from the crate root and its walk.
pub(super) struct Source {
    pub(super) key: String,
    pub(super) found: Found,
}

/// Whether `path` is test code by the crate's layout: a file named
/// `*tests.rs`, or one under a `tests` directory (the `#[cfg(test)] mod
/// tests;` children, for example config_reload/tests/).
fn is_test_file(path: &std::path::Path) -> bool {
    path.to_string_lossy().ends_with("tests.rs")
        || path.components().any(|part| part.as_os_str() == "tests")
}

/// Every production source under src (test files skipped, `is_test_file`),
/// parsed once and walked with the whole crate's owner names (M2).
pub(super) fn crate_walk() -> &'static [Source] {
    static WALK: std::sync::OnceLock<Vec<Source>> = std::sync::OnceLock::new();
    WALK.get_or_init(|| {
        let root = super::crate_root();
        let mut paths = Vec::new();
        crate::test_source_files::rust_files(&root.join("src"), &mut paths);
        paths.sort();
        let (keys, files): (Vec<String>, Vec<syn::File>) = paths
            .into_iter()
            .filter(|path| !is_test_file(path.strip_prefix(&root).unwrap_or(path)))
            .map(|path| {
                let key = path
                    .strip_prefix(&root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                let text = super::read(&path);
                let file = syn::parse_file(&text).unwrap_or_else(|e| panic!("{key} parses: {e}"));
                (key, file)
            })
            .unzip();
        let names = owner_names(&files);
        keys.into_iter()
            .zip(&files)
            .map(|(key, file)| Source {
                key,
                found: walk(file, &names),
            })
            .collect()
    })
}

/// The reviewed `macro_rules!` definitions that can emit a W13 form (M3):
/// (file, name, SHA-256 of the printed definition). A new one, or an edit to
/// one, fails W13 until this list changes in the same PR.
const LISTED: &[(&str, &str, &str)] = &[
    (
        "src/cli/stdout.rs",
        "print",
        "a7bcea005f50c614861a7d15c863ff9f28d6f84f056ea78e33beef5a8f5c929d",
    ),
    (
        "src/cli/stdout.rs",
        "println",
        "2f86d0d57387448a244b22536357115821af1b7526e7454d538e9a4e6dbcaaf8",
    ),
    (
        "src/gateway/meta_mcp/dispatch_names.rs",
        "meta_arms",
        "f048ad43ed86e17253c5c32a5aef3536e8d57f72e008ce4d351bff6f775b217f",
    ),
    (
        "src/gateway/outbound/reads_token_probe.rs",
        "later",
        "011fed40401d0a7ac7fa47d42093f2050fe0fe2f7a4c3106772623c4a753c124",
    ),
    (
        "src/gateway/routes.rs",
        "owned_routes",
        "1f429879aa315224e3a6b44de09d2a878d5b0267ec7dddb29f7784daaccd9b2c",
    ),
    (
        "src/yaml/number.rs",
        "from_int",
        "84e82ba397e21edcfd216a37a67fd36bf72f447e292c06e66ba2ddd8cdf6762a",
    ),
    (
        "src/yaml/value.rs",
        "from_number",
        "eddf736d7e885928286c67c6d47970771c203ecf96b61fb00d48038172d38247",
    ),
    (
        "src/yaml/value.rs",
        "index_by_key",
        "f0c3b6dd02e75aa8ce40cd7f7e93ea2f7105052740e6aa623631f470a12d5ff9",
    ),
];

/// Owner-bearing calls of a listed or another crate's macro that review
/// permitted: (file, macro, reason).
const PERMITTED_CALLS: &[(&str, &str, &str)] = &[];

/// M3's call rule over one file's walk: the calls with an owner name among
/// their tokens that fail. One that also holds `impl` or `unsafe` always
/// fails; one of a listed macro, or of a macro no file defines (another
/// crate's), fails unless it is permitted.
pub(super) fn refused_calls(
    key: &str,
    found: &Found,
    local: &BTreeSet<String>,
    listed: &BTreeSet<String>,
) -> Vec<String> {
    let permitted = |name: &str| {
        PERMITTED_CALLS
            .iter()
            .any(|(f, m, _)| *f == key && *m == name)
    };
    found
        .owner_calls
        .iter()
        .filter(|(name, emits)| {
            *emits || (!permitted(name) && (listed.contains(name) || !local.contains(name)))
        })
        .map(|(name, emits)| format!("{key}: {name}! (impl or unsafe: {emits})"))
        .collect()
}

pub(super) fn owner_source() -> &'static Found {
    let sources = crate_walk();
    &sources
        .iter()
        .find(|source| source.key == super::OWNER_FILE)
        .expect("the owner file is walked")
        .found
}

fn other_sources() -> impl Iterator<Item = &'static Source> {
    crate_walk()
        .iter()
        .filter(|source| source.key != super::OWNER_FILE)
}

/// Each entry of `pick` over the other sources, keyed by file.
pub(super) fn elsewhere(pick: impl Fn(&Found) -> &Vec<String>) -> Vec<String> {
    other_sources()
        .flat_map(|source| {
            pick(&source.found)
                .iter()
                .map(|hit| format!("{}: {hit}", source.key))
        })
        .collect()
}

/// Each entry of `pick` over every source, the owner file's included.
pub(super) fn everywhere(pick: impl Fn(&Found) -> &Vec<String>) -> Vec<String> {
    crate_walk()
        .iter()
        .flat_map(|source| {
            pick(&source.found)
                .iter()
                .map(|hit| format!("{}: {hit}", source.key))
        })
        .collect()
}

/// Whether `attr` is an inner `forbid` whose lint list holds `unsafe_code`.
pub(super) fn forbids_unsafe(attr: &syn::Attribute) -> bool {
    matches!(attr.style, syn::AttrStyle::Inner(_))
        && last(attr.path()) == "forbid"
        && holds_word(attr.meta.to_token_stream(), &["unsafe_code"])
}

/// M3, the definitions: every `macro_rules!` able to emit a W13 form, at
/// its file and with its definition's hash, is exactly the reviewed list.
/// On a miss the list as it should read is printed, for review.
#[test]
fn w13_m3_listed_macros_are_the_reviewed_ones() {
    let mut found: Vec<(String, String, String)> = crate_walk()
        .iter()
        .flat_map(|source| {
            source
                .found
                .dangerous_defs
                .iter()
                .map(|def| (source.key.clone(), def.name.clone(), def.hash.clone()))
        })
        .collect();
    found.sort();
    let mut listed: Vec<(String, String, String)> = LISTED
        .iter()
        .map(|(file, name, hash)| ((*file).to_owned(), (*name).to_owned(), (*hash).to_owned()))
        .collect();
    listed.sort();
    let printed: String = found
        .iter()
        .map(|(file, name, hash)| format!("    (\"{file}\", \"{name}\", \"{hash}\"),\n"))
        .collect();
    assert!(
        found == listed,
        "the macro list changed; as found:\n{printed}"
    );
}

/// M3, the calls: outside the owner file, no call of a listed macro or of
/// another crate's macro carries an owner name unless permitted, and no
/// call carries an owner name beside `impl` or `unsafe`.
#[test]
fn w13_m3_no_owner_call_of_a_listed_or_foreign_macro() {
    let local: BTreeSet<String> = crate_walk()
        .iter()
        .flat_map(|source| source.found.macro_names.iter().cloned())
        .collect();
    let listed: BTreeSet<String> = LISTED
        .iter()
        .map(|(_, name, _)| (*name).to_owned())
        .collect();
    let refused: Vec<String> = other_sources()
        .flat_map(|source| refused_calls(&source.key, &source.found, &local, &listed))
        .collect();
    assert!(
        refused.is_empty(),
        "owner-bearing macro calls: {refused:#?}"
    );
}
