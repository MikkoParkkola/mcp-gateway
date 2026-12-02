// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Row W6: every place an owner's bytes are borrowed is on a reviewed list.
//! A borrow is a written call of `expose_bytes` or `expose_str`; each one in
//! production code, outside the owner file, is counted by file and function
//! and must match `wiped_bytes_borrow_sites.tsv`, where each entry carries
//! its class. The token anywhere else (a method passed as a value, inside a
//! `macro_rules!` body) fails, and so does code brought in from outside the
//! scanned text (`include!`, a `#[path]` leaving src).

use std::collections::BTreeMap;
use std::path::Path;

use quote::ToTokens as _;
use syn::visit::Visit;

use crate::test_source_text::test_only;

/// Row W8's builder scan (M18, D5b PR 3a), on this file's walk. In the
/// writer's code that holds the file's text, every call that builds or
/// copies a string is counted per function and kind, and must match
/// `wiped_bytes_builder_sites.tsv`. A plain `String` grown and then wrapped
/// in an owner passes every wipe probe; this count is what sees it. It finds
/// the forms named here, in the code it enrols; a later form is a new entry.
mod builder {
    use std::collections::BTreeMap;

    use quote::ToTokens as _;

    use super::Scan;

    const METHODS: [&str; 10] = [
        "to_string",
        "to_owned",
        "clone",
        "cloned",
        "push_str",
        "join",
        "concat",
        "read_to_string",
        "read_to_end",
        "collect",
    ];
    const NEW_STRING: [&str; 4] = ["new", "with_capacity", "from", "from_utf8"];
    const MACROS: [&str; 3] = ["format", "write", "writeln"];
    const CLASSES: [&str; 6] = [
        "OWNER",
        "MESSAGE",
        "NAME",
        "NONTEXT",
        "TRANSITIONAL",
        "TREE",
    ];

    impl Scan<'_> {
        /// One builder site of kind `token`; `args` are read with W6's own
        /// token walk only to learn whether they borrow an owner, and what
        /// that walk counted or refused is put back.
        fn record(&mut self, token: &str, args: proc_macro2::TokenStream) {
            let at = self.fns.last().cloned().unwrap_or_else(|| "-".to_owned());
            let key = format!("{at}\t{token}");
            let (sites, refused) = (self.sites.by_fn.clone(), self.sites.refused.len());
            self.tokens(args);
            if self.sites.by_fn != sites {
                self.sites.pasted.push(key.clone());
            }
            self.sites.by_fn = sites;
            self.sites.refused.truncate(refused);
            *self.sites.builders.entry(key).or_default() += 1;
        }

        pub(super) fn builder_method(&mut self, node: &syn::ExprMethodCall) {
            let name = node.method.to_string();
            if METHODS.contains(&name.as_str()) {
                self.record(&name, node.args.to_token_stream());
            }
        }

        pub(super) fn builder_call(&mut self, node: &syn::ExprCall) {
            let syn::Expr::Path(callee) = &*node.func else {
                return;
            };
            let names: Vec<String> = callee
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect();
            let token = match names.as_slice() {
                [.., ty, f] if ty == "String" && NEW_STRING.contains(&f.as_str()) => {
                    format!("String::{f}")
                }
                [_, .., f] if f == "to_string" => "fn to_string".to_owned(),
                // A method named by its path (`Read::read_to_end(r, ..)`,
                // `Clone::clone(&t)`) counts as its method form does.
                [_, .., f] if METHODS.contains(&f.as_str()) => f.clone(),
                _ => return,
            };
            self.record(&token, node.args.to_token_stream());
        }

        pub(super) fn builder_macro(
            &mut self,
            name: Option<&str>,
            tokens: &proc_macro2::TokenStream,
        ) {
            if let Some(name) = name.filter(|n| MACROS.contains(n)) {
                self.record(&format!("{name}!"), tokens.clone());
            }
        }
    }

    /// The code PR 3a enrols: whole files, and single functions of others.
    const FILES: [&str; 8] = [
        "src/config_persistence.rs",
        "src/config_persistence_splice.rs",
        "src/config_persistence_eol.rs",
        "src/config_persistence_url.rs",
        "src/config_persistence_journal.rs",
        "src/config_persistence_comments.rs",
        "src/gateway/restart_config_certify.rs",
        "src/commands/regular_file.rs",
    ];
    const FUNCTIONS: [(&str, &str); 3] = [
        ("src/commands/doctor/hidden_keys.rs", "read_key_names"),
        ("src/config_persistence_atomic.rs", "copy_keeping_access"),
        ("src/config_persistence_atomic_unix.rs", "copy"),
    ];

    /// The enrolled builder sites, keyed `file\tfn\ttoken`, and the keys
    /// whose call borrows an owner among its arguments.
    fn found() -> (BTreeMap<String, usize>, Vec<String>) {
        let (mut counts, mut pasted) = (BTreeMap::new(), Vec::new());
        for (key, file) in super::super::walk::production_files(&super::super::crate_root()) {
            let whole = FILES.contains(&key.as_str());
            let named: Vec<&str> = FUNCTIONS
                .iter()
                .filter(|(f, _)| *f == key)
                .map(|(_, n)| *n)
                .collect();
            if !whole && named.is_empty() {
                continue;
            }
            let mut scan = Scan {
                file: std::path::Path::new(&key),
                fns: Vec::new(),
                impls: Vec::new(),
                sites: super::Sites::default(),
            };
            syn::visit::Visit::visit_file(&mut scan, &file);
            let kept = |at: &str| whole || named.contains(&at.split('\t').next().unwrap_or(""));
            for (at, n) in scan.sites.builders {
                if kept(&at) {
                    counts.insert(format!("{key}\t{at}"), n);
                }
            }
            pasted.extend(
                scan.sites
                    .pasted
                    .iter()
                    .filter(|at| kept(at))
                    .map(|at| format!("{key}\t{at}")),
            );
        }
        (counts, pasted)
    }

    /// The listed set: `file\tfn\ttoken` to its count and its classes; a row
    /// is file, fn, token, `CLASS:n,...`, reason.
    fn listed() -> BTreeMap<String, (usize, Vec<String>)> {
        let mut rows = BTreeMap::new();
        for line in include_str!("wiped_bytes_builder_sites.tsv").lines() {
            if line.starts_with('#') || line.trim().is_empty() {
                continue;
            }
            let cols: Vec<&str> = line.split('\t').collect();
            assert!(
                cols.len() == 5 && !cols[4].trim().is_empty(),
                "five columns: {line}"
            );
            let (mut total, mut classes) = (0, Vec::new());
            for entry in cols[3].split(',') {
                let (class, n) = entry.split_once(':').unwrap_or((entry, ""));
                assert!(CLASSES.contains(&class), "unknown class {class}: {line}");
                total += n
                    .parse::<usize>()
                    .unwrap_or_else(|_| panic!("a count: {line}"));
                classes.push(class.to_owned());
            }
            let key = format!("{}\t{}\t{}", cols[0], cols[1], cols[2]);
            assert!(
                rows.insert(key.clone(), (total, classes)).is_none(),
                "repeated: {key}"
            );
        }
        rows
    }

    /// M18: the enrolled builder sites are exactly the listed ones; a site
    /// that pastes a borrowed owner into a string is listed OWNER only.
    #[test]
    fn w8_m18_every_builder_in_the_writer_is_listed() {
        let (found, pasted) = found();
        let listed = listed();
        let mut wrong: Vec<String> = found
            .keys()
            .chain(listed.keys())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .filter_map(|key| {
                let (have, want) = (found.get(key).copied(), listed.get(key).map(|r| r.0));
                (have != want).then(|| format!("{key}: found {have:?}, listed {want:?}"))
            })
            .collect();
        for key in &pasted {
            if listed
                .get(key)
                .is_none_or(|(_, c)| c.iter().any(|c| c != "OWNER"))
            {
                wrong.push(format!("{key}: borrows an owner into a non-OWNER site"));
            }
        }
        assert!(
            wrong.is_empty(),
            "builder sites differ:\n{}",
            wrong.join("\n")
        );
    }

    /// The builder sites the scan finds in `code`, and the pasted ones.
    fn scan(code: &str) -> (BTreeMap<String, usize>, Vec<String>) {
        let file = syn::parse_file(code).expect("snippet parses");
        let mut scan = Scan {
            file: std::path::Path::new("src/snippet.rs"),
            fns: Vec::new(),
            impls: Vec::new(),
            sites: super::Sites::default(),
        };
        syn::visit::Visit::visit_file(&mut scan, &file);
        (scan.sites.builders, scan.sites.pasted)
    }

    /// Each form is counted under its own kind, so changing one kind for
    /// another with the count kept (M18's `with_capacity` in place of an
    /// owner) still changes the key; a borrowed owner pasted is seen.
    #[test]
    fn w8_m18_the_scan_tells_each_form_apart() {
        let (found, pasted) = scan(
            "fn f(t: &T, r: &mut R) { let mut s = String::new(); s.push_str(\"x\"); \
             let w = String::with_capacity(4); let c = t.clone(); let d = r.cloned(); \
             let mut b = String::new(); r.read_to_string(&mut b); let v: Vec<u8> = r.bytes().collect(); \
             let y = crate::yaml::to_string(&c); let m = format!(\"{}\", t.expose_str()); \
             std::io::Read::read_to_end(r, &mut x); let o = Clone::clone(t); clone(t); }",
        );
        for token in [
            "String::new",
            "push_str",
            "String::with_capacity",
            "clone",
            "cloned",
            "read_to_string",
            "collect",
            "fn to_string",
            "format!",
        ] {
            assert!(
                found.contains_key(&format!("f\t{token}")),
                "{token} not counted: {found:?}"
            );
        }
        assert_eq!(found["f\tString::new"], 2);
        // The path form counts as the method form; a bare local `clone(t)` does not.
        assert_eq!((found["f\tread_to_end"], found["f\tclone"]), (1, 2));
        assert_eq!(pasted, ["f\tformat!"], "only the format! pastes an owner");
    }
}

/// The two borrow names, the only ways an owner's bytes get out.
const BORROWS: [&str; 2] = ["expose_bytes", "expose_str"];

/// The classes a listed site may carry. TRANSITIONAL empties in PR 3.
const CLASSES: [&str; 3] = ["BORROW", "TRANSITIONAL", "PERMANENT"];

/// One file's borrow sites and refusals.
#[derive(Default)]
struct Sites {
    /// Function name (`-` outside any function) to its count of sites.
    by_fn: BTreeMap<String, usize>,
    /// Occurrences that are not a written call, or that the scan refuses.
    refused: Vec<String>,
    /// The M18 builder scan's count, keyed `fn\ttoken` (see `builder`).
    builders: BTreeMap<String, usize>,
    /// The builder sites whose arguments borrow an owner, keyed the same way.
    pasted: Vec<String>,
}

/// Walks one production file, counting sites under the innermost function.
struct Scan<'a> {
    file: &'a Path,
    fns: Vec<String>,
    /// The impl blocks around the current point, innermost last.
    impls: Vec<String>,
    sites: Sites,
}

/// Whether `ident` names a borrow, a raw spelling (`r#expose_str`) included.
fn is_borrow(ident: &proc_macro2::Ident) -> bool {
    let name = ident.to_string();
    let name = name.strip_prefix("r#").unwrap_or(&name);
    BORROWS.contains(&name)
}

impl Scan<'_> {
    fn site(&mut self) {
        let at = self.fns.last().cloned().unwrap_or_else(|| "-".to_owned());
        *self.sites.by_fn.entry(at).or_default() += 1;
    }

    fn refuse(&mut self, why: &str) {
        let at = self.fns.last().map_or("-", String::as_str);
        let text = format!("{} {at}: {why}", self.file.display());
        self.sites.refused.push(text);
    }

    /// Macro tokens are not parsed, so they are read as tokens: a borrow
    /// name directly followed by a parenthesised group is a written call, and
    /// an `include!` anywhere among them is refused like a bare one.
    fn tokens(&mut self, tokens: proc_macro2::TokenStream) {
        let mut iter = tokens.into_iter().peekable();
        while let Some(tree) = iter.next() {
            match tree {
                proc_macro2::TokenTree::Ident(ident) if is_borrow(&ident) => match iter.peek() {
                    Some(proc_macro2::TokenTree::Group(group))
                        if group.delimiter() == proc_macro2::Delimiter::Parenthesis =>
                    {
                        self.site();
                    }
                    _ => self.refuse(&format!("{ident} is not a written call")),
                },
                proc_macro2::TokenTree::Ident(ident)
                    if ident == "include"
                        && matches!(iter.peek(), Some(proc_macro2::TokenTree::Punct(p)) if p.as_char() == '!') =>
                {
                    self.refuse(
                        "include! inside a macro's tokens brings in code the scan cannot read",
                    );
                }
                proc_macro2::TokenTree::Group(group) => self.tokens(group.stream()),
                _ => {}
            }
        }
    }

    /// Whether a `#[path]` value, resolved from this file, leaves src.
    fn leaves_src(&self, value: &str) -> bool {
        let root = super::crate_root();
        let base = root.join(self.file);
        let base = base.parent().unwrap_or(Path::new(""));
        let src = root.join("src");
        let src = src.canonicalize().unwrap_or(src);
        base.join(value)
            .canonicalize()
            .map_or(true, |real| !real.starts_with(&src))
    }

    fn in_fn(&mut self, name: String, walk: impl FnOnce(&mut Self)) {
        self.fns.push(name);
        walk(self);
        self.fns.pop();
    }
}

impl<'ast> Visit<'ast> for Scan<'_> {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if !test_only(&node.attrs) {
            syn::visit::visit_item_mod(self, node);
        }
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        if !test_only(&node.attrs) {
            // Methods are keyed by their impl, `Type::fn` or `Type as
            // Trait::fn`, so same-named methods of two impls in one file are
            // two rows, never one merged count.
            let last = |path: &syn::Path| {
                path.segments
                    .last()
                    .map_or_else(String::new, |s| s.ident.to_string())
            };
            let ty = match &*node.self_ty {
                syn::Type::Path(p) => last(&p.path),
                other => other.to_token_stream().to_string().replace(' ', ""),
            };
            let name = match &node.trait_ {
                Some((_, path, _)) => format!("{ty} as {}", last(path)),
                None => ty,
            };
            self.impls.push(name);
            syn::visit::visit_item_impl(self, node);
            self.impls.pop();
        }
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if !test_only(&node.attrs) {
            self.in_fn(node.sig.ident.to_string(), |s| {
                syn::visit::visit_item_fn(s, node);
            });
        }
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if !test_only(&node.attrs) {
            let name = match self.impls.last() {
                Some(owner) => format!("{owner}::{}", node.sig.ident),
                None => node.sig.ident.to_string(),
            };
            self.in_fn(name, |s| {
                syn::visit::visit_impl_item_fn(s, node);
            });
        }
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        self.in_fn(node.sig.ident.to_string(), |s| {
            syn::visit::visit_trait_item_fn(s, node);
        });
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        self.builder_method(node);
        if is_borrow(&node.method) {
            self.site();
        }
        syn::visit::visit_expr_method_call(self, node);
    }

    /// The path form, `WipedText::expose_str(&x)`: a site when it is the
    /// callee; its arguments are walked, its path is not (that would refuse).
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        self.builder_call(node);
        if let syn::Expr::Path(callee) = &*node.func
            && callee
                .path
                .segments
                .last()
                .is_some_and(|s| is_borrow(&s.ident))
        {
            self.site();
            for arg in &node.args {
                self.visit_expr(arg);
            }
            return;
        }
        syn::visit::visit_expr_call(self, node);
    }

    /// Any other path naming a borrow is the method used as a value.
    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        if let Some(last) = node.path.segments.last()
            && is_borrow(&last.ident)
        {
            self.refuse(&format!("{} is not a written call", last.ident));
        }
        syn::visit::visit_expr_path(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        let name = node.path.segments.last().map(|s| s.ident.to_string());
        self.builder_macro(name.as_deref(), &node.tokens);
        match name.as_deref() {
            Some("include") => self.refuse("include! brings in code the scan cannot read"),
            Some("macro_rules") => {
                let before = self.sites.by_fn.clone();
                self.tokens(node.tokens.clone());
                if self.sites.by_fn != before {
                    self.sites.by_fn = before;
                    self.refuse("a borrow inside a macro_rules! body");
                }
            }
            _ => self.tokens(node.tokens.clone()),
        }
    }

    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        if !test_only(&node.attrs) {
            syn::visit::visit_item_macro(self, node);
        }
    }

    /// A `#[path]` leaving src fails, whether written plainly or inside a
    /// `cfg_attr` (where the value is read from the attribute's tokens).
    /// Resolved against the file's directory, as rustc resolves a `#[path]`
    /// on an outline module; one on an inline module is a stated limit.
    fn visit_attribute(&mut self, node: &'ast syn::Attribute) {
        let plain = match &node.meta {
            syn::Meta::NameValue(nv) if node.path().is_ident("path") => match &nv.value {
                syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(value),
                    ..
                }) => Some(value.value()),
                _ => None,
            },
            _ => None,
        };
        let conditional = match &node.meta {
            syn::Meta::List(list) if node.path().is_ident("cfg_attr") => {
                path_in_tokens(list.tokens.clone())
            }
            _ => None,
        };
        if let Some(value) = plain.or(conditional)
            && self.leaves_src(&value)
        {
            self.refuse("a #[path] module outside src");
        }
    }
}

/// The string after `path =` among `tokens`, as a `cfg_attr` spells it.
fn path_in_tokens(tokens: proc_macro2::TokenStream) -> Option<String> {
    let trees: Vec<_> = tokens.into_iter().collect();
    trees.windows(3).find_map(|w| match w {
        [
            proc_macro2::TokenTree::Ident(name),
            proc_macro2::TokenTree::Punct(eq),
            proc_macro2::TokenTree::Literal(lit),
        ] if name == "path" && eq.as_char() == '=' => {
            syn::parse_str::<syn::LitStr>(&lit.to_string())
                .ok()
                .map(|s| s.value())
        }
        _ => None,
    })
}

/// Every production file's sites, keyed `file\tfn`, and every refusal. The
/// owner file's own sites are not counted (it is the owner), but its
/// refusals are: a `macro_rules!`, `include!` or `#[path]` there could carry
/// borrows to production call sites.
fn crate_sites() -> (BTreeMap<String, usize>, Vec<String>) {
    let (mut counts, mut refused) = (BTreeMap::new(), Vec::new());
    for (key, file) in super::walk::production_files(&super::crate_root()) {
        let mut scan = Scan {
            file: Path::new(&key),
            fns: Vec::new(),
            impls: Vec::new(),
            sites: Sites::default(),
        };
        scan.visit_file(&file);
        if key != super::OWNER_FILE {
            for (at, count) in scan.sites.by_fn {
                counts.insert(format!("{key}\t{at}"), count);
            }
        }
        refused.extend(scan.sites.refused);
    }
    (counts, refused)
}

/// The listed set: `file\tfn` to its site count, each row's `CLASS:n` list
/// checked against the known classes and summed; comment lines skipped.
fn listed() -> BTreeMap<String, usize> {
    include_str!("wiped_bytes_borrow_sites.tsv")
        .lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            assert!(
                fields.len() == 4,
                "a row is file, fn, classes, reason: {line}"
            );
            assert!(
                !fields[3].trim().is_empty(),
                "a row gives its reason: {line}"
            );
            let count = fields[2]
                .split(',')
                .map(|entry| {
                    let (class, n) = entry.split_once(':').unwrap_or((entry, ""));
                    assert!(CLASSES.contains(&class), "unknown class {class}: {line}");
                    n.parse::<usize>()
                        .unwrap_or_else(|_| panic!("a count: {line}"))
                })
                .sum();
            (format!("{}\t{}", fields[0], fields[1]), count)
        })
        .fold(BTreeMap::new(), |mut rows, (key, count)| {
            // A repeated row would silently replace the first one's count.
            assert!(
                rows.insert(key.clone(), count).is_none(),
                "a repeated row: {key}"
            );
            rows
        })
}

/// W6: the crate's borrow sites are exactly the listed ones, each with a
/// known class; on a miss each differing row is printed with both counts.
#[test]
fn w6_every_borrow_site_is_listed() {
    let (live, refused) = crate_sites();
    assert!(refused.is_empty(), "borrows the scan refuses: {refused:#?}");
    let listed = listed();
    let differ = live
        .keys()
        .chain(listed.keys())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .filter(|key| live.get(*key) != listed.get(*key))
        .fold(String::new(), |mut out, key| {
            use std::fmt::Write as _;
            let _ = writeln!(
                out,
                "{key}\tlive {:?}\tlisted {:?}",
                live.get(key),
                listed.get(key)
            );
            out
        });
    assert!(
        differ.is_empty(),
        "borrow sites differ from the listed set:\n{differ}"
    );
}

/// W6, the scanner's hand-overs (M33): each call of `take_strings` in the
/// scanner passes the tree itself, by move: a bare binding, never a clone
/// or a borrow, so no copy of the parsed tree outlives the call unwiped.
#[test]
fn w6_the_scanner_hands_each_tree_over_by_move() {
    struct Calls(Vec<String>);
    impl<'ast> Visit<'ast> for Calls {
        // Any spelling of the call: bare, qualified (`super::take_strings`,
        // `Self::take_strings`) or as a method. Only a bare binding passed
        // by value counts as a hand-over by move.
        fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
            if let syn::Expr::Path(callee) = &*node.func
                && callee
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| s.ident == "take_strings")
            {
                let arg = node.args.first().map(|a| a.to_token_stream().to_string());
                let bare = matches!(node.args.first(), Some(syn::Expr::Path(p)) if p.path.get_ident().is_some());
                self.0.push(format!("{bare} {}", arg.unwrap_or_default()));
            }
            syn::visit::visit_expr_call(self, node);
        }
        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            if node.method == "take_strings" {
                self.0
                    .push(format!("false (a method call) {}", node.to_token_stream()));
            }
            syn::visit::visit_expr_method_call(self, node);
        }
    }
    let path = super::crate_root().join("src/secret_store/unused.rs");
    let file = syn::parse_file(&super::read(&path)).expect("the scanner parses");
    let mut calls = Calls(Vec::new());
    for item in file.items.iter().filter(|item| match item {
        syn::Item::Fn(f) => !test_only(&f.attrs),
        syn::Item::Mod(m) => !test_only(&m.attrs),
        _ => true,
    }) {
        calls.visit_item(item);
    }
    assert_eq!(calls.0.len(), 2, "the two hand-overs: {:?}", calls.0);
    assert!(
        calls.0.iter().all(|c| c.starts_with("true ")),
        "{:?}",
        calls.0
    );
}

/// One snippet's sites (total) and refusal count, scanned as if it were a
/// production file at src/lib.rs.
fn scan_snippet(code: &str) -> (usize, usize) {
    let file = syn::parse_file(code).unwrap_or_else(|e| panic!("snippet parses: {e}\n{code}"));
    let mut scan = Scan {
        file: Path::new("src/lib.rs"),
        fns: Vec::new(),
        impls: Vec::new(),
        sites: Sites::default(),
    };
    scan.visit_file(&file);
    (scan.sites.by_fn.values().sum(), scan.sites.refused.len())
}

/// W6's sweep: every form a borrow can be written in, with what the scan
/// must make of it: (snippet, sites, refusals).
#[test]
fn w6_sweep_every_borrow_form_is_counted_or_refused() {
    let cells: [(&str, &str, usize, usize); 13] = [
        ("method call", "fn f(x: &T) { x.expose_str(); }", 1, 0),
        (
            "path call",
            "fn f(x: &T) { WipedText::expose_str(x); }",
            1,
            0,
        ),
        (
            "in a closure",
            "fn f(v: Vec<T>) { v.iter().map(|x| x.expose_bytes().len()); }",
            1,
            0,
        ),
        (
            "value form",
            "fn f(v: Vec<T>) { v.iter().map(WipedText::expose_str); }",
            0,
            1,
        ),
        (
            "fn pointer",
            "fn f() { let g = WipedBytes::expose_bytes; }",
            0,
            1,
        ),
        (
            "macro argument",
            "fn f(x: &T) { format!(\"{}\", x.expose_str().len()); }",
            1,
            0,
        ),
        (
            "macro value form",
            "fn f(x: &T) { m!(WipedText::expose_str); }",
            0,
            1,
        ),
        (
            "macro_rules body",
            "macro_rules! m { ($x:expr) => { $x.expose_str() } }",
            0,
            1,
        ),
        ("include", "include!(\"extra.rs\");", 0, 1),
        (
            "test code",
            "#[cfg(test)] mod tests { fn f(x: &T) { x.expose_str(); } }",
            0,
            0,
        ),
        ("raw method call", "fn f(x: &T) { x.r#expose_str(); }", 1, 0),
        (
            "raw value form",
            "fn f(v: Vec<T>) { v.iter().map(WipedText::r#expose_str); }",
            0,
            1,
        ),
        (
            "include inside another macro",
            "fn f() { m!(include!(\"extra.rs\")); }",
            0,
            1,
        ),
    ];
    for (label, code, sites, refusals) in cells {
        assert_eq!(scan_snippet(code), (sites, refusals), "{label}: {code}");
    }
    // A #[path] leaving src is refused, plainly or under cfg_attr; one
    // inside it is not.
    assert_eq!(scan_snippet("#[path = \"../../outside.rs\"] mod m;").1, 1);
    assert_eq!(
        scan_snippet("#[cfg_attr(unix, path = \"../../outside.rs\")] mod m;").1,
        1
    );
    assert_eq!(scan_snippet("#[path = \"lib.rs\"] mod m;").1, 0);
}

/// W6's keys: two impls in one file with a same-named method are two rows.
#[test]
fn w6_same_named_methods_of_two_impls_are_two_rows() {
    let code = "impl A { fn text(&self) { self.0.expose_str(); } }\n\
                impl B { fn text(&self) { self.0.expose_str(); } }\n\
                impl Debug for A { fn fmt(&self) { self.0.expose_str(); } }";
    let file = syn::parse_file(code).expect("the snippet parses");
    let mut scan = Scan {
        file: Path::new("src/lib.rs"),
        fns: Vec::new(),
        impls: Vec::new(),
        sites: Sites::default(),
    };
    scan.visit_file(&file);
    let keys: Vec<_> = scan.sites.by_fn.keys().cloned().collect();
    assert_eq!(keys, ["A as Debug::fmt", "A::text", "B::text"], "{keys:?}");
}
