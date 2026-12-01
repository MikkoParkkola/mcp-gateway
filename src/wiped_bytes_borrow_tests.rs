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
}

/// Walks one production file, counting sites under the innermost function.
struct Scan<'a> {
    file: &'a Path,
    fns: Vec<String>,
    sites: Sites,
}

fn is_borrow(ident: &proc_macro2::Ident) -> bool {
    BORROWS.iter().any(|name| ident == name)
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
    /// name directly followed by a parenthesised group is a written call.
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
            syn::visit::visit_item_impl(self, node);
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
            self.in_fn(node.sig.ident.to_string(), |s| {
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
        if is_borrow(&node.method) {
            self.site();
        }
        syn::visit::visit_expr_method_call(self, node);
    }

    /// The path form, `WipedText::expose_str(&x)`: a site when it is the
    /// callee; its arguments are walked, its path is not (that would refuse).
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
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

    fn visit_attribute(&mut self, node: &'ast syn::Attribute) {
        if node.path().is_ident("path")
            && let syn::Meta::NameValue(nv) = &node.meta
            && let syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(value),
                ..
            }) = &nv.value
            && self.leaves_src(&value.value())
        {
            self.refuse("a #[path] module outside src");
        }
    }
}

/// Every production file's sites, keyed `file\tfn`, and every refusal.
fn crate_sites() -> (BTreeMap<String, usize>, Vec<String>) {
    let (mut counts, mut refused) = (BTreeMap::new(), Vec::new());
    for (key, file) in super::walk::production_files(&super::crate_root()) {
        if key == super::OWNER_FILE {
            continue;
        }
        let mut scan = Scan {
            file: Path::new(&key),
            fns: Vec::new(),
            sites: Sites::default(),
        };
        scan.visit_file(&file);
        for (at, count) in scan.sites.by_fn {
            counts.insert(format!("{key}\t{at}"), count);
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
        .collect()
}

/// W6: the crate's borrow sites are exactly the listed ones, each with a
/// known class; on a miss the whole live table is printed.
#[test]
fn w6_every_borrow_site_is_listed() {
    let (live, refused) = crate_sites();
    assert!(refused.is_empty(), "borrows the scan refuses: {refused:#?}");
    let table = live.iter().fold(String::new(), |mut table, (k, n)| {
        use std::fmt::Write as _;
        let _ = writeln!(table, "{k}\t{n}");
        table
    });
    assert!(
        live == listed(),
        "borrow sites differ from the listed set; live:\n{table}"
    );
}

/// W6, the scanner's hand-overs (M33): each call of `take_strings` in the
/// scanner passes the tree itself, by move: a bare binding, never a clone
/// or a borrow, so no copy of the parsed tree outlives the call unwiped.
#[test]
fn w6_the_scanner_hands_each_tree_over_by_move() {
    struct Calls(Vec<String>);
    impl<'ast> Visit<'ast> for Calls {
        fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
            if let syn::Expr::Path(callee) = &*node.func
                && callee.path.is_ident("take_strings")
            {
                let arg = node.args.first().map(|a| a.to_token_stream().to_string());
                let bare = matches!(node.args.first(), Some(syn::Expr::Path(p)) if p.path.get_ident().is_some());
                self.0.push(format!("{bare} {}", arg.unwrap_or_default()));
            }
            syn::visit::visit_expr_call(self, node);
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
        sites: Sites::default(),
    };
    scan.visit_file(&file);
    (scan.sites.by_fn.values().sum(), scan.sites.refused.len())
}

/// W6's sweep: every form a borrow can be written in, with what the scan
/// must make of it: (snippet, sites, refusals).
#[test]
fn w6_sweep_every_borrow_form_is_counted_or_refused() {
    let cells: [(&str, &str, usize, usize); 10] = [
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
    ];
    for (label, code, sites, refusals) in cells {
        assert_eq!(scan_snippet(code), (sites, refusals), "{label}: {code}");
    }
    // A #[path] leaving src is refused; one inside it is not.
    assert_eq!(scan_snippet("#[path = \"../../outside.rs\"] mod m;").1, 1);
    assert_eq!(scan_snippet("#[path = \"lib.rs\"] mod m;").1, 0);
}
