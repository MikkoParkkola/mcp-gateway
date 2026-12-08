// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The removed snapshot writers stay removed from the public API.

use syn::ext::IdentExt;
use syn::visit::Visit;

const REMOVED: [&str; 2] = ["write_config", "write_config_text"];

// `r#write_config` is the same name.
fn removed(ident: &syn::Ident) -> bool {
    REMOVED.contains(&ident.unraw().to_string().as_str())
}

fn names_removed(tree: &syn::UseTree) -> bool {
    match tree {
        syn::UseTree::Path(p) => names_removed(&p.tree),
        syn::UseTree::Name(n) => removed(&n.ident),
        syn::UseTree::Rename(r) => removed(&r.ident) || removed(&r.rename),
        syn::UseTree::Group(g) => g.items.iter().any(names_removed),
        syn::UseTree::Glob(_) => false,
    }
}

struct Public(Vec<String>);

impl<'ast> Visit<'ast> for Public {
    fn visit_item_fn(&mut self, f: &'ast syn::ItemFn) {
        if matches!(f.vis, syn::Visibility::Public(_)) && removed(&f.sig.ident) {
            self.0.push(format!("pub fn {}", f.sig.ident));
        }
        syn::visit::visit_item_fn(self, f);
    }

    fn visit_impl_item_fn(&mut self, f: &'ast syn::ImplItemFn) {
        if matches!(f.vis, syn::Visibility::Public(_)) && removed(&f.sig.ident) {
            self.0.push(format!("pub method {}", f.sig.ident));
        }
        syn::visit::visit_impl_item_fn(self, f);
    }

    fn visit_item_mod(&mut self, m: &'ast syn::ItemMod) {
        // A function in a private inline module is not public API; a
        // `pub use` of it is caught where it is written.
        if matches!(m.vis, syn::Visibility::Public(_)) {
            syn::visit::visit_item_mod(self, m);
        }
    }

    fn visit_item_use(&mut self, u: &'ast syn::ItemUse) {
        if matches!(u.vis, syn::Visibility::Public(_)) && names_removed(&u.tree) {
            self.0.push("pub use of a removed writer".to_owned());
        }
    }
}

/// 4.0.0 removed the two snapshot writers: an embedder writes through
/// `plan_config(..)?.apply()` or `edit_config_text` (or, from async code, the
/// reload module's locked mutation API). Neither name may come back as a
/// public function or as a public re-export. Covered: a `pub fn` or a public
/// method of that name, and a `pub use` naming it (raw name, rename, group),
/// anywhere except inside a private inline module, which is skipped whole.
/// Not covered: a glob re-export, a trait method, and a method on a type
/// re-exported from a private inline module. A source-text guard cannot match
/// the compiler's export resolution. The public-API snapshot
/// (docs/design/public-api.txt, checked by
/// `scripts/release/check_surface_inventory.py`) is a lexical change detector:
/// it shows a module-level public item or re-export of either name as a diff
/// to review, so a reviewer sees it, but it is not a compiler-backed
/// proof; it lists no methods, so this walk stays.
#[test]
fn the_snapshot_writers_stay_removed_from_the_public_api() {
    let mut dirs = vec![std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
    let mut back = Vec::new();
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).expect("dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).expect("read");
                let file = syn::parse_file(&text).expect("a source file parses");
                let mut found = Public(Vec::new());
                found.visit_file(&file);
                for hit in found.0 {
                    back.push(format!("{}: {hit}", path.display()));
                }
            }
        }
    }
    assert!(
        back.is_empty(),
        "removed writers are public again: {back:?}"
    );
}
