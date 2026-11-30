// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A stored identity becomes a verified one only through the checked
//! constructor: `StoredIdentity` has one way out, it calls
//! `VerifiedIdentity::checked`, and no `From` conversion exists anywhere.

const RECORDS: &str = include_str!("records.rs");

/// The body of `impl StoredIdentity { ... }` in records.rs.
fn stored_impl() -> &'static str {
    RECORDS
        .split("\nimpl StoredIdentity {\n")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("records.rs has `impl StoredIdentity`")
}

#[test]
fn a_stored_identity_is_verified_only_through_checked() {
    let body = stored_impl();
    let ways_out: Vec<&str> = body
        .split("fn ")
        .skip(1)
        .filter(|f| {
            f.split('{')
                .next()
                .is_some_and(|sig| sig.contains("VerifiedIdentity"))
        })
        .collect();
    assert_eq!(
        ways_out.len(),
        1,
        "one way to a VerifiedIdentity: {ways_out:?}"
    );
    assert!(
        ways_out[0].contains("VerifiedIdentity::checked("),
        "and it goes through checked: {}",
        ways_out[0]
    );
    assert!(
        ways_out[0].contains("Provenance::OwnStore("),
        "with the own-store read-back as its provenance: {}",
        ways_out[0]
    );
}

#[test]
fn no_conversion_turns_a_stored_identity_into_a_verified_one() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut pending = vec![root];
    let mut offenders = Vec::new();
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).expect("src dir").flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                // Whitespace removed, so `From< &StoredIdentity >` or a
                // generic wrapped over lines is caught as well. Comments are
                // scanned too: one whose words join into a spelling fails it.
                let text: String = std::fs::read_to_string(&path)
                    .expect("source")
                    .split_whitespace()
                    .collect();
                for spelling in ["From<StoredIdentity>", "From<&StoredIdentity>"] {
                    if text.contains(spelling) {
                        offenders.push(format!("{}: {spelling}", path.display()));
                    }
                }
            }
        }
    }
    // This file names both spellings in its own list, and only there.
    offenders.retain(|o| !o.contains("stored_identity_pin_tests.rs"));
    assert!(offenders.is_empty(), "{offenders:?}");
}

/// Every path an import tree reaches, with its last name (`None` for a glob).
/// Names are compared without a raw prefix: `r#StoredIdentity` is the type too.
fn import_leaves(
    tree: &syn::UseTree,
    path: &mut Vec<String>,
    out: &mut Vec<(Vec<String>, Option<String>)>,
) {
    use syn::ext::IdentExt;
    match tree {
        syn::UseTree::Path(step) => {
            path.push(step.ident.unraw().to_string());
            import_leaves(&step.tree, path, out);
            path.pop();
        }
        syn::UseTree::Name(name) => out.push((path.clone(), Some(name.ident.unraw().to_string()))),
        syn::UseTree::Rename(rename) => {
            out.push((path.clone(), Some(rename.ident.unraw().to_string())));
        }
        syn::UseTree::Glob(_) => out.push((path.clone(), None)),
        syn::UseTree::Group(group) => {
            for item in &group.items {
                import_leaves(item, path, out);
            }
        }
    }
}

/// Imports, at any depth of one file, that would hand a stored identity a
/// name: one naming the type, or a glob reaching into `records`.
struct StoredImports {
    file: String,
    found: Vec<String>,
}

impl<'ast> syn::visit::Visit<'ast> for StoredImports {
    fn visit_item_use(&mut self, import: &'ast syn::ItemUse) {
        let mut leaves = Vec::new();
        import_leaves(&import.tree, &mut Vec::new(), &mut leaves);
        for (path, last) in leaves {
            let glob_into_records = last.is_none() && path.iter().any(|s| s.as_str() == "records");
            if glob_into_records || last.as_deref() == Some("StoredIdentity") {
                self.found.push(format!(
                    "{}: {}::{}",
                    self.file,
                    path.join("::"),
                    last.as_deref().unwrap_or("*")
                ));
            }
        }
        syn::visit::visit_item_use(self, import);
    }
}

/// N2: outside the events module a stored identity has no name, so its read-back
/// method cannot be reached from there. No import anywhere under src/events, at
/// any depth or visibility, names the type or globs into `records`, and
/// `records` stays a private module.
#[test]
fn events_reexports_no_stored_identity() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/events");
    let mut pending = vec![root.clone()];
    let mut found = Vec::new();
    let mut files = 0;
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).expect("events dir").flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).expect("source");
                let parsed =
                    syn::parse_file(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
                let mut imports = StoredImports {
                    file: path.display().to_string(),
                    found: Vec::new(),
                };
                syn::visit::Visit::visit_file(&mut imports, &parsed);
                found.extend(imports.found);
                files += 1;
            }
        }
    }
    assert!(files > 10, "the walk read the events module: {files} files");
    assert!(found.is_empty(), "{found:?}");
    let module = syn::parse_file(include_str!("mod.rs")).expect("events/mod.rs parses");
    let records: Vec<&syn::ItemMod> = module
        .items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Mod(m) if m.ident == "records" => Some(m),
            _ => None,
        })
        .collect();
    assert_eq!(records.len(), 1, "one records module");
    assert!(
        matches!(records[0].vis, syn::Visibility::Inherited) && records[0].content.is_none(),
        "records is declared as a private `mod records;`"
    );
}

/// N2's import check sees each spelling that names the type or globs into
/// `records`, the raw identifier included, and passes one that does neither.
#[test]
fn n2_sees_every_spelling_of_the_stored_identity_import() {
    let seen = |source: &str| {
        let parsed = syn::parse_file(source).expect("case parses");
        let mut imports = StoredImports {
            file: "case.rs".to_owned(),
            found: Vec::new(),
        };
        syn::visit::Visit::visit_file(&mut imports, &parsed);
        imports.found
    };
    for refused in [
        "pub(crate) use records::StoredIdentity;",
        "pub(crate) use records::r#StoredIdentity;",
        "pub(crate) use r#records::*;",
        "pub(crate) use records::{StoredIdentity as Kept};",
        "mod inner { pub(crate) use super::records::r#StoredIdentity; }",
    ] {
        assert_eq!(seen(refused).len(), 1, "{refused}");
    }
    assert_eq!(
        seen("pub(crate) use records::LiveBinding;"),
        Vec::<String>::new()
    );
}
