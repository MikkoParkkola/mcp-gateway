// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A test build touches no real OS keychain: nothing is written to it, and the
//! default reader refuses every name, unless a row installs a reader of its own.
//! Two source rows keep the real clients in the release build and nowhere else.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::SecretStoreChoice;
use super::keychain::{
    FakeKeychain, KeychainError, KeychainReader, os_secret_store, with_test_keychain,
};
use crate::secret_store::{StoreError, StoreKind, choose_store};
use crate::wiped_bytes::WipedBytes;

/// A name no keychain holds, asked through the default reader.
const MARKER: &str = "t1-marker";

/// No writable keychain in a test build: there is no OS store, `auto` falls
/// back to the files store and says why, and an explicit keychain choice is
/// refused as unavailable.
#[test]
fn a_test_build_has_no_keychain_to_write_to() {
    const ROW: &str = "a_test_build_has_no_keychain_to_write_to";
    assert!(os_secret_store().is_none(), "{ROW}: an OS store was built");
    let dir = tempfile::tempdir().expect("dir");
    let auto = choose_store(SecretStoreChoice::Auto, dir.path()).expect("auto chooses a store");
    assert_eq!(auto.store.kind(), StoreKind::Files, "{ROW}: auto's store");
    assert!(auto.fell_back, "{ROW}: auto says it fell back");
    assert_eq!(
        auto.reason, "auto: this platform has no keychain store",
        "{ROW}: auto's reason"
    );
    assert_eq!(
        choose_store(SecretStoreChoice::Keychain, dir.path()).err(),
        Some(StoreError::Unavailable(
            "this platform has no keychain store".to_owned()
        )),
        "{ROW}: an explicit keychain choice"
    );
}

/// With no reader installed, the default reader refuses every name with its
/// own sentence. The permitted side: a row that installs a fake still reads
/// the fake's bytes.
#[test]
fn the_default_reader_refuses_unless_a_row_installs_one() {
    const ROW: &str = "the_default_reader_refuses_unless_a_row_installs_one";
    assert_eq!(
        KeychainReader::default().get().read(MARKER).err(),
        Some(KeychainError::Unavailable(
            "no OS keychain in a test build".to_owned()
        )),
        "{ROW}: the default reader"
    );
    let fake = Arc::new(FakeKeychain::default());
    fake.insert(MARKER, b"fake-bytes");
    let read = with_test_keychain(fake, || KeychainReader::default().get().read(MARKER));
    assert_eq!(
        read,
        Ok(WipedBytes::new(b"fake-bytes".to_vec())),
        "{ROW}: an installed reader"
    );
}

/// The three platform keychain types, each with the file that defines it.
const PLATFORM: [(&str, &str); 3] = [
    ("LinuxKeychain", "config/keychain_linux.rs"),
    ("MacKeychain", "config/keychain_macos.rs"),
    ("WindowsKeychain", "config/keychain_windows.rs"),
];

/// The two functions that may build a real client, in config/keychain.rs.
const BUILDERS: [&str; 2] = ["fn os_keychain(", "fn os_secret_store("];

/// Test files that may name a platform type, each with why.
const TEST_SITES: [(&str, &str); 6] = [
    (
        "config/keychain_linux_tests.rs",
        "the Linux client's own rows",
    ),
    (
        "config/keychain_linux_writer_tests.rs",
        "the Linux writer's own rows",
    ),
    (
        "config/keychain_macos_tests.rs",
        "the macOS client's own rows",
    ),
    (
        "config/keychain_security_tests.rs",
        "the macOS client's rows on temporary keychains and a stand-in for `security`",
    ),
    (
        "config/keychain_update_tests.rs",
        "the macOS client's rows on a hosted runner's login keychain, refused anywhere else",
    ),
    (
        "config/keychain_windows_tests.rs",
        "the Windows client's own rows",
    ),
];

/// This file: it names the types as patterns.
const OWN: &str = "config/keychain_test_build_tests.rs";

fn src() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

/// Byte range of the braces' contents after `head` in `code`, or none.
fn body_range(code: &str, head: &str) -> Option<std::ops::Range<usize>> {
    let start = code.find(head)?;
    let open = start + code[start..].find('{')?;
    let mut depth = 0_i32;
    for (offset, c) in code[open..].char_indices() {
        depth += match c {
            '{' => 1,
            '}' => -1,
            _ => 0,
        };
        if depth == 0 {
            return Some(open + 1..open + offset);
        }
    }
    None
}

/// Where `name` occurs in `text` as a whole word.
fn occurrences(text: &str, name: &str) -> Vec<usize> {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.match_indices(name)
        .map(|(at, _)| at)
        .filter(|&at| {
            let before = text[..at].chars().next_back().is_none_or(|c| !word(c));
            let after = text[at + name.len()..]
                .chars()
                .next()
                .is_none_or(|c| !word(c));
            before && after
        })
        .collect()
}

/// Whether `attrs` hold a cfg that is certainly false in a test build.
fn off_in_tests(attrs: &[syn::Attribute]) -> bool {
    use crate::test_source_text::{Cfg, eval_with};
    attrs.iter().any(|attr| {
        attr.path().is_ident("cfg")
            && attr
                .parse_args::<syn::Meta>()
                .is_ok_and(|meta| eval_with(&meta, Cfg::True) == Cfg::False)
    })
}

/// The attributes a statement carries. A statement shape not listed here gives
/// none, so a name under it reads as unguarded: the row fails, never passes.
fn stmt_attrs(stmt: &syn::Stmt) -> &[syn::Attribute] {
    match stmt {
        syn::Stmt::Local(local) => &local.attrs,
        syn::Stmt::Macro(mac) => &mac.attrs,
        syn::Stmt::Item(syn::Item::Fn(item)) => &item.attrs,
        syn::Stmt::Item(syn::Item::Const(item)) => &item.attrs,
        syn::Stmt::Item(syn::Item::Static(item)) => &item.attrs,
        syn::Stmt::Item(syn::Item::Use(item)) => &item.attrs,
        syn::Stmt::Expr(syn::Expr::Block(expr), _) => &expr.attrs,
        syn::Stmt::Expr(syn::Expr::Call(expr), _) => &expr.attrs,
        syn::Stmt::Expr(syn::Expr::MethodCall(expr), _) => &expr.attrs,
        syn::Stmt::Expr(syn::Expr::Path(expr), _) => &expr.attrs,
        syn::Stmt::Expr(syn::Expr::If(expr), _) => &expr.attrs,
        syn::Stmt::Expr(syn::Expr::Match(expr), _) => &expr.attrs,
        syn::Stmt::Expr(syn::Expr::Unsafe(expr), _) => &expr.attrs,
        syn::Stmt::Expr(syn::Expr::Assign(expr), _) => &expr.attrs,
        syn::Stmt::Expr(syn::Expr::Macro(expr), _) => &expr.attrs,
        syn::Stmt::Expr(syn::Expr::Return(expr), _) => &expr.attrs,
        _ => &[],
    }
}

/// Every platform type named in a block, each with whether a statement around
/// the name, the one it is in or one enclosing it, is compiled out of tests.
struct ClientWalk<'a> {
    names: &'a [&'a str],
    depth_off: usize,
    found: Vec<(String, bool)>,
}

impl<'ast> syn::visit::Visit<'ast> for ClientWalk<'_> {
    fn visit_stmt(&mut self, stmt: &'ast syn::Stmt) {
        let off = off_in_tests(stmt_attrs(stmt));
        self.depth_off += usize::from(off);
        syn::visit::visit_stmt(self, stmt);
        self.depth_off -= usize::from(off);
    }

    fn visit_ident(&mut self, ident: &'ast proc_macro2::Ident) {
        self.note(ident);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        self.scan_tokens(mac.tokens.clone());
        syn::visit::visit_macro(self, mac);
    }
}

impl ClientWalk<'_> {
    fn note(&mut self, ident: &proc_macro2::Ident) {
        if let Some(name) = self.names.iter().find(|name| *ident == **name) {
            self.found.push(((*name).to_owned(), self.depth_off > 0));
        }
    }

    /// A macro's arguments are unparsed tokens: each client name among them
    /// counts under the guard of the statement the call sits in. Code a macro
    /// makes on its own, from no name in its arguments, is not seen here.
    fn scan_tokens(&mut self, tokens: proc_macro2::TokenStream) {
        for tree in tokens {
            match tree {
                proc_macro2::TokenTree::Ident(ident) => self.note(&ident),
                proc_macro2::TokenTree::Group(group) => self.scan_tokens(group.stream()),
                _ => {}
            }
        }
    }
}

fn platform_names(block: &syn::Block, names: &[&str]) -> Vec<(String, bool)> {
    let mut walk = ClientWalk {
        names,
        depth_off: 0,
        found: Vec::new(),
    };
    syn::visit::Visit::visit_block(&mut walk, block);
    walk.found
}

/// PRESENT: inside each of the two builder functions every platform type is
/// constructed at least once, and each construction sits in a statement (or
/// inside one) whose cfg is certainly false in a test build, judged on the
/// parsed source; a target cfg alone, or `any(not(test), test)`, is not.
#[test]
fn the_real_clients_are_built_only_outside_test_builds() {
    const ROW: &str = "the_real_clients_are_built_only_outside_test_builds";
    let text = std::fs::read_to_string(src().join("config/keychain.rs")).expect("keychain.rs");
    let file = syn::parse_file(&text).expect("keychain.rs parses");
    let names: Vec<&str> = PLATFORM.iter().map(|(name, _)| *name).collect();
    let mut wrong = Vec::new();
    for head in BUILDERS {
        let ident = head.trim_start_matches("fn ").trim_end_matches('(');
        let Some(builder) = file.items.iter().find_map(|item| match item {
            syn::Item::Fn(f) if f.sig.ident == ident => Some(f),
            _ => None,
        }) else {
            panic!("{ROW}: no {head}");
        };
        let found = platform_names(&builder.block, &names);
        for name in &names {
            if !found.iter().any(|(seen, _)| seen == name) {
                wrong.push(format!("{head} builds no {name}"));
            }
        }
        for (name, off) in found {
            if !off {
                wrong.push(format!(
                    "{head}: {name} in no statement compiled out of tests"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{ROW}: {wrong:#?}");
}

/// ABSENT: outside the two builder functions, a platform type is named only in
/// its own file; a test file names one only when it is listed. An alias, a
/// binding of a constructor or a wrapper function still names the type where
/// it is made, so a client built anywhere else that way fails here.
#[test]
fn no_other_code_names_a_platform_client() {
    const ROW: &str = "no_other_code_names_a_platform_client";
    let root = src();
    let mut files = Vec::new();
    crate::test_source_files::rust_files(&root, &mut files);
    let (mut wrong, mut scanned) = (Vec::new(), 0);
    for path in files {
        let rel = path
            .strip_prefix(&root)
            .expect("under src")
            .to_string_lossy()
            .replace('\\', "/");
        if rel == OWN {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("source");
        let is_test = rel.contains("test");
        // The whole text of every file, test items included: an inline test module in an
        // ordinary file is a test site like any other and must be listed to name a client.
        let code = crate::test_source_text::sanitize(&text);
        scanned += 1;
        let bodies: Vec<_> = if rel == "config/keychain.rs" {
            BUILDERS
                .iter()
                .filter_map(|head| body_range(&code, head))
                .collect()
        } else {
            Vec::new()
        };
        for (name, home) in PLATFORM {
            if rel == home {
                continue;
            }
            for at in occurrences(&code, name) {
                let listed = is_test && TEST_SITES.iter().any(|(site, _)| *site == rel);
                if !listed && !bodies.iter().any(|body| body.contains(&at)) {
                    wrong.push(format!("{rel}: {name}"));
                }
            }
        }
    }
    assert!(scanned > 0, "{ROW}: no file scanned");
    assert!(wrong.is_empty(), "{ROW}: {wrong:#?}");
}

/// The scope rule PRESENT uses, on small blocks: a cfg covers the statement it
/// is attached to and what that statement contains, nothing after it.
/// Separators inside strings, and blocks that end early, change nothing; a
/// name in a `use` line or in a macro's arguments counts like any other.
#[test]
fn the_cfg_scope_rule_reads_the_governed_statement() {
    const ROW: &str = "the_cfg_scope_rule_reads_the_governed_statement";
    let cases = [
        ("#[cfg(not(test))] {} let os = X::new();", false),
        ("#[cfg(not(test))] let os = { let a = 1; X::new() };", true),
        ("#[cfg(not(test))] let a = 1; let os = X::new();", false),
        (
            r#"#[cfg(all(not(test), target_os = "linux"))] let os = Arc::new(X::new());"#,
            true,
        ),
        (
            r#"#[cfg(not(test))] let s = "}"; let os = X::new();"#,
            false,
        ),
        (r#"#[cfg(not(test))] let os = ("; {", X::new());"#, true),
        ("#[cfg(any(not(test), test))] let os = X::new();", false),
        ("#[cfg(test)] let os = X::new();", false),
        ("use a::X as Client; let _ = Client::new();", false),
        ("let v = vec![a::X::new()];", false),
        ("#[cfg(not(test))] let v = vec![a::X::new()];", true),
        ("#[cfg(not(test))] if true { X::new(); }", true),
        (
            r#"#[cfg(any(not(test), target_os = "linux"))] let os = X::new();"#,
            false,
        ),
        ("let f = || { #[cfg(not(test))] let os = X::new(); };", true),
    ];
    for (body, off) in cases {
        let block: syn::Block = syn::parse_str(&format!("{{ {body} }}")).expect("a block");
        assert_eq!(
            platform_names(&block, &["X"]),
            [("X".to_owned(), off)],
            "{ROW}: {body}"
        );
    }
}
