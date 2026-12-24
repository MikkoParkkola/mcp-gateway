// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! ADR-016: `unsafe` lives in exactly the scoped modules named here. A new
//! site fails this test until an ADR names it (ADR-028 rule 10 added the
//! Windows credential module, ADR-030 the macOS process table).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Product and test-helper files allowed to hold `unsafe`.
const ALLOWED: &[&str] = &[
    "src/win_acl.rs",
    // Part of the `win_acl` module (ADR-016): the handle-relative opens.
    "src/win_acl/relative.rs",
    "src/win_cred.rs",
    "src/transport/stdio_sweep_macos.rs",
    // ADR-027: the Linux preview helper's one `close_range` call.
    "src/preview_sandbox/linux/close_range.rs",
    "src/gateway/server/tests/alloc_meter.rs",
];

/// Integration tests with their own `unsafe` exemption (environment mutation
/// in single-threaded test binaries), recorded so a new one is a decision.
const TEST_EXEMPT: &[&str] = &[
    "tests/agent_key_env_tests.rs",
    "tests/capability_default_directories.rs",
    "tests/capability_egress_env_proxy.rs",
    "tests/capability_egress_proxy_opt_in.rs",
    "tests/hardened_backend_env_proxy.rs",
    "tests/loopback_backend_env_proxy.rs",
    "tests/redact_memory_peak.rs",
    "tests/secret_injection_tests.rs",
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// Finds any use of `unsafe` or opt-in to it in one parsed file.
#[derive(Default)]
struct UnsafeFinder {
    found: bool,
}

impl<'ast> syn::visit::Visit<'ast> for UnsafeFinder {
    fn visit_expr_unsafe(&mut self, node: &'ast syn::ExprUnsafe) {
        self.found = true;
        syn::visit::visit_expr_unsafe(self, node);
    }

    fn visit_signature(&mut self, node: &'ast syn::Signature) {
        self.found |= node.unsafety.is_some();
        syn::visit::visit_signature(self, node);
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        self.found |= node.unsafety.is_some();
        syn::visit::visit_item_impl(self, node);
    }

    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        self.found |= node.unsafety.is_some();
        syn::visit::visit_item_trait(self, node);
    }

    fn visit_item_foreign_mod(&mut self, node: &'ast syn::ItemForeignMod) {
        // `extern` blocks declare foreign items that only `unsafe` can call.
        self.found = true;
        syn::visit::visit_item_foreign_mod(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        // A macro body is opaque tokens to the parser: `unsafe` written there
        // is found by keyword, never by a string that merely spells it.
        let buffer = syn::buffer::TokenBuffer::new2(node.tokens.clone());
        self.found |= has_unsafe_keyword(buffer.begin());
        syn::visit::visit_macro(self, node);
    }

    fn visit_attribute(&mut self, node: &'ast syn::Attribute) {
        // `#[unsafe(no_mangle)]`, and `unsafe_code` anywhere in an `allow`,
        // `expect`, `cfg_attr` or combined lint list.
        let lint_list = match &node.meta {
            syn::Meta::List(list)
                if list.path.is_ident("allow")
                    || list.path.is_ident("expect")
                    || list.path.is_ident("cfg_attr") =>
            {
                list.tokens.to_string().contains("unsafe_code")
            }
            _ => false,
        };
        self.found |= node.path().is_ident("unsafe") || lint_list;
        syn::visit::visit_attribute(self, node);
    }
}

/// Whether the tokens from `cursor` hold the `unsafe` keyword, or
/// `unsafe_code`, at any depth.
fn has_unsafe_keyword(mut cursor: syn::buffer::Cursor<'_>) -> bool {
    while !cursor.eof() {
        if let Some((ident, next)) = cursor.ident() {
            if ident == "unsafe" || ident == "unsafe_code" {
                return true;
            }
            cursor = next;
        } else if let Some((inside, _, _, next)) = cursor.any_group() {
            if has_unsafe_keyword(inside) {
                return true;
            }
            cursor = next;
        } else if let Some((_, next)) = cursor.token_tree() {
            cursor = next;
        } else {
            break;
        }
    }
    false
}

/// Whether the Rust source in `text` uses or opts into `unsafe`. A file that
/// does not parse fails the test by name rather than passing unread.
fn uses_unsafe(path: &Path, text: &str) -> bool {
    let file = syn::parse_file(text)
        .unwrap_or_else(|error| panic!("{} does not parse: {error}", path.display()));
    let mut finder = UnsafeFinder::default();
    syn::visit::Visit::visit_file(&mut finder, &file);
    finder.found
}

fn sites(root: &Path, dirs: &[&str]) -> BTreeSet<String> {
    let mut files = Vec::new();
    for dir in dirs {
        let path = root.join(dir);
        if path.is_file() {
            files.push(path);
        } else {
            rust_files(&path, &mut files);
        }
    }
    files
        .into_iter()
        .filter(|path| std::fs::read_to_string(path).is_ok_and(|text| uses_unsafe(path, &text)))
        .map(|path| {
            path.strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect()
}

#[test]
fn a18_unsafe_appears_only_in_the_scoped_modules() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let found = sites(root, &["src", "benches", "examples", "build.rs"]);
    let allowed: BTreeSet<String> = ALLOWED.iter().map(|path| (*path).to_owned()).collect();
    assert_eq!(
        found, allowed,
        "unsafe outside ADR-016/ADR-028's list, or a listed module without it"
    );
}

#[test]
fn a18_test_exemptions_are_the_recorded_ones() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let found = sites(root, &["tests"]);
    let exempt: BTreeSet<String> = TEST_EXEMPT.iter().map(|path| (*path).to_owned()).collect();
    assert_eq!(found, exempt, "a new unsafe site in tests/");
}

#[test]
fn the_scan_sees_every_form_of_unsafe() {
    let path = Path::new("fixture.rs");
    for source in [
        "fn f() { unsafe { g() } }",
        "unsafe fn f() {}",
        "unsafe impl Send for T {}",
        "unsafe trait T {}",
        "unsafe extern \"C\" { fn g(); }",
        "#[unsafe(no_mangle)] fn f() {}",
        "#![allow(unsafe_code)]",
        "#[expect(unsafe_code)] fn f() {}",
        "#[allow(dead_code, unsafe_code)] fn f() {}",
        "#[cfg_attr(test, allow(unsafe_code))] fn f() {}",
        "m! { unsafe { g() } }",
        "macro_rules! m { () => { unsafe { g() } }; }",
        "fn f() { m!(#[allow(unsafe_code)] x); }",
    ] {
        assert!(uses_unsafe(path, source), "missed: {source}");
    }
    for source in [
        "fn f() { let s = \"unsafe { }\"; }",
        "// unsafe { }\nfn f() {}",
        "#[allow(dead_code)] fn f() {}",
        "fn f() { println!(\"unsafe {}\", 1); }",
    ] {
        assert!(!uses_unsafe(path, source), "false hit: {source}");
    }
}

#[test]
fn a11_every_unsafe_block_in_win_cred_names_its_contract() {
    every_unsafe_block_names_its_contract("src/win_cred.rs");
}

#[test]
fn every_unsafe_block_in_the_macos_process_table_names_its_contract() {
    every_unsafe_block_names_its_contract("src/transport/stdio_sweep_macos.rs");
}

#[test]
fn the_close_range_call_names_its_contract() {
    every_unsafe_block_names_its_contract("src/preview_sandbox/linux/close_range.rs");
}

/// `close_inherited` is child-side only: in the gateway it would close the
/// gateway's own descriptors. Its one caller is the helper's first step.
#[test]
fn only_the_linux_helper_closes_inherited_descriptors() {
    let mut files = Vec::new();
    rust_files(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    let callers: BTreeSet<String> = files
        .iter()
        .filter(|path| {
            std::fs::read_to_string(path).is_ok_and(|text| text.contains("close_inherited("))
        })
        .filter_map(|path| path.strip_prefix(env!("CARGO_MANIFEST_DIR")).ok())
        .map(|path| path.to_string_lossy().replace('\\', "/"))
        .collect();
    let expected: BTreeSet<String> = [
        "src/preview_sandbox/linux/close_range.rs",
        "src/preview_sandbox/linux/helper.rs",
        "src/unsafe_allowlist_tests.rs",
    ]
    .map(String::from)
    .into();
    assert_eq!(callers, expected);
}

/// ADR-030 and its one amendment name every libproc call the macOS process
/// table may make; a new one needs a new amendment, so this list fails first.
#[test]
fn the_macos_process_table_calls_only_the_libproc_functions_adr_030_names() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/transport/stdio_sweep_macos.rs");
    let text = std::fs::read_to_string(&path).expect("read the macOS process table");
    let mut called = BTreeSet::new();
    for (at, _) in text.match_indices("libc::proc_") {
        let rest = &text[at + "libc::".len()..];
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        // A call, not a type such as `libc::proc_bsdinfo`.
        if rest[name.len()..].starts_with('(') {
            called.insert(name);
        }
    }
    let named: BTreeSet<String> = ["proc_listallpids", "proc_pid_rusage", "proc_pidinfo"]
        .map(String::from)
        .into();
    assert_eq!(
        called, named,
        "libproc calls beyond ADR-030 and its amendment"
    );
}

fn every_unsafe_block_names_its_contract(file: &str) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(file);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|_| panic!("read {file}"));
    let lines: Vec<&str> = text.lines().collect();
    let mut blocks = 0;
    for (index, line) in lines.iter().enumerate() {
        if !line.contains("unsafe {") {
            continue;
        }
        blocks += 1;
        // The comment run directly above the block holds the SAFETY line.
        let named = lines[..index]
            .iter()
            .rev()
            .take_while(|above| above.trim_start().starts_with("//"))
            .any(|above| above.trim_start().starts_with("// SAFETY:"));
        assert!(
            named,
            "{file}:{}: unsafe block without a // SAFETY: comment",
            index + 1
        );
    }
    assert!(
        blocks > 0,
        "no unsafe block found: the scan is reading the wrong file"
    );
}
