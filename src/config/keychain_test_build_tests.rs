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
const TEST_SITES: [(&str, &str); 4] = [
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

/// PRESENT: inside each of the two builder functions every platform type is
/// constructed at least once, and each construction sits in a statement whose
/// cfg excludes a test build (`not(test)`); a target cfg alone does not.
#[test]
fn the_real_clients_are_built_only_outside_test_builds() {
    const ROW: &str = "the_real_clients_are_built_only_outside_test_builds";
    let text = std::fs::read_to_string(src().join("config/keychain.rs")).expect("keychain.rs");
    let code = crate::test_source_text::sanitize(&text);
    let mut wrong = Vec::new();
    for head in BUILDERS {
        let Some(body) = body_range(&code, head) else {
            panic!("{ROW}: no body for {head}");
        };
        let body = &code[body];
        for (name, _) in PLATFORM {
            let found = occurrences(body, name);
            if found.is_empty() {
                wrong.push(format!("{head} builds no {name}"));
            }
            for at in found {
                // The cfg must govern the statement that names the type: no `;` may end a
                // statement between the attribute and the name.
                let attr = body[..at].rfind("#[cfg(").map_or("", |cfg| {
                    let end = body[cfg..].find(']').map_or(body.len(), |e| cfg + e);
                    if body[end..at].contains(';') {
                        ""
                    } else {
                        &body[cfg..end]
                    }
                });
                if !attr.contains("not(test)") {
                    wrong.push(format!("{head}: {name} under {attr:?}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{ROW}: {wrong:#?}");
}

/// ABSENT: outside the two builder functions, a platform type is named only in
/// its own file; a test file names one only when it is listed. So a client
/// built anywhere else, by any spelling, alias or function item, fails here.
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
