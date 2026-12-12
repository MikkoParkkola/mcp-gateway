// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Row W9 (v): the env files' change digest is keyed. Two processes stand in
//! as two keys: the same bytes digest differently under each, the same key
//! agrees with itself, and neither is the bare SHA-256.

use super::super::{keyed_digest, keyed_digest_with};

#[test]
fn w9_v_two_keys_digest_one_file_differently() {
    let file = b"W9_KEY=W9-DIGEST-MARKER\n";
    let first = keyed_digest_with(&[1; 32], file);
    let second = keyed_digest_with(&[2; 32], file);
    assert_ne!(first, second, "a digest depends on its process's key");
    assert_eq!(
        first,
        keyed_digest_with(&[1; 32], file),
        "one key is stable"
    );
    assert_eq!(
        keyed_digest(file),
        keyed_digest(file),
        "the process key is drawn once"
    );
    let bare: [u8; 32] = {
        use sha2::Digest as _;
        sha2::Sha256::digest(file).into()
    };
    assert_ne!(keyed_digest(file), bare, "not the bare SHA-256");
}

/// The digest an overlay stores for a loaded file, the one the reload poll
/// compares, is the keyed digest of the file's bytes: no call site hashes
/// bare. (That the process key is drawn at random, not fixed, is a fact of
/// `keyed_digest`'s code; one process cannot observe it.)
#[test]
fn w9_v_a_loaded_files_stored_digest_is_the_keyed_one() {
    let text = "W9_KEY=W9-STORED-DIGEST-MARKER\n";
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("a.env");
    crate::gateway::test_helpers::write_owner_only(&path, text).expect("write owner-only");
    let mut overlay = super::super::EnvOverlay::default();
    overlay.apply_file(&path).expect("the env file loads");
    let stored = overlay.sources.first().expect("one source").digest;
    assert_eq!(
        stored,
        keyed_digest(text.as_bytes()),
        "the keyed digest is stored"
    );
    let bare: [u8; 32] = {
        use sha2::Digest as _;
        sha2::Sha256::digest(text.as_bytes()).into()
    };
    assert_ne!(stored, bare, "not the bare SHA-256");
}
