// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Which store a save goes to: the one a profile pins, else the setting, and
//! `auto` takes files only when no keychain answers.

use super::test_vault::TestVault;
use super::{Resolved, resolve_backend};
use crate::config::SecretStoreChoice;
use crate::secret_store::{SecretStore, StoreError, StoreKind};

fn locked() -> TestVault {
    TestVault::new(
        65_535,
        Err(StoreError::Unavailable("the keychain is locked".to_owned())),
    )
}

#[test]
fn pinned_keychain_never_downgrades() {
    let vault = locked();
    let got = resolve_backend(
        SecretStoreChoice::Auto,
        Some(StoreKind::Keychain),
        Some(&vault as &dyn SecretStore),
    );
    assert!(
        matches!(got, Err(StoreError::Unavailable(_))),
        "S16: a profile pinned to the keychain must refuse when it does not answer, got {got:?}"
    );
}

#[test]
fn explicit_keychain_with_a_failing_probe_refuses() {
    let vault = locked();
    let got = resolve_backend(
        SecretStoreChoice::Keychain,
        None,
        Some(&vault as &dyn SecretStore),
    );
    assert!(
        got.is_err(),
        "S17: `keychain` set and a keychain that does not answer must refuse, got {got:?}"
    );
    let none = resolve_backend(SecretStoreChoice::Keychain, None, None);
    assert!(
        none.is_err(),
        "S17: `keychain` set on a platform without one must refuse, got {none:?}"
    );
}

#[test]
fn pinned_files_stays_files() {
    let vault = TestVault::working();
    let got = resolve_backend(
        SecretStoreChoice::Auto,
        Some(StoreKind::Files),
        Some(&vault as &dyn SecretStore),
    );
    assert_eq!(
        got,
        Ok(Resolved {
            kind: StoreKind::Files,
            fell_back: false
        }),
        "S18: a profile pinned to files stays on files even with a working keychain"
    );
}

#[test]
fn auto_first_selection_reports_its_fallback() {
    let files = Ok(Resolved {
        kind: StoreKind::Files,
        fell_back: true,
    });
    assert_eq!(
        resolve_backend(SecretStoreChoice::Auto, None, None),
        files,
        "S19: auto with no keychain takes files and says so"
    );
    let vault = locked();
    assert_eq!(
        resolve_backend(
            SecretStoreChoice::Auto,
            None,
            Some(&vault as &dyn SecretStore)
        ),
        files,
        "S19: auto with a keychain that does not answer takes files and says so"
    );
    let vault = TestVault::working();
    assert_eq!(
        resolve_backend(
            SecretStoreChoice::Auto,
            None,
            Some(&vault as &dyn SecretStore)
        ),
        Ok(Resolved {
            kind: StoreKind::Keychain,
            fell_back: false
        }),
        "S19: auto with a working keychain takes it"
    );
}
