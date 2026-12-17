// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A Google disconnect at the store boundary: the provider is left out of it
//! while another entry still holds Google token material.

use super::commit::{account, empty_store};
use super::{GrantVersion, ProviderFamily, grant};

fn version(record: &super::GrantRecord) -> GrantVersion {
    GrantVersion {
        generation: record.generation.clone(),
        token_revision: record.token_revision,
        authorization_epoch: record.authorization_epoch,
        descriptor_revision: record.descriptor_revision.clone(),
    }
}

#[test]
fn google_revoke_is_withheld_while_another_entry_holds_tokens() {
    // GIVEN: two entries, neither saying what it is
    let (_root, _settings, store) = empty_store(16);
    store.commit_grant(&account("alice"), &grant()).unwrap();
    store.commit_grant(&account("bob"), &grant()).unwrap();
    // WHEN
    let material = store
        .revoke_capturing(&account("alice"), ProviderFamily::Google)
        .unwrap()
        .expect("a disconnect that holds a grant says what it did");
    // THEN: the tokens are gone and the provider is not asked
    assert!(material.withheld_for_test());
    assert!(material.tokens_for_test().is_empty());
    assert!(store.google_grant_held().unwrap(), "bob still holds one");
}

#[test]
fn google_revoke_of_the_only_holder_sends_both_tokens() {
    // GIVEN
    let (_root, _settings, store) = empty_store(16);
    store.commit_grant(&account("alice"), &grant()).unwrap();
    // WHEN
    let material = store
        .revoke_capturing(&account("alice"), ProviderFamily::Google)
        .unwrap()
        .expect("tokens held");
    // THEN
    assert!(!material.withheld_for_test());
    assert_eq!(material.tokens_for_test().len(), 2);
    assert!(!store.google_grant_held().unwrap());
}

#[test]
fn an_entry_that_says_it_is_not_google_does_not_hold_a_revoke_back() {
    // GIVEN: Bob's entry was committed by a non-Google descriptor
    let (_root, _settings, store) = empty_store(16);
    store.commit_grant(&account("alice"), &grant()).unwrap();
    store
        .commit_grant_as(&account("bob"), &grant(), ProviderFamily::Other)
        .unwrap();
    // WHEN
    let material = store
        .revoke_capturing(&account("alice"), ProviderFamily::Google)
        .unwrap()
        .expect("tokens held");
    // THEN
    assert!(!material.withheld_for_test());
}

#[test]
fn a_google_commit_clears_a_stale_not_google_mark() {
    // GIVEN: Bob was once committed as non-Google, then reconnected as Google
    let (_root, _settings, store) = empty_store(16);
    store.commit_grant(&account("alice"), &grant()).unwrap();
    store
        .commit_grant_as(&account("bob"), &grant(), ProviderFamily::Other)
        .unwrap();
    store
        .commit_grant_as(&account("bob"), &grant(), ProviderFamily::Google)
        .unwrap();
    // WHEN
    let material = store
        .revoke_capturing(&account("alice"), ProviderFamily::Google)
        .unwrap()
        .expect("a disconnect that holds a grant says what it did");
    // THEN: Bob counts again
    assert!(material.withheld_for_test());
}

#[test]
fn a_refresh_keeps_the_entry_family() {
    // GIVEN: Bob is non-Google and his tokens rotate
    let (_root, _settings, store) = empty_store(16);
    store.commit_grant(&account("alice"), &grant()).unwrap();
    let first = grant();
    store
        .commit_grant_as(&account("bob"), &first, ProviderFamily::Other)
        .unwrap();
    let mut next = first.clone();
    next.token_revision += 1;
    next.access_token = "rotated-access".to_owned();
    store
        .refresh_tokens(&account("bob"), &version(&first), &next)
        .unwrap();
    // WHEN
    let material = store
        .revoke_capturing(&account("alice"), ProviderFamily::Google)
        .unwrap()
        .expect("tokens held");
    // THEN: the rotation did not turn Bob into a Google holder
    assert!(!material.withheld_for_test());
}

#[test]
fn a_refresh_leaves_an_unmarked_entry_unmarked() {
    // GIVEN: Bob's entry says nothing about its provider, and his tokens rotate
    let (_root, _settings, store) = empty_store(16);
    store.commit_grant(&account("alice"), &grant()).unwrap();
    let first = grant();
    store.commit_grant(&account("bob"), &first).unwrap();
    let mut next = first.clone();
    next.token_revision += 1;
    store
        .refresh_tokens(&account("bob"), &version(&first), &next)
        .unwrap();
    // WHEN
    let material = store
        .revoke_capturing(&account("alice"), ProviderFamily::Google)
        .unwrap()
        .expect("a disconnect that holds a grant says what it did");
    // THEN: the rotation marked nothing, so Bob still counts as a holder
    assert!(material.withheld_for_test());
}

#[test]
fn a_disconnected_sibling_holds_nothing() {
    // GIVEN
    let (_root, _settings, store) = empty_store(16);
    store.commit_grant(&account("alice"), &grant()).unwrap();
    store.commit_grant(&account("bob"), &grant()).unwrap();
    store
        .revoke_capturing(&account("bob"), ProviderFamily::Other)
        .unwrap();
    // WHEN
    let material = store
        .revoke_capturing(&account("alice"), ProviderFamily::Google)
        .unwrap()
        .expect("tokens held");
    // THEN
    assert!(!material.withheld_for_test());
}

#[test]
fn a_sibling_waiting_for_reconnect_still_holds() {
    // GIVEN: Bob's grant was fenced but keeps its record
    let (_root, _settings, store) = empty_store(16);
    let record = grant();
    store.commit_grant(&account("alice"), &record).unwrap();
    store.commit_grant(&account("bob"), &record).unwrap();
    store
        .fence_expected_version(&account("bob"), &version(&record))
        .unwrap();
    // WHEN
    let material = store
        .revoke_capturing(&account("alice"), ProviderFamily::Google)
        .unwrap()
        .expect("a disconnect that holds a grant says what it did");
    // THEN
    assert!(material.withheld_for_test());
}

#[test]
fn repeating_a_disconnect_is_not_reported_as_withheld() {
    // GIVEN: Alice is already disconnected and Bob holds a grant
    let (_root, _settings, store) = empty_store(16);
    store.commit_grant(&account("alice"), &grant()).unwrap();
    store.commit_grant(&account("bob"), &grant()).unwrap();
    store
        .revoke_capturing(&account("alice"), ProviderFamily::Google)
        .unwrap();
    // WHEN
    let again = store
        .revoke_capturing(&account("alice"), ProviderFamily::Google)
        .unwrap();
    // THEN: nothing was held, so nothing was withheld
    assert!(again.is_none());
}

#[test]
fn a_non_google_revoke_ignores_every_other_entry() {
    // GIVEN
    let (_root, _settings, store) = empty_store(16);
    store.commit_grant(&account("alice"), &grant()).unwrap();
    store.commit_grant(&account("bob"), &grant()).unwrap();
    // WHEN
    let material = store
        .revoke_capturing(&account("alice"), ProviderFamily::Other)
        .unwrap()
        .expect("tokens held");
    // THEN
    assert!(!material.withheld_for_test());
    assert_eq!(material.tokens_for_test().len(), 2);
}

#[test]
fn the_debug_output_of_revoke_material_hides_tokens_and_names_the_family() {
    // GIVEN: material holding both tokens of a Google grant
    let (_root, _settings, store) = empty_store(16);
    let record = grant();
    store.commit_grant(&account("alice"), &record).unwrap();
    let material = store
        .revoke_capturing(&account("alice"), ProviderFamily::Google)
        .unwrap()
        .expect("tokens held");
    // WHEN
    let shown = format!("{material:?}");
    // THEN: no token value appears, and the family does
    assert!(!shown.contains(&record.access_token), "{shown}");
    assert!(
        !shown.contains(record.refresh_token.as_deref().unwrap()),
        "{shown}"
    );
    assert!(shown.contains("Google"), "{shown}");
}

#[test]
fn a_stored_hold_survives_a_reopen() {
    // GIVEN: a hold written
    let (_root, settings, store) = empty_store(16);
    assert_eq!(store.google_hold().unwrap(), None);
    store.hold_google(5_000).unwrap();
    // WHEN: the store is opened again
    drop(store);
    let reopened = super::PersonalAccountStore::open(settings).unwrap();
    // THEN: the same time is read back
    assert_eq!(reopened.google_hold().unwrap(), Some(5_000));
}

#[test]
fn a_hold_never_moves_earlier_in_the_store() {
    // GIVEN: a hold at 5000
    let (_root, _settings, store) = empty_store(16);
    store.hold_google(5_000).unwrap();
    // WHEN: an earlier and an equal time are offered
    store.hold_google(4_000).unwrap();
    store.hold_google(5_000).unwrap();
    // THEN: it stays; a later one raises it
    assert_eq!(store.google_hold().unwrap(), Some(5_000));
    store.hold_google(6_000).unwrap();
    assert_eq!(store.google_hold().unwrap(), Some(6_000));
}

#[test]
fn a_disconnect_does_not_clear_the_hold() {
    // GIVEN: a hold and one connected entry
    let (_root, _settings, store) = empty_store(16);
    store.commit_grant(&account("alice"), &grant()).unwrap();
    store.hold_google(5_000).unwrap();
    // WHEN
    store
        .revoke_capturing(&account("alice"), ProviderFamily::Google)
        .unwrap();
    // THEN
    assert_eq!(store.google_hold().unwrap(), Some(5_000));
}
