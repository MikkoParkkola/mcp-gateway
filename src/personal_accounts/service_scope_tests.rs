// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A refresh reply's scope list, judged against the last validated set.
//!
//! `openid`, `email` and Google's documented aliases are ignored; a reply with
//! no list keeps the set; anything else that differs fences the grant into
//! reconnect and its access token never reaches a caller.

use std::sync::atomic::Ordering;

use super::*;

const REPLY_ACCESS: &str = "synthetic-alice-access-scope-reply-private-material-5b7e";
const USERINFO_EMAIL: &str = "https://www.googleapis.com/auth/userinfo.email";
const USERINFO_PROFILE: &str = "https://www.googleapis.com/auth/userinfo.profile";

/// Alice's grant, validated for exactly `scopes`.
fn granted(scopes: &[String]) -> GrantRecord {
    let mut scopes = scopes.to_vec();
    scopes.sort();
    GrantRecord { scopes, ..grant() }
}

fn drive() -> String {
    grant().scopes[0].clone()
}

fn two_scopes() -> Vec<String> {
    vec![drive(), metadata_scope()]
}

/// One refresh of alice against a reply carrying `reply`.
struct Run {
    _tmp: tempfile::TempDir,
    service: AccountService<ScriptedProvider, CountingObserver>,
    prior: CredentialLease,
    outcome: Result<CredentialLease, AccountServiceError>,
    observer_calls: Arc<AtomicUsize>,
}

async fn refresh_with(record: &GrantRecord, reply: Option<Vec<String>>) -> Run {
    let (tmp, store) = seed(&[(&alice(), record.clone())]);
    let provider = ScriptedProvider::new();
    let _calls = provider.ready(&alice(), Ok(rotation(REPLY_ACCESS, reply)));
    let (observer, observer_calls) = counting_observer();
    let service = AccountService::new(store, provider, observer);
    let prior = service.resolve(&alice()).expect("seeded grant resolves");
    let outcome = refuse_scaffold(service.refresh_if_expired(&alice()).await, "refresh");
    Run {
        _tmp: tmp,
        service,
        prior,
        outcome,
        observer_calls,
    }
}

/// The reply is accepted: the new token is released under the unchanged set.
async fn assert_accepted(record: &GrantRecord, reply: Option<Vec<String>>) {
    let run = refresh_with(record, reply).await;
    let lease = run
        .outcome
        .expect("a reply within the validated set is accepted");
    assert_eq!(lease.scopes, record.scopes, "the validated set is kept");
    assert_eq!(lease.authorization_epoch, record.authorization_epoch);
    assert_eq!(
        lease.authorization_generation,
        run.prior.authorization_generation
    );
    let released = run
        .service
        .release(&lease)
        .expect("accepted lease releases");
    assert_eq!(released.access_token, REPLY_ACCESS);
}

/// The reply fenced the grant: reconnect, generation advanced, token withheld.
async fn assert_fenced(record: &GrantRecord, reply: Vec<String>) {
    let run = refresh_with(record, Some(reply)).await;
    assert_eq!(
        domain_err(run.outcome, "scope-mismatched refresh"),
        AccountServiceError::ReconnectRequired
    );
    let (lookup, generation) = run
        .service
        .store()
        .lookup_with_generation(&alice())
        .expect("fenced lookup");
    assert_eq!(
        lookup,
        AccountLookup::ReconnectRequired(expected_version(record)),
        "the fence keeps the validated version and writes no reply token"
    );
    assert!(
        generation > run.prior.authorization_generation,
        "the fence must advance the authorization generation"
    );
    assert_eq!(
        domain_err(run.service.release(&run.prior), "prior lease after fence"),
        AccountServiceError::ReconnectRequired
    );
    assert_eq!(
        domain_err(run.service.resolve(&alice()), "resolve after fence"),
        AccountServiceError::ReconnectRequired
    );
    assert_eq!(
        run.observer_calls.load(Ordering::SeqCst),
        0,
        "no access token is released"
    );
}

#[test]
fn refresh_without_scope_field_keeps_last_validated_set() {
    block_on(assert_accepted(&granted(&two_scopes()), None));
}

#[test]
fn refresh_ignores_openid_email_and_their_aliases() {
    let mut reply = two_scopes();
    reply.extend(["openid", "email", "userinfo.email", USERINFO_EMAIL].map(String::from));
    block_on(assert_accepted(&granted(&two_scopes()), Some(reply)));
}

/// O7: Google spells the email and profile scopes as full URIs; both normalize
/// to the short names a descriptor lists.
#[test]
fn full_userinfo_uri_accepted() {
    let record = granted(&[drive(), "profile".into()]);
    let reply = [
        drive(),
        "openid".into(),
        USERINFO_EMAIL.into(),
        USERINFO_PROFILE.into(),
    ];
    block_on(assert_accepted(&record, Some(reply.to_vec())));
}

#[test]
fn refresh_missing_required_scope_fences_and_withholds_token() {
    let reply = vec![drive()];
    block_on(assert_fenced(&granted(&two_scopes()), reply));
}

#[test]
fn refresh_with_foreign_scope_fences_and_withholds_token() {
    // A broader scope, and the profile alias a descriptor never listed.
    for foreign in [full_drive_scope(), USERINFO_PROFILE.into()] {
        block_on(assert_fenced(&granted(&[drive()]), vec![drive(), foreign]));
    }
}
