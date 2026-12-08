// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A Google grant the manifest does not index by subject is never released:
//! no disconnect could have found it, so its fence cannot be trusted. Other
//! issuers' unindexed grants keep releasing.

use super::*;

/// Drop the manifest's subject index for `account`, in memory only, as a
/// manifest that never indexed it would read.
fn forget_subject(
    service: &AccountService<CountingProvider, CountingObserver>,
    account: &AccountKey,
) {
    let digest = account.digest().expect("digest");
    let mut held = service.store().lock_authority();
    let entry = held
        .as_mut()
        .and_then(|authority| authority.entries.get_mut(&digest))
        .expect("an entry");
    entry.provider_subject = None;
}

#[test]
fn unindexed_google_grant_is_refused_at_release() {
    // GIVEN: Google grants, with and without the issuer's trailing slash,
    // each leased and then found unindexed
    let slashed = AccountKey {
        oauth_issuer: "https://accounts.google.com/".into(),
        ..alice()
    };
    let fx = Fixture::seeded(&[(&alice(), grant()), (&slashed, grant())]);
    for account in [alice(), slashed] {
        let lease = refuse_scaffold(fx.service.resolve(&account), "lease").expect("leased");
        forget_subject(&fx.service, &account);
        // WHEN: the lease is released
        let released = refuse_scaffold(fx.service.release(&lease), "release");
        // THEN: refused as a reconnect, and nothing was published
        assert!(
            matches!(released, Err(AccountServiceError::ReconnectRequired)),
            "an unindexed Google grant must not be released ({}): {released:?}",
            account.oauth_issuer
        );
    }
    fx.assert_quiet("unindexed Google release");
}

#[test]
fn unindexed_non_google_grant_is_still_released() {
    // GIVEN: another issuer's grant, leased and then found unindexed
    let account = alice_other_issuer();
    let fx = Fixture::seeded(&[(&account, grant())]);
    let lease = refuse_scaffold(fx.service.resolve(&account), "lease").expect("leased");
    forget_subject(&fx.service, &account);
    // WHEN: the lease is released
    let released = refuse_scaffold(fx.service.release(&lease), "release");
    // THEN: released as before
    assert_eq!(
        released.expect("a non-Google grant keeps releasing"),
        expected_credentials(&grant())
    );
}
