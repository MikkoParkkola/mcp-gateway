// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The Google scope rule at refresh: the scopes a refresh leaves on the grant
//! must equal what the CURRENT descriptor configures, identity scopes aside.
//! Any other answer fences the grant into reconnect-required through the
//! expected-version fence. Providers that are not Google keep the rule
//! `service_refresh_tests` pins.

use super::*;

const DRIVE: &str = "https://www.googleapis.com/auth/drive.readonly";

/// The scripted provider, answering for a Google descriptor configured with
/// `configured`.
struct Google {
    scripted: ScriptedProvider,
    configured: Vec<String>,
}

impl RefreshProvider for Google {
    fn refresh(
        &self,
        account: &AccountKey,
        current: &GrantRecord,
    ) -> impl Future<Output = Result<TokenRefresh, ProviderRefreshError>> + Send {
        self.scripted.refresh(account, current)
    }

    fn google_scopes(&self, _account: &AccountKey) -> Option<Vec<String>> {
        Some(self.configured.clone())
    }
}

fn owned(scopes: &[&str]) -> Vec<String> {
    scopes.iter().map(|scope| (*scope).to_owned()).collect()
}

/// What one refresh left: the seeded grant, the answer and the durable state.
type Refreshed = (
    GrantRecord,
    Result<CredentialLease, AccountServiceError>,
    AccountLookup,
);

/// One expired grant holding `stored`, refreshed once against a descriptor
/// configured with `configured`, the provider answering `answered`.
fn refresh_once(stored: &[&str], configured: &[&str], answered: Option<&[&str]>) -> Refreshed {
    block_on(async {
        let mut record = grant();
        record.scopes = owned(stored);
        record.scopes.sort();
        let (_tmp, store) = seed(&[(&alice(), record.clone())]);
        let scripted = ScriptedProvider::new();
        let calls = scripted.ready(
            &alice(),
            Ok(rotation(
                "synthetic-alice-access-scope-rule-private-material-5b7e",
                answered.map(owned),
            )),
        );
        let provider = Google {
            scripted,
            configured: owned(configured),
        };
        let (observer, _observer_calls) = counting_observer();
        let service = AccountService::new(store, provider, observer);
        let refreshed =
            refuse_scaffold(service.refresh_if_expired(&alice()).await, "google refresh");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "one provider round trip");
        let durable = service
            .store()
            .lookup(&alice())
            .expect("lookup after refresh");
        (record, refreshed, durable)
    })
}

#[track_caller]
fn assert_fenced(case: Refreshed) {
    let (record, refreshed, durable) = case;
    assert_eq!(
        refreshed.err(),
        Some(AccountServiceError::ReconnectRequired),
        "a scope mismatch is reported as reconnect-required"
    );
    assert_eq!(
        durable,
        AccountLookup::ReconnectRequired(expected_version(&record)),
        "the fence is the expected-version fence on the grant that was refreshed"
    );
}

#[test]
fn refresh_wider_than_descriptor_fences_reconnect_required() {
    let wider = [DRIVE, "https://www.googleapis.com/auth/drive"];
    assert_fenced(refresh_once(&[DRIVE], &[DRIVE], Some(&wider)));
}

#[test]
fn refresh_narrower_than_descriptor_fences_reconnect_required() {
    let both = [DRIVE, "https://www.googleapis.com/auth/gmail.readonly"];
    assert_fenced(refresh_once(&both, &both, Some(&[DRIVE])));
}

#[test]
fn refresh_omitted_scope_keeps_stored_set_and_commits() {
    let (record, refreshed, durable) = refresh_once(&[DRIVE], &[DRIVE], None);
    let lease = refreshed.expect("an omitted scope is the stored set, which matches");
    assert_eq!(lease.scopes, record.scopes);
    assert_eq!(lease.authorization_epoch, record.authorization_epoch);
    assert_eq!(expect_connected(durable).scopes, record.scopes);
}

#[test]
fn refresh_omitted_scope_still_checks_the_stored_set_against_the_descriptor() {
    let configured = [DRIVE, "https://www.googleapis.com/auth/gmail.readonly"];
    assert_fenced(refresh_once(&[DRIVE], &configured, None));
}

#[test]
fn refresh_alias_only_difference_commits_without_fence() {
    let (record, refreshed, durable) = refresh_once(
        &[DRIVE, "openid"],
        &[DRIVE, "openid", "email"],
        Some(&["https://www.googleapis.com/auth/userinfo.email", DRIVE]),
    );
    let lease = refreshed.expect("identity scopes alone never fence");
    assert_eq!(
        lease.authorization_epoch, record.authorization_epoch,
        "the same API access is the same authorization"
    );
    expect_connected(durable);
}

#[test]
fn refresh_unmapped_google_scope_fences() {
    assert_fenced(refresh_once(&[DRIVE], &[DRIVE], Some(&[DRIVE, "drive"])));
}
