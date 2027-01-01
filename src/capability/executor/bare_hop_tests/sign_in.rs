// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Reads that carry the sign-in of the person who calls: it stays at the first
//! origin, and there it is still renewed.

use super::*;
use crate::capability::CapabilityExecutionContext;
use crate::identity_propagation::{
    AccountStrategyRegistry, BackendDescriptor, IdentityPropagation, InstalledAccount, Minter,
    PropagatedCredential, PropagationError,
};
use crate::key_server::oidc::VerifiedIdentity;
use crate::personal_accounts::config::DescriptorMode;

const SIGNED_IN: &str = "Bearer fixture-sign-in";
const AUDIENCE: &str = "https://partner.invalid/";

/// Gives every caller the same sign-in.
struct Gives;

#[async_trait::async_trait]
impl IdentityPropagation for Gives {
    async fn propagate(
        &self,
        identity: &VerifiedIdentity,
        _backend: &BackendDescriptor,
    ) -> Result<PropagatedCredential, PropagationError> {
        let subject_key = identity.stable_actor_id();
        Ok(PropagatedCredential {
            headers: vec![("Authorization".to_owned(), SIGNED_IN.to_owned())],
            expires_at: crate::clock::utc_now().expect("clock").timestamp() + 3600,
            expiry_synthetic: false,
            cache_binding: subject_key.clone(),
            subject_key,
            audience: AUDIENCE.to_owned(),
            scopes: Vec::new(),
        })
    }
}

/// Calls `/start` on `first` as a signed-in person.
async fn call_signed_in(first: &Site, cas: &[&str]) -> crate::Result<Value> {
    let accounts = AccountStrategyRegistry::default();
    let account = InstalledAccount {
        descriptor_id: "mine".to_owned(),
        provider: "partner".to_owned(),
        audience: AUDIENCE.to_owned(),
        required: false,
        token_exchange_endpoint: None,
        token_exchange_scope: None,
        fingerprint: String::new(),
        minter: Minter::External(Arc::new(Gives)),
    };
    accounts.install(account, DescriptorMode::External);
    let person = VerifiedIdentity::for_test(
        "person",
        "person@example.com",
        None,
        Vec::new(),
        "https://identity.example",
    );
    let tool = Tool::get(format!("https://first.test:{}/start", first.port))
        .headers(&["x-note: none"])
        .rest(
            "auth:\n  required: true\n  type: bearer\n  key: oauth:partner\n  \
             account: mine",
        )
        .parsed();
    let executor = trusting(cas).with_account_strategies(Arc::new(accounts));
    let context = CapabilityExecutionContext::default().with_verified_identity(Arc::new(person));
    bounded(executor.execute_with_context(&tool, json!({}), context)).await
}

/// Row 4.
#[tokio::test]
async fn a_persons_sign_in_does_not_go_to_another_origin() {
    let (second, second_ca) = Site::start_tls(&["second.test"], |_, _| Say::Json("{}")).await;
    let to = format!("https://second.test:{}/landed", second.port);
    let (first, ca) = Site::start_tls(&["first.test"], move |_, _| moved(to.clone())).await;
    let outcome = call_signed_in(&first, &[&ca, &second_ca]).await;
    let got = first.got();
    assert_eq!(got.len(), 1, "premise: {outcome:?}");
    assert_eq!(got[0].header("authorization"), Some(SIGNED_IN), "premise");
    let got = second.got();
    assert_eq!(got.len(), 1, "{outcome:?}");
    assert!(got[0].is_bare(), "{got:?}");
    outcome.expect("answered");
}

/// Row 34: a 401 after a hop inside the first origin keeps its type, by which
/// the sign-in is renewed.
#[tokio::test]
async fn a_401_at_home_after_a_hop_still_renews_the_sign_in() {
    let (first, ca) = Site::start_tls(&["first.test"], |got, _| {
        if got.target().ends_with("/start") {
            moved("/hop")
        } else {
            Say::Status(401)
        }
    })
    .await;
    let outcome = call_signed_in(&first, &[&ca]).await;
    let got = first.got();
    assert_eq!(got.len(), 2, "premise: {outcome:?}");
    for one in &got {
        assert_eq!(one.header("authorization"), Some(SIGNED_IN), "{one:?}");
    }
    let error = outcome.expect_err("not signed in");
    assert!(matches!(error, crate::Error::Http(_)), "{error:?}");
}
