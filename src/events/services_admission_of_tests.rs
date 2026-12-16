// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `admission_of`: the live check of the credential a stream was opened
//! with. Covers an API key judged on the live config, a credential that
//! cannot be checked, a binding of another kind, a static bearer judged on
//! its full digest, no credential, and an unreadable clock. The other
//! bindings are judged by the same `binding_live` that the stored
//! subscription rows in `services_tests.rs` cover.

use super::*;
use crate::events::records::Credential;
use crate::events::stream_test_support::{key_caller, keyed_config, services};
use crate::security::audit::CredentialKind as Kind;

fn credential(kind: Kind, binding: Option<LiveBinding>) -> Credential {
    Credential {
        kind,
        principal: "p".to_owned(),
        api_key: None,
        expires_at: None,
        binding,
    }
}

async fn verdict(services: &Services, held: &Credential, backend: &str) -> AccessVerdict {
    services.admission_of(held, Some(backend)).await
}

// 4.13: an API key is re-read from the live config: its backend grant, and
// whether it is still there at all.
#[tokio::test]
async fn an_api_key_is_judged_on_the_live_config() {
    let live = services(keyed_config(&["k1"]));
    let held = key_caller("k1").credential;
    assert_eq!(verdict(&live, &held, "b").await, AccessVerdict::Admits);
    assert_eq!(verdict(&live, &held, "other").await, AccessVerdict::Refuses);
    live.live.set(keyed_config(&[]));
    assert_eq!(verdict(&live, &held, "b").await, AccessVerdict::Refuses);
}

// 4.13: a key credential that names no key, and a bound kind without its
// binding, are refused; they are never waved through.
#[tokio::test]
async fn a_credential_that_cannot_be_checked_is_refused() {
    let live = services(keyed_config(&["k1"]));
    for held in [
        credential(Kind::ApiKey, None),
        credential(Kind::OidcBearer, None),
        credential(Kind::KeyServerToken, None),
        credential(Kind::DashboardSession, None),
        credential(Kind::StaticBearer, None),
    ] {
        assert_eq!(
            verdict(&live, &held, "b").await,
            AccessVerdict::Refuses,
            "{:?}",
            held.kind
        );
    }
}

// 4.13: a binding of another kind than the credential's does not stand in.
#[tokio::test]
async fn a_binding_of_another_kind_is_refused() {
    let live = services(keyed_config(&[]));
    let jti = LiveBinding::KeyServerToken {
        jti: "j".to_owned(),
    };
    let held = credential(Kind::OidcBearer, Some(jti));
    assert_eq!(verdict(&live, &held, "b").await, AccessVerdict::Refuses);
}

// 4.13: the static bearer is live while its full digest is the running one.
#[tokio::test]
async fn a_static_bearer_is_judged_on_its_full_digest() {
    let mut live = services(keyed_config(&[]));
    let (principal, digest) = LiveCredentials::static_bearer(Some("the-bearer"));
    live.credentials.bearer_principal = principal;
    live.credentials.bearer_sha256 = digest.clone();
    let bound = |sha: String| {
        let binding = LiveBinding::StaticBearerSha256 { bearer_sha256: sha };
        credential(Kind::StaticBearer, Some(binding))
    };
    let same = bound(digest.expect("a digest"));
    assert_eq!(verdict(&live, &same, "b").await, AccessVerdict::Admits);
    let other = bound(crate::hashing::sha256_hex(b"another-bearer"));
    assert_eq!(verdict(&live, &other, "b").await, AccessVerdict::Refuses);
}

// 4.14: with no credential presented the check admits, as it does for a
// stored subscription: refusing such a caller under authentication is the
// stream's own rule at open.
#[tokio::test]
async fn no_credential_is_admitted_here() {
    let live = services(keyed_config(&[]));
    let held = credential(Kind::None, None);
    assert_eq!(verdict(&live, &held, "b").await, AccessVerdict::Admits);
}

// 4.13: a clock that cannot be read is no verdict.
#[tokio::test]
async fn an_unreadable_clock_is_undated() {
    let live = services(keyed_config(&["k1"]));
    let held = key_caller("k1").credential;
    let unreadable = crate::clock::test_clock::before_epoch();
    let got = verdict(&live, &held, "b").await;
    drop(unreadable);
    assert_eq!(got, AccessVerdict::Undated);
}
