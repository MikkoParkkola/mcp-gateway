// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `admission_of`: the live check of the credential a stream was opened
//! with. Covers an API key judged on the live config, a credential that
//! cannot be checked, a binding of another kind, a static bearer judged on
//! its full digest, a key-server token live and then revoked, a delegated
//! bearer admitted and then refused once delegated bearers are switched off,
//! a dashboard session live and then logged out, no credential, and an
//! unreadable clock. Each binding row goes through `admission_of` itself, so
//! a stream's credential is shown to be judged as a stored subscription's
//! is, not assumed to be.

use super::tests::running;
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

// 4.13: a key-server token a stream holds is live until the key server
// revokes it.
#[tokio::test]
async fn a_key_server_token_is_live_until_revoked() {
    let ks = super::tests::key_server(false);
    let now = crate::clock::unix_secs().expect("a readable clock");
    crate::key_server::store::activate_for_test(
        ks.store.as_ref(),
        ks.config.token_ttl_secs,
        crate::key_server::TemporaryToken {
            issuance_row: None,
            jti: "held".into(),
            token: "mcpgw_held".into(),
            identity: crate::key_server::oidc::VerifiedIdentity::for_test(
                "u",
                "u@corp.example",
                None,
                Vec::new(),
                "https://idp",
            ),
            scopes: crate::key_server::store::TokenScopes {
                backends: vec!["x".into()],
                tools: Vec::new(),
                rate_limit: 0,
            },
            iat: now,
            exp: now + 600,
            client_ip: None,
        },
    );
    let live = running(std::sync::Arc::clone(&ks));
    let jti = LiveBinding::KeyServerToken {
        jti: "held".to_owned(),
    };
    let held = credential(Kind::KeyServerToken, Some(jti));
    assert_eq!(verdict(&live, &held, "x").await, AccessVerdict::Admits);
    ks.store.revoke_by_jti("held").await;
    assert_eq!(
        verdict(&live, &held, "x").await,
        AccessVerdict::Refuses,
        "revoked"
    );
}

// 4.13: a delegated bearer a stream holds is live while the running key
// server still accepts it, and refused once delegated bearers are off.
#[tokio::test]
async fn a_delegated_bearer_is_live_while_the_key_server_accepts_it() {
    let ks = super::tests::key_server(true);
    let now = crate::clock::unix_secs().expect("a readable clock");
    let binding = LiveBinding::OidcBearer {
        issuer: "https://idp".into(),
        subject: "u".into(),
        email: "u@corp.example".into(),
        groups: Vec::new(),
        issued_at: Some(now),
        provider_sha256: crate::gateway::auth::live::provider_fingerprint(&ks, "https://idp"),
        trusted_email: None,
    };
    let held = credential(Kind::OidcBearer, Some(binding));
    assert_eq!(
        verdict(&running(ks), &held, "x").await,
        AccessVerdict::Admits
    );
    let switched_off = super::tests::key_server(false);
    // Control: the provider the bearer was bound to is unchanged, so the
    // refusal comes from delegated bearers being off.
    assert_eq!(
        crate::gateway::auth::live::provider_fingerprint(&switched_off, "https://idp"),
        crate::gateway::auth::live::provider_fingerprint(
            &super::tests::key_server(true),
            "https://idp"
        ),
        "the same provider"
    );
    let off = running(switched_off);
    assert_eq!(
        verdict(&off, &held, "x").await,
        AccessVerdict::Refuses,
        "delegated bearers switched off"
    );
}

// 4.13: a dashboard session a stream holds is live until it is logged out.
#[tokio::test]
async fn a_dashboard_session_is_live_until_logout() {
    let dashboard = std::sync::Arc::new(crate::gateway::auth::DashboardBootstrap::new());
    let handle = dashboard.issue_session();
    let binding = LiveBinding::DashboardSession {
        session_sha256: crate::hashing::sha256_hex(handle.as_bytes()),
    };
    let held = credential(Kind::DashboardSession, Some(binding));
    let live = super::tests::with(LiveCredentials {
        dashboard: Some(std::sync::Arc::clone(&dashboard)),
        ..LiveCredentials::default()
    });
    assert_eq!(verdict(&live, &held, "x").await, AccessVerdict::Admits);
    let limits = crate::gateway::auth::SessionLimits::default();
    assert!(dashboard.revoke(&handle, crate::gateway::auth::Now::read(), &limits));
    assert_eq!(
        verdict(&live, &held, "x").await,
        AccessVerdict::Refuses,
        "logged out"
    );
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
