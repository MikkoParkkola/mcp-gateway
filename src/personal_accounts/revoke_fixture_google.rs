// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The Google flavour of the consent fixture: descriptors with provider
//! `google` and an `https://` scope, metadata naming a JWKS served on
//! loopback, and grant answers carrying an ID token that key signed.

use std::sync::Arc;

use axum::Router;
use axum::routing::get;
use serde_json::{Value, json};

use super::{Flavour, ISSUER, RevocationEndpoint, RevokeFixture, offline};
use crate::gateway::oauth::{GatewayKeyPair, jwks_handler};

pub(crate) const GOOGLE_CLIENT: &str = "fixture-google-client";
pub(crate) const GOOGLE_SCOPE: &str = "https://www.googleapis.com/auth/drive.readonly";

/// An ES256 ID token from `key` with the standard claims plus `extra`.
fn sign(key: &GatewayKeyPair, extra: &Value) -> String {
    let info = key.key_info();
    let now = i64::try_from(crate::clock::unix_secs().expect("a clock after the epoch"))
        .expect("seconds fit i64");
    let mut claims = json!({"iss": ISSUER, "aud": GOOGLE_CLIENT, "iat": now, "exp": now + 300});
    for (name, value) in extra.as_object().expect("object") {
        claims[name] = value.clone();
    }
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    header.kid = Some(info.kid.clone());
    let pem = jsonwebtoken::EncodingKey::from_ec_pem(info.private_key_pem.as_bytes()).expect("pem");
    jsonwebtoken::encode(&header, &claims, &pem).expect("sign")
}

impl RevokeFixture {
    /// [`Self::start_journeys`] for Google descriptors, with the ID-token key
    /// published at a loopback JWKS the discovery document names.
    pub(crate) async fn start_google_journeys(account_ids: &[&str], resource: &str) -> Self {
        let key = Arc::new(GatewayKeyPair::generate().expect("keypair"));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let jwks = Router::new()
            .route("/jwks", get(jwks_handler))
            .with_state(Arc::clone(&key));
        tokio::spawn(async move { axum::serve(listener, jwks).await.expect("serve") });
        let flavour = Flavour::Google {
            jwks_uri: format!("http://{addr}/jwks"),
            key,
        };
        let endpoint = RevocationEndpoint::Configured;
        Self::build(
            account_ids,
            resource,
            &[],
            endpoint,
            Some(offline()),
            flavour,
        )
        .await
    }

    /// A Google grant answer: distinct tokens per `n`, the configured scope
    /// plus `openid`, and an ID token whose claims are `claims` (at least
    /// `sub`, and `nonce` when the test echoes one), signed by this fixture.
    pub(crate) fn google_grant(&self, n: u32, claims: &Value) -> Value {
        let key = self.id_key.as_deref().expect("a Google fixture");
        let mut grant = Self::google_tokens(n);
        grant["id_token"] = json!(sign(key, claims));
        grant
    }

    /// As [`Self::google_grant`], signed by a key the JWKS does not publish.
    pub(crate) fn forged_google_grant(n: u32, claims: &Value) -> Value {
        let stranger = GatewayKeyPair::generate().expect("keypair");
        let mut grant = Self::google_tokens(n);
        grant["id_token"] = json!(sign(&stranger, claims));
        grant
    }

    /// A Google grant answer with no ID token at all.
    pub(crate) fn google_tokens(n: u32) -> Value {
        let mut grant = super::minted_grant(n);
        grant["scope"] = json!(format!("openid {GOOGLE_SCOPE}"));
        grant
    }
}
