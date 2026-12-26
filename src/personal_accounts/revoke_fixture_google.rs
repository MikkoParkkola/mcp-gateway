// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The Google flavour of the consent fixture: descriptors with provider
//! `google` and an `https://` scope, metadata naming a JWKS that only the
//! fake provider transport serves, and grant answers carrying an ID token
//! that key signed.

use std::sync::Arc;

use serde_json::{Value, json};

use super::{AuthorizeExtra, Flavour, ISSUER, RevocationEndpoint, RevokeFixture, offline};
use crate::gateway::oauth::GatewayKeyPair;
use crate::personal_accounts::config::Prompt;

pub(crate) const GOOGLE_CLIENT: &str = "fixture-google-client";
pub(crate) const GOOGLE_SCOPE: &str = "https://www.googleapis.com/auth/drive.readonly";
/// Reachable through the fake `ProviderHttp` only: no socket serves it.
pub(crate) const JWKS_URL: &str = "https://accounts.fixture.test/jwks";

/// An ES256 ID token from `key` for `issuer` with the standard claims plus
/// `extra`.
fn sign(key: &GatewayKeyPair, issuer: &str, extra: &Value) -> String {
    let info = key.key_info();
    let now = i64::try_from(crate::clock::unix_secs().expect("a clock after the epoch"))
        .expect("seconds fit i64");
    let mut claims = json!({"iss": issuer, "aud": GOOGLE_CLIENT, "iat": now, "exp": now + 300});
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
    /// published at the JWKS the discovery document names.
    pub(crate) async fn start_google_journeys(account_ids: &[&str], resource: &str) -> Self {
        let key = Arc::new(GatewayKeyPair::generate().expect("keypair"));
        let flavour = Flavour::Google {
            key,
            issuer: ISSUER,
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

    /// [`Self::start_google_journeys`] for descriptors that name Google's own
    /// issuer, the shape a shipped Google configuration has.
    pub(crate) async fn start_google_issuer_journeys(account_ids: &[&str], resource: &str) -> Self {
        let key = Arc::new(GatewayKeyPair::generate().expect("keypair"));
        let issuer = crate::personal_accounts::config::GOOGLE_ISSUER;
        let flavour = Flavour::Google { key, issuer };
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

    /// [`Self::start_google_issuer_journeys`] for one descriptor whose
    /// `authorize_extra.prompt` is `prompt`.
    pub(crate) async fn start_google_prompt(
        account_id: &str,
        resource: &str,
        prompt: Option<Prompt>,
    ) -> Self {
        let key = Arc::new(GatewayKeyPair::generate().expect("keypair"));
        let issuer = crate::personal_accounts::config::GOOGLE_ISSUER;
        let extra = AuthorizeExtra {
            prompt,
            ..offline()
        };
        Self::build(
            &[account_id],
            resource,
            &[],
            RevocationEndpoint::Configured,
            Some(extra),
            Flavour::Google { key, issuer },
        )
        .await
    }

    /// [`Self::start`] for one Google descriptor, seeded like any other
    /// account (disconnect rows).
    pub(crate) async fn start_google(
        account_id: &str,
        resource: &str,
        seeds: &[(super::AccountKey, super::GrantRecord, super::Seed)],
    ) -> Self {
        let key = Arc::new(GatewayKeyPair::generate().expect("keypair"));
        let endpoint = RevocationEndpoint::Configured;
        let flavour = Flavour::Google {
            key,
            issuer: ISSUER,
        };
        Self::build(&[account_id], resource, seeds, endpoint, None, flavour).await
    }

    /// A Google grant answer: distinct tokens per `n`, the configured scope
    /// plus `openid`, and an ID token whose claims are `claims` (at least
    /// `sub`, and `nonce` when the test echoes one), signed by this fixture.
    pub(crate) fn google_grant(&self, n: u32, claims: &Value) -> Value {
        let key = self.id_key.as_deref().expect("a Google fixture");
        let mut grant = Self::google_tokens(n);
        grant["id_token"] = json!(sign(key, &self.id_issuer, claims));
        grant
    }

    /// As [`Self::google_grant`], signed by a key the JWKS does not publish.
    pub(crate) fn forged_google_grant(n: u32, claims: &Value) -> Value {
        let stranger = GatewayKeyPair::generate().expect("keypair");
        let mut grant = Self::google_tokens(n);
        grant["id_token"] = json!(sign(&stranger, ISSUER, claims));
        grant
    }

    /// A Google grant answer with no ID token at all.
    pub(crate) fn google_tokens(n: u32) -> Value {
        let mut grant = super::minted_grant(n);
        grant["scope"] = json!(format!("openid {GOOGLE_SCOPE}"));
        grant
    }
}
