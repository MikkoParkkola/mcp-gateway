// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The consent identity judge when the ID-token keys cannot be had: a failed
//! or unusable key fetch proves no account, so nothing may be saved.

use super::consent_identity::{ConsentIdentity, judge};
use super::{HttpError, HttpResponse, ProviderHttp};
use crate::personal_accounts::config::{AccountDescriptor, DescriptorMode};

/// A transport whose key fetch answers `status` with `body`.
struct Keys {
    status: u16,
    body: &'static str,
}

impl ProviderHttp for Keys {
    fn get_metadata(
        &self,
        _url: &str,
    ) -> impl Future<Output = Result<HttpResponse, HttpError>> + Send {
        std::future::ready(Ok(HttpResponse {
            status: self.status,
            body: self.body.to_owned(),
        }))
    }

    /// The judge never posts; a post would read as a refused exchange.
    fn post_token(
        &self,
        _url: &str,
        _form: &[(String, String)],
    ) -> impl Future<Output = Result<HttpResponse, HttpError>> + Send {
        std::future::ready(Ok(HttpResponse {
            status: 500,
            body: String::new(),
        }))
    }
}

fn google() -> AccountDescriptor {
    AccountDescriptor {
        mode: DescriptorMode::PersonalManaged,
        provider: "google".to_owned(),
        resource: None,
        issuer: Some("https://accounts.google.com".to_owned()),
        authorization_endpoint: None,
        token_endpoint: None,
        revocation_endpoint: None,
        client_id: Some("consent-client".to_owned()),
        client_secret_ref: None,
        redirect_uri: None,
        scopes: None,
        send_resource_parameter: None,
        external_strategy: None,
        authorize_extra: None,
    }
}

const ANSWER: &str = r#"{"access_token":"a","token_type":"Bearer","id_token":"x.y.z"}"#;
const KEYS: Option<&str> = Some("https://keys.example.test/jwks");

#[tokio::test]
async fn a_key_fetch_that_is_not_200_proves_no_account() {
    let http = Keys {
        status: 503,
        body: "",
    };
    let judged = judge(&http, &google(), KEYS, ANSWER, "verifier").await;
    assert_eq!(judged, ConsentIdentity::Unverified);
}

#[tokio::test]
async fn a_key_fetch_that_is_no_key_set_proves_no_account() {
    let http = Keys {
        status: 200,
        body: "<html>not keys</html>",
    };
    let judged = judge(&http, &google(), KEYS, ANSWER, "verifier").await;
    assert_eq!(judged, ConsentIdentity::Unverified);
}
