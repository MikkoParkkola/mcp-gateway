// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `PersonalOAuthRefresh::google_scopes`: the configured scopes of a Google
//! descriptor, and nothing for any other account. It reads configuration only,
//! so the fakes below refuse every network and secret call.

use std::collections::BTreeMap;

use super::{
    HttpError, HttpResponse, PersonalOAuthRefresh, ProviderHttp, SecretSource, SystemClock,
};
use crate::personal_accounts::AccountKey;
use crate::personal_accounts::config::{AccountDescriptor, DescriptorMode};
use crate::personal_accounts::service::RefreshProvider;

const DRIVE: &str = "https://www.googleapis.com/auth/drive.readonly";

/// Any call is a failure of the row that made it, so a call panics.
struct NoHttp;

/// The answer to any `NoHttp` call: there is none.
fn unexpected_http() -> std::future::Ready<Result<HttpResponse, HttpError>> {
    panic!("NoHttp: unexpected HTTP call")
}

impl ProviderHttp for NoHttp {
    fn get_metadata(
        &self,
        _url: &str,
    ) -> impl Future<Output = Result<HttpResponse, HttpError>> + Send {
        unexpected_http()
    }

    fn post_token(
        &self,
        _url: &str,
        _form: &[(String, String)],
    ) -> impl Future<Output = Result<HttpResponse, HttpError>> + Send {
        unexpected_http()
    }
}

struct NoSecrets;

impl SecretSource for NoSecrets {
    fn resolve(&self, _reference: &str) -> Option<String> {
        None
    }
}

fn descriptor(provider: &str) -> AccountDescriptor {
    AccountDescriptor {
        mode: DescriptorMode::PersonalManaged,
        provider: provider.to_owned(),
        resource: Some("https://www.googleapis.com/drive/v3".to_owned()),
        issuer: Some("https://accounts.google.com".to_owned()),
        authorization_endpoint: None,
        token_endpoint: None,
        revocation_endpoint: None,
        client_id: Some("synthetic-google-client".to_owned()),
        client_secret_ref: None,
        redirect_uri: None,
        scopes: Some(vec![DRIVE.to_owned(), "openid".to_owned()]),
        send_resource_parameter: Some(false),
        external_strategy: None,
        authorize_extra: None,
    }
}

fn provider() -> PersonalOAuthRefresh<NoHttp, SystemClock, NoSecrets> {
    PersonalOAuthRefresh {
        descriptors: BTreeMap::from([
            ("google-drive".to_owned(), descriptor("google")),
            ("other-drive".to_owned(), descriptor("example")),
        ]),
        http: NoHttp,
        clock: SystemClock,
        secrets: NoSecrets,
        pinned: BTreeMap::new(),
        consent_keys: BTreeMap::new(),
    }
}

fn account(backend_id: &str) -> AccountKey {
    AccountKey {
        principal_authority: "https://identity.example".to_owned(),
        principal_subject: "alice".to_owned(),
        backend_id: backend_id.to_owned(),
        resource: "https://www.googleapis.com/drive/v3".to_owned(),
        oauth_issuer: "https://accounts.google.com".to_owned(),
    }
}

#[test]
fn a_google_descriptor_answers_its_configured_scopes() {
    let configured = vec![DRIVE.to_owned(), "openid".to_owned()];
    let answered = provider().google_scopes(&account("google-drive"));
    assert_eq!(answered, Some(configured));
}

#[test]
fn a_descriptor_of_another_provider_keeps_the_neutral_rule() {
    assert_eq!(provider().google_scopes(&account("other-drive")), None);
}

#[test]
fn an_account_with_no_descriptor_answers_nothing() {
    assert_eq!(provider().google_scopes(&account("unknown")), None);
}
