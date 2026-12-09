// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The Google scope rule at consent (step 9): the granted scopes must equal
//! the live descriptor's, identity scopes aside. A short grant is
//! `scope_missing`; extra or unmappable scopes are `scope_mismatch`. Either is
//! a failed consent through the one abort exit, never a stored grant. Other
//! providers keep the requested-subset rule.

use super::invalid_grant;
use crate::personal_accounts::config::{AccountDescriptor, DescriptorMode};
use crate::personal_accounts::service::TokenRefresh;
use crate::personal_accounts::storage::journey::JourneyReason;

const DRIVE: &str = "https://www.googleapis.com/auth/drive.readonly";
const GMAIL: &str = "https://www.googleapis.com/auth/gmail.readonly";

fn owned(scopes: &[&str]) -> Vec<String> {
    scopes.iter().map(|scope| (*scope).to_owned()).collect()
}

fn descriptor(provider: &str, scopes: &[&str]) -> AccountDescriptor {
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
        scopes: Some(owned(scopes)),
        send_resource_parameter: Some(false),
        external_strategy: None,
        authorize_extra: None,
    }
}

fn exchanged(scopes: Option<&[&str]>) -> TokenRefresh {
    TokenRefresh {
        access_token: "synthetic-consent-access-private-material-61d0".to_owned(),
        refresh_token: Some("synthetic-consent-refresh-private-material-2f88".to_owned()),
        scopes: scopes.map(owned),
        token_type: "Bearer".to_owned(),
        expires_at: u64::MAX,
    }
}

#[test]
fn consent_extra_scope_is_failed_scope_mismatch() {
    let google = descriptor("google", &[DRIVE]);
    assert_eq!(
        invalid_grant(&google, &exchanged(Some(&[DRIVE, GMAIL]))),
        Some(JourneyReason::ScopeMismatch)
    );
}

#[test]
fn consent_short_grant_is_failed_scope_missing() {
    let google = descriptor("google", &[DRIVE, GMAIL]);
    assert_eq!(
        invalid_grant(&google, &exchanged(Some(&[DRIVE]))),
        Some(JourneyReason::ScopeMissing)
    );
}

#[test]
fn consent_omitted_scope_compares_request_scopes() {
    let google = descriptor("google", &[DRIVE, "openid"]);
    assert_eq!(invalid_grant(&google, &exchanged(None)), None);
}

#[test]
fn consent_alias_only_difference_passes() {
    let google = descriptor("google", &[DRIVE, "openid", "email"]);
    let granted = [DRIVE, "https://www.googleapis.com/auth/userinfo.email"];
    assert_eq!(invalid_grant(&google, &exchanged(Some(&granted))), None);
}

#[test]
fn consent_unmapped_scope_refused() {
    let google = descriptor("google", &[DRIVE]);
    assert_eq!(
        invalid_grant(&google, &exchanged(Some(&[DRIVE, "drive"]))),
        Some(JourneyReason::ScopeMismatch)
    );
}

#[test]
fn non_google_consent_keeps_the_requested_subset_rule() {
    let other = descriptor("example", &[DRIVE]);
    let wider = exchanged(Some(&[DRIVE, GMAIL]));
    assert_eq!(invalid_grant(&other, &wider), None);
    assert_eq!(
        invalid_grant(&other, &exchanged(Some(&[GMAIL]))),
        Some(JourneyReason::ScopeMissing)
    );
}
