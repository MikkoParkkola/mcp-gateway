// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Google gives a web client a refresh token only when the sign-in address
//! asks for one. Every other provider gets the address without that.

use super::super::authorize_tests::client;

/// The values of `key` in the sign-in address for a provider named `issuer`
/// whose sign-in page is at `page`.
fn asked(issuer: &str, page: &str, key: &str) -> Vec<String> {
    let dir = tempfile::tempdir().unwrap();
    let mut client = client(dir.path(), Some(issuer));
    client.scopes = vec!["mail.read".into(), "mail.send".into()];
    let url = client
        .build_authorize_url(
            page,
            "a-client",
            "http://127.0.0.1:8085/oauth/callback",
            "a-state",
            "a-challenge",
        )
        .expect("the address builds");
    url.query_pairs()
        .filter(|(name, _)| name == key)
        .map(|(_, value)| value.into_owned())
        .collect()
}

const GOOGLE_PAGE: &str = "https://accounts.google.com/o/oauth2/v2/auth";

#[test]
fn a_google_sign_in_asks_for_one_that_lasts() {
    let google = "https://accounts.google.com";
    assert_eq!(asked(google, GOOGLE_PAGE, "access_type"), ["offline"]);
    // Consent again, or Google gives a second sign-in no refresh token; the
    // chooser, so a person with several accounts picks the one they mean.
    assert_eq!(
        asked(google, GOOGLE_PAGE, "prompt"),
        ["consent select_account"]
    );
}

/// An address that brings its own values ends with each once, and keeps the
/// rest of its query.
#[test]
fn a_google_address_with_its_own_values_names_each_once() {
    let google = "https://accounts.google.com";
    let page = format!("{GOOGLE_PAGE}?prompt=none&hd=example.org&access_type=online");
    assert_eq!(asked(google, &page, "access_type"), ["offline"]);
    assert_eq!(asked(google, &page, "prompt"), ["consent select_account"]);
    assert_eq!(asked(google, &page, "hd"), ["example.org"]);
    for (key, value) in [
        ("state", "a-state"),
        ("code_challenge", "a-challenge"),
        ("code_challenge_method", "S256"),
        ("redirect_uri", "http://127.0.0.1:8085/oauth/callback"),
        ("client_id", "a-client"),
        ("scope", "mail.read mail.send"),
    ] {
        assert_eq!(asked(google, &page, key), [value], "{key}");
    }
    // Another provider's own values are not ours to change.
    let other = "https://provider.example";
    assert_eq!(asked(other, &page, "prompt"), ["none"]);
}

#[test]
fn no_other_provider_is_asked_that_way() {
    for issuer in [
        "https://accounts.google.com/",
        "http://accounts.google.com",
        "https://accounts.google.com.example",
        "https://accounts.google.com/tenant",
        "https://provider.example",
    ] {
        for key in ["access_type", "prompt"] {
            assert!(asked(issuer, GOOGLE_PAGE, key).is_empty(), "{issuer} {key}");
        }
    }
}
