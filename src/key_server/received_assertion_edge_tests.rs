// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Edges of a received gateway assertion on 3.5: a relay that predates the
//! fix, an issuer spelled with trailing space, and the length a grant keeps.

use serde_json::json;

use super::oidc::{OidcError, gateway_issuer, identity_from_claims_json};
use super::received_assertion_tests::entry;

fn relayed(tenant: &str) -> Result<super::oidc::VerifiedIdentity, OidcError> {
    let claims = json!({"iss": "mcp-gateway", "sub": "42", "aud": "gw",
        "exp": 4_000_000_000_u64, "iat": 1, "tenant": tenant});
    identity_from_claims_json(&entry("mcp-gateway"), claims)
}

#[test]
fn a_relay_that_merged_its_people_is_refused_by_name() {
    let once = gateway_issuer("mcp-gateway");
    for tenant in ["mcp-gateway", once.as_str()] {
        let err = relayed(tenant).expect_err("refused");
        // By its text, so the row also builds against the code before it.
        assert!(err.to_string().contains("upgrade"), "{tenant}: {err}");
    }
    let from_google = gateway_issuer("https://accounts.google.com");
    assert!(
        relayed(&from_google).is_ok(),
        "a chain from a real provider"
    );
}

#[test]
fn an_issuer_is_judged_as_written_including_trailing_space() {
    let config = crate::config::KeyServerConfig {
        enabled: true,
        oidc: vec![entry("mcp-gateway:3:ab ")],
        ..Default::default()
    };
    let err = config.validate().expect_err("refused").to_string();
    assert!(err.contains("received gateway"), "{err}");
}

#[test]
fn the_resulting_issuer_may_not_outgrow_a_grant_subject() {
    // `mcp-gateway:<3 digits>:` is 16 characters.
    let at_limit = relayed(&"a".repeat(496)).expect("512 characters fit");
    assert_eq!(at_limit.issuer.chars().count(), 512);
    let over = relayed(&"a".repeat(497)).expect_err("513 characters do not");
    assert!(over.to_string().contains("too long"), "{over}");
}
