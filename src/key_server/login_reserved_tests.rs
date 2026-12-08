// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! O8: a bearer naming a login client id anywhere in `aud`, or as `azp`, is
//! refused, even when another `aud` member is a gateway audience.

use super::*;
use crate::config::{KeyServerLoginConfig, KeyServerOidcConfig};

const CONFIG: KeyServerOidcConfig = KeyServerOidcConfig {
    max_token_age_secs: 300,
};

/// The harness with `CLIENT` as the ENTRA provider's login id, so the
/// reservation is proven to span providers (tokens below come from PLAIN).
fn reserved_harness() -> Harness {
    let mut h = harness(&[]);
    h.verifier.providers[1].login = Some(KeyServerLoginConfig {
        client_id: CLIENT.to_string(),
        client_secret: "unused".to_string(),
    });
    h
}

#[test]
fn bearer_with_reserved_member_refused() {
    let h = reserved_harness();
    for extra in [
        json!({ "aud": ["gw", CLIENT] }),
        json!({ "aud": "gw", "azp": CLIENT }),
    ] {
        let token = mint(&h, PLAIN, extra.clone());
        let err = block_on(h.verifier.verify(&token, &CONFIG)).unwrap_err();
        assert!(matches!(err, OidcError::ReservedClient), "{extra}: {err}");
    }
}

#[test]
fn bearer_without_reserved_member_accepted() {
    let h = reserved_harness();
    let token = mint(&h, PLAIN, json!({ "aud": ["gw", "other"], "azp": "gw" }));
    block_on(h.verifier.verify(&token, &CONFIG)).unwrap();
}
