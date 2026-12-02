// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Queued work re-judged at dispatch is bound to the exact credential it was
//! admitted under (`KeyBinding::Credential`): the same key, unchanged, runs it;
//! the same name and principal under another digest does not.

use super::{KeyGone, OwnedRouterAuthorizer};
use crate::config::{ApiKeyConfig, AuthConfig, EnvOverlay, api_key_digest_spec};
use crate::control_plane::role_mapping::ControlPlaneRoleMappingConfig;
use crate::gateway::auth::ResolvedAuthConfig;

const A: &str = "rejudge-secret-a";
const B: &str = "rejudge-secret-b";
const PRINCIPAL: &str = "0c1d2e3f4a5b";

fn table(current: &str, previous: Option<&str>) -> ResolvedAuthConfig {
    let now = crate::clock::utc_now().expect("the test clock reads");
    let key = ApiKeyConfig {
        name: "ops".to_owned(),
        key_sha256: Some(api_key_digest_spec(current.as_bytes())),
        principal: Some(PRINCIPAL.to_owned()),
        previous_key_sha256: previous.map(|p| api_key_digest_spec(p.as_bytes())),
        previous_expires_at: previous.map(|_| now + crate::duration_bound::delta!(minutes, 15)),
        backends: vec!["*".to_owned()],
        ..Default::default()
    };
    let auth = AuthConfig {
        enabled: true,
        api_keys: vec![key],
        ..AuthConfig::default()
    };
    ResolvedAuthConfig::try_from_config(
        &auth,
        &EnvOverlay::none(),
        crate::gateway::record_principal::TEST_RECORD_KEY,
    )
    .expect("the table resolves")
}

#[test]
fn queued_work_runs_only_under_the_exact_credential_it_was_admitted_with() {
    let admitted = table(A, None);
    let client = admitted.validate_token(A).expect("A authenticates");
    let owned = OwnedRouterAuthorizer::capture(Some(&client), None, None);
    let now = crate::clock::utc_now().ok();
    assert!(
        matches!(
            owned.rejudged(
                &admitted,
                None,
                &ControlPlaneRoleMappingConfig::default(),
                now
            ),
            Ok(Some(_))
        ),
        "control: the unchanged key runs its queued work"
    );
    assert_eq!(
        owned
            .rejudged(
                &table(B, None),
                None,
                &ControlPlaneRoleMappingConfig::default(),
                now
            )
            .err(),
        Some(KeyGone),
        "a key re-issued under the same principal ran the old secret's work"
    );
    assert_eq!(
        owned
            .rejudged(
                &table(B, Some(A)),
                None,
                &ControlPlaneRoleMappingConfig::default(),
                now
            )
            .err(),
        Some(KeyGone),
        "a rotated key ran work admitted under its previous secret"
    );
}

/// The key under secret `A`, admin over `backends`.
fn admin_table(backends: &[&str]) -> ResolvedAuthConfig {
    let key = ApiKeyConfig {
        name: "ops".to_owned(),
        key_sha256: Some(api_key_digest_spec(A.as_bytes())),
        principal: Some(PRINCIPAL.to_owned()),
        backends: backends.iter().map(|b| (*b).to_owned()).collect(),
        admin: true,
        ..Default::default()
    };
    let auth = AuthConfig {
        enabled: true,
        api_keys: vec![key],
        ..AuthConfig::default()
    };
    ResolvedAuthConfig::try_from_config(
        &auth,
        &EnvOverlay::none(),
        crate::gateway::record_principal::TEST_RECORD_KEY,
    )
    .expect("the table resolves")
}

#[test]
fn queued_work_ends_when_its_key_steps_down_from_gateway_admin() {
    let admitted = admin_table(&["*"]);
    let client = admitted.validate_token(A).expect("A authenticates");
    let owned = OwnedRouterAuthorizer::capture(Some(&client), None, None);
    let now = crate::clock::utc_now().ok();
    assert!(
        matches!(
            owned.rejudged(
                &admin_table(&[]),
                None,
                &ControlPlaneRoleMappingConfig::default(),
                now
            ),
            Ok(Some(_))
        ),
        "control: an admin key with no backends keeps gateway-wide standing"
    );
    assert_eq!(
        owned
            .rejudged(
                &admin_table(&["alpha"]),
                None,
                &ControlPlaneRoleMappingConfig::default(),
                now
            )
            .err(),
        Some(KeyGone),
        "an admin key narrowed to [alpha] ran work admitted under gateway-wide admin"
    );
}

/// S15-u (erratum 4; erratum 2's rule, keep the captured flag): the re-check
/// re-reads standing from the key table, but which secret the request
/// matched is not in the table, and a client re-derived from it carries no
/// match: work admitted on the old secret inside the grace comes back still
/// flagged, and its twin on the current secret comes back unflagged. Its red
/// is the planted fault MS15 (the rebuilt client takes the fresh flag).
#[test]
fn the_re_check_keeps_the_requests_own_secret_match() {
    let rotated = table(B, Some(A));
    let now = crate::clock::utc_now().ok();
    for (secret, flagged) in [(A, true), (B, false)] {
        let client = rotated
            .validate_token(secret)
            .expect("the secret authenticates");
        assert_eq!(
            client.previous_secret, flagged,
            "premise: {secret}'s own match"
        );
        let owned = OwnedRouterAuthorizer::capture(Some(&client), None, None);
        let again = owned
            .rejudged(
                &rotated,
                None,
                &ControlPlaneRoleMappingConfig::default(),
                now,
            )
            .expect("the unchanged rotated key runs its queued work")
            .expect("an API-key caller is re-judged");
        let kept = again.client.expect("the re-judged caller keeps a client");
        assert_eq!(
            kept.previous_secret, flagged,
            "{secret}: the re-check changed the match"
        );
    }
}
