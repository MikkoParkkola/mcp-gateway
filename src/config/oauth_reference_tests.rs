// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! References in a backend's `oauth` block and in an account's `client_id`:
//! when the load refuses one, when it leaves one alone, and what its error
//! may say.

use std::path::Path;

use serde_json::json;

use super::descriptor_config_tests::{google_descriptor, parsed_with};
use super::{BackendConfig, Config, EnvOverlay, OAuthConfig};
use crate::gateway::test_helpers::write_owner_only;

/// The load of one HTTP backend `signed` with `settings` (YAML lines under
/// it) and an env file holding `vars`; the refusal's text when it fails.
fn load(settings: &str, vars: &str) -> Result<Config, String> {
    evaluated(settings, vars).map(|loaded| loaded.config)
}

/// [`load`], with the variables it was evaluated against.
fn evaluated(settings: &str, vars: &str) -> Result<super::Evaluated, String> {
    let dir = tempfile::tempdir().unwrap();
    let env = dir.path().join("vars.env");
    write_owner_only(&env, vars).unwrap();
    let file = dir.path().join("gateway.yaml");
    let text = format!(
        "env_files:\n  - '{}'\nserver:\n  port: 0\nbackends:\n  signed:\n    \
         http_url: 'https://backend.example/mcp'\n{settings}",
        env.display()
    );
    write_owner_only(&file, text).unwrap();
    Config::load_evaluated(Some(&file)).map_err(|error| error.to_string())
}

/// A backend about to be written, its `oauth` block switched on or off.
fn unwritten(enabled: bool, client_id: &str, client_secret: &str) -> BackendConfig {
    BackendConfig {
        oauth: Some(OAuthConfig {
            enabled,
            client_id: Some(client_id.to_owned()),
            client_secret: Some(client_secret.to_owned()),
            ..OAuthConfig::default()
        }),
        ..BackendConfig::default()
    }
}

/// `refused` names both settings, in the order both checks sort by.
fn assert_names_both(refused: &[String]) {
    assert_eq!(refused.len(), 2, "{refused:?}");
    for (message, setting) in refused.iter().zip(["client_id", "client_secret"]) {
        let field = format!("backends.signed.oauth.{setting}");
        assert!(message.contains(&field), "{field} is not named: {message}");
    }
}

#[test]
fn the_check_before_a_write_reads_oauth_references() {
    let check = |enabled| {
        unwritten(enabled, "env:OREF_UNSET_ID", "env:OREF_UNSET_SECRET")
            .check_secret_references("signed", &EnvOverlay::none())
    };
    assert_names_both(&check(true).expect_err("neither variable is set"));
    check(false).expect("a switched-off block is not read");
}

#[cfg(feature = "webui")]
#[test]
fn the_check_before_enabling_reads_oauth_templates() {
    let check = |enabled| {
        unwritten(enabled, "${OREF_UNSET_ID}", "${OREF_UNSET_SECRET}")
            .unresolved_references("signed", &EnvOverlay::none())
    };
    assert_names_both(&check(true));
    assert_eq!(check(false), Vec::<String>::new());
}

#[test]
fn an_unset_client_secret_variable_stops_the_load() {
    for written in ["env:OREF_UNSET_SECRET", "${OREF_UNSET_SECRET}"] {
        let refusal = load(
            &format!("    oauth:\n      client_id: app\n      client_secret: '{written}'\n"),
            "",
        )
        .expect_err("an unset variable is refused");
        for named in ["backends.signed.oauth.client_secret", "OREF_UNSET_SECRET"] {
            assert!(refusal.contains(named), "{named} is not named: {refusal}");
        }
    }
}

#[test]
fn a_switched_off_backend_or_oauth_block_is_not_checked() {
    const WRITTEN: &str = "env:OREF_UNSET_SECRET";
    for switch in [
        "    enabled: false\n    oauth:\n",
        "    oauth:\n      enabled: false\n",
    ] {
        let config = load(&format!("{switch}      client_secret: '{WRITTEN}'\n"), "")
            .expect("nothing reads the reference");
        let oauth = config.backends["signed"].oauth.as_ref().unwrap();
        assert_eq!(oauth.client_secret.as_deref(), Some(WRITTEN));
    }
}

#[test]
fn a_refused_reference_never_shows_a_value() {
    let refusal = load(
        "    oauth:\n      client_id: '${OREF_SET_ID}'\n      \
         client_secret: 'typed-part-${OREF_UNSET_SECRET}'\n    headers:\n      \
         X-Key: 'env:OREF_UNSET_HEADER'\n",
        "OREF_SET_ID=held-id-value\n",
    )
    .expect_err("two unset variables");
    for value in ["held-id-value", "typed-part-"] {
        assert!(!refusal.contains(value), "{value} is shown: {refusal}");
    }
}

/// The gateway's own bearer token may start with `env:` once it is filled in.
#[test]
fn a_filled_in_token_that_starts_like_a_reference_loads() {
    let settings = "auth:\n  enabled: true\n  bearer_token: 'env:OREF_BEARER'\n";
    let held = "env:held-7d20c9b4e6f81a35d2c7b90e4f61";
    let loaded = evaluated(settings, &format!("OREF_BEARER={held}\n"))
        .unwrap_or_else(|refusal| panic!("the load is refused: {refusal}"));
    // The config keeps the reference here, so that it is not followed twice.
    let token = loaded.config.auth.resolve_bearer_token(&loaded.overlay);
    assert_eq!(token.expect("resolves").as_deref(), Some(held));
}

/// Adds to the files `parsed_with` left in `root`.
fn append(root: &Path, name: &str, more: &str) {
    let path = root.join(name);
    let text = std::fs::read_to_string(&path).unwrap();
    write_owner_only(&path, format!("{text}{more}")).unwrap();
}

/// The clash check must see the id a reference stands for, not its spelling.
#[test]
fn an_account_client_id_reference_is_compared_by_its_value() {
    const SCOPE: &str = "https://www.googleapis.com/auth/gmail.readonly";
    for written in ["env:OREF_ACCOUNT_ID", "${OREF_ACCOUNT_ID}"] {
        let dir = tempfile::tempdir().unwrap();
        let descriptors = json!({ "gmail": google_descriptor(written, SCOPE) });
        let _written_to_disk = parsed_with(dir.path(), true, &descriptors, "");
        append(dir.path(), "keys.env", "OREF_ACCOUNT_ID=shared-client\n");
        append(
            dir.path(),
            "config.yaml",
            "key_server:\n  enabled: true\n  oidc:\n    - issuer: 'https://idp.example'\n      \
             audiences: ['shared-client']\n      auto_discover: false\n      \
             jwks_uri: 'https://idp.example/jwks'\n",
        );
        let Err(refusal) = Config::load_evaluated(Some(&dir.path().join("config.yaml"))) else {
            panic!("{written}: the shared client id loads");
        };
        let refusal = refusal.to_string();
        for named in [
            "accounts.descriptors.gmail.client_id",
            "key_server.oidc[0].audiences",
        ] {
            assert!(refusal.contains(named), "{named} is not named: {refusal}");
        }
    }
}
