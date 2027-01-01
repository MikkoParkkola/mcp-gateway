// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What the provider's token endpoint receives when a backend's `client_id`
//! and `client_secret` are written as references: loaded the way the gateway
//! loads them, then sent through a whole sign-in.

use std::collections::HashMap;
use std::sync::Arc;

use super::authorize_tests::{BACKEND, RESOURCE, approve, client, token_endpoint};
use super::*;

/// The form of the one token request a sign-in makes, for a backend with this
/// `client_id` and `client_secret` and an env file holding `vars`.
async fn token_request(
    client_id: &str,
    client_secret: &str,
    vars: &str,
) -> HashMap<String, String> {
    let dir = tempfile::tempdir().unwrap();
    let env = dir.path().join("vars.env");
    crate::gateway::test_helpers::write_owner_only(&env, vars).unwrap();
    let file = dir.path().join("gateway.yaml");
    let text = format!(
        "env_files:\n  - '{}'\nserver:\n  port: 0\nbackends:\n  signed:\n    \
         http_url: '{RESOURCE}'\n    oauth:\n      client_id: '{client_id}'\n      \
         client_secret: '{client_secret}'\n",
        // YAML writes an apostrophe in such a text twice.
        env.display().to_string().replace('\'', "''")
    );
    crate::gateway::test_helpers::write_owner_only(&file, text).unwrap();
    let loaded = crate::config::Config::load_evaluated(Some(&file)).expect("the config loads");
    let oauth = loaded.config.backends["signed"].oauth.clone().unwrap();

    let (issuer, forms) = token_endpoint(Some("access-a")).await;
    let store = dir.path().join("tokens");
    let mut signing_in = OAuthClient::new(
        Client::builder().no_proxy().build().unwrap(),
        BACKEND.to_string(),
        RESOURCE.to_string(),
        vec![],
        Arc::new(TokenStorage::new(store.clone()).unwrap()),
        OAuthClientConfig {
            client_id: oauth.client_id,
            client_secret: oauth.client_secret,
            callback_host: Some("127.0.0.1".to_string()),
            ..OAuthClientConfig::default()
        },
    );
    signing_in.auth_metadata = client(&store, Some(&issuer)).auth_metadata.take();

    let (outcome, _query) = approve(&mut signing_in, &issuer).await;
    outcome.expect("the sign-in completes");
    let mut forms = forms.lock().unwrap();
    assert_eq!(forms.len(), 1, "premise: one token request");
    forms.remove(0)
}

#[tokio::test]
async fn both_reference_forms_reach_the_provider_as_their_values() {
    let vars = "REF_CLIENT_ID=app-1234\nREF_CLIENT_SECRET=value-of-the-secret\n";
    for (id, secret) in [
        ("env:REF_CLIENT_ID", "env:REF_CLIENT_SECRET"),
        ("${REF_CLIENT_ID}", "${REF_CLIENT_SECRET}"),
    ] {
        let form = token_request(id, secret, vars).await;
        assert_eq!(form["client_id"], "app-1234", "written as {id}");
        assert_eq!(
            form["client_secret"], "value-of-the-secret",
            "written as {id}"
        );
    }
}

/// A secret may itself look like a reference; it is still only a secret.
#[tokio::test]
async fn a_secret_that_looks_like_a_reference_is_sent_as_it_is() {
    for held in ["env:REF_OTHER", "${REF_OTHER}"] {
        // Single quotes: the env file reader leaves the text alone.
        let vars = format!("REF_OTHER=not-this-one\nREF_CLIENT_SECRET='{held}'\n");
        let form = token_request("app-1234", "env:REF_CLIENT_SECRET", &vars).await;
        assert_eq!(form["client_secret"], held);
    }
}
