// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `secrets.sign_in_key` reaches the sign-ins of a gateway's backends.

use base64::Engine as _;

use super::login_window::{Browser, login_backend};
use super::*;
use crate::config::{Config, FailsafeConfig, LiveEnv};
use crate::oauth::{KeyAnswer, Stored, TokenInfo};

/// A key file in `dir`, and a config that names it.
fn config_with_a_key(dir: &std::path::Path) -> Config {
    let path = dir.join("key");
    let text = base64::engine::general_purpose::STANDARD.encode([9; 32]);
    crate::gateway::test_helpers::write_owner_only(&path, text).expect("the key is written");
    let mut config = Config::default();
    config.secrets.sign_in_key = Some(format!("file:{}", path.display()));
    config
}

#[tokio::test]
async fn a_gateway_takes_the_key_its_config_names() {
    let dir = tempfile::tempdir().expect("a folder");
    let env = Arc::new(LiveEnv::default());
    let config = config_with_a_key(dir.path());
    let built = crate::gateway::Gateway::new_evaluated(config, Arc::clone(&env), None).await;
    assert!(built.is_ok(), "the gateway is not built");
    let answer = env.sign_in_keys().active();
    assert!(matches!(answer, KeyAnswer::Ready(_)), "it is not used");
}

/// Whether the backend `name` of `registry` saves its sign-in encrypted. The
/// default folder lies in the test process's private home.
#[allow(clippy::disallowed_methods, reason = "a test's own registry")]
fn saves_encrypted(registry: &BackendRegistry, name: &str) -> bool {
    let backend = registry.get(name).expect("it is registered");
    let storage = backend.sign_in_storage().expect("a storage");
    let token = TokenInfo::from_response("access".to_owned(), None, None, None, None);
    storage.save(name, "url", &token).is_ok()
        && matches!(storage.stored(name, "url"), Stored::Sealed(_))
}

/// Write a config in `dir` that names a key and these servers, and load it.
fn load_with_servers(dir: &std::path::Path, names: &[&str]) -> Config {
    let key = config_with_a_key(dir).secrets.sign_in_key;
    let key = key.expect("a key is named");
    // Single quotes: in double ones YAML reads a Windows path's backslashes as escapes.
    let mut text = format!("secrets:\n  sign_in_key: '{key}'\nbackends:\n");
    for &name in names {
        text.extend(["  ", name, ":\n    http_url: \"http://127.0.0.1:9/mcp\"\n"]);
    }
    let path = dir.join("gateway.yaml");
    crate::gateway::test_helpers::write_owner_only(&path, text).expect("it is written");
    Config::load(Some(&path)).expect("it loads")
}

/// The registry of a gateway built from `config` as a start builds it.
async fn registry_of(config: Config, env: &Arc<LiveEnv>) -> Arc<BackendRegistry> {
    let built = crate::gateway::Gateway::new_evaluated(config, Arc::clone(env), None).await;
    built.expect("it is built").backends_for_test()
}

#[tokio::test]
async fn a_gateways_own_backend_encrypts_with_its_key() {
    const NAME: &str = "key-at-start";
    let dir = tempfile::tempdir().expect("a folder");
    let config = load_with_servers(dir.path(), &[NAME]);
    let registry = Box::pin(registry_of(config, &Arc::default())).await;
    assert!(saves_encrypted(&registry, NAME), "it has no key");
}

#[tokio::test]
async fn a_backend_added_while_running_encrypts_with_the_gateways_key() {
    const FIRST: &str = "key-before-reload";
    const ADDED: &str = "key-after-reload";
    let dir = tempfile::tempdir().expect("a folder");
    let config = load_with_servers(dir.path(), &[FIRST]);
    let env = Arc::new(LiveEnv::default());
    let registry = Box::pin(registry_of(config.clone(), &env)).await;
    let reload = crate::config_reload::ReloadContext::new(
        dir.path().join("gateway.yaml"),
        Arc::new(crate::config_reload::LiveConfig::new(config)),
        Arc::clone(&registry),
        FailsafeConfig::default(),
        Duration::from_secs(60),
    );
    let reload = reload.expect("they pair").with_env(env);
    load_with_servers(dir.path(), &[FIRST, ADDED]);
    reload.reload().await.expect("the reload applies");
    assert!(saves_encrypted(&registry, ADDED), "it has no key");
}

/// No key named, and none can be made: the setting rules out the store.
fn config_without_a_key() -> Config {
    let mut config = Config::default();
    config.secrets.store = crate::config::SecretStoreChoice::Files;
    config
}

#[tokio::test]
async fn a_built_gateway_knows_why_it_has_no_key() {
    let env = Arc::new(LiveEnv::default());
    let config = config_without_a_key();
    let built = crate::gateway::Gateway::new_evaluated(config, Arc::clone(&env), None).await;
    assert!(built.is_ok(), "the gateway is not built");
    let KeyAnswer::Unavailable(why) = env.sign_in_keys().active() else {
        panic!("ready, or lost");
    };
    assert!(why.contains("secrets.store"), "another reason");
}

/// From the config to the browser that never opens.
#[tokio::test]
async fn a_backends_new_sign_in_is_refused_without_a_key() {
    let dir = tempfile::tempdir().expect("a folder");
    let (origin, _asked) = super::login_window::counted_authorization_server().await;
    let browser = Browser::new();
    let backend = login_backend(&origin, dir.path(), &browser, Duration::from_secs(5), None);
    let env = Arc::new(LiveEnv::default());
    env.use_sign_in_key(&config_without_a_key());
    let resolver = crate::secrets::SecretResolver::new().with_env(env);
    backend.stamp_secret_resolver(Arc::new(resolver));

    let start = super::login_window::spawn_start(&backend);
    let ended = super::login_window::within("the refusal", start).await;
    let error = ended.expect("no panic").expect_err("it started");

    let why = error.to_string();
    for part in ["secrets.store", "secrets.sign_in_key"] {
        assert!(why.contains(part), "the message lacks {part:?}");
    }
    assert_eq!(browser.opens(), 0, "a person was sent to the provider");
}

/// A disabled server, and every server for the `remove` command, is built from
/// the config alone. It must find the key there, or the provider is not asked.
/// The default folder lies in the test process's private home (`home_dir.rs:45`).
#[cfg(feature = "webui")]
#[test]
fn a_server_built_for_its_removal_opens_its_sealed_sign_in() {
    const NAME: &str = "unstarted-sealed";
    let dir = tempfile::tempdir().expect("a folder");
    let mut config = config_with_a_key(dir.path());
    let entry = BackendConfig {
        transport: TransportConfig::Http {
            http_url: "http://127.0.0.1:9/mcp".to_owned(),
            streamable_http: Some(true),
            protocol_version: None,
        },
        ..BackendConfig::default()
    };
    config.backends.insert(NAME.to_owned(), entry);
    let env = Arc::new(LiveEnv::default());
    env.use_sign_in_key(&config);
    let running = crate::oauth::TokenStorage::default_location(env.sign_in_keys()).unwrap();
    let token = TokenInfo::from_response("access".to_owned(), None, None, None, None);
    running.save(NAME, "url", &token).expect("it is saved");

    let alone = Backend::unstarted(&config, NAME).expect("it is built");
    let storage = alone.sign_in_storage().expect("a storage");
    assert!(matches!(storage.stored(NAME, "url"), Stored::Sealed(_)));
}

#[test]
fn a_backends_sign_in_is_encrypted_with_it() {
    let dir = tempfile::tempdir().expect("a folder");
    let env = Arc::new(LiveEnv::default());
    env.use_sign_in_key(&config_with_a_key(dir.path()));
    let backend = login_backend(
        "http://127.0.0.1:9",
        dir.path(),
        &Browser::new(),
        Duration::from_secs(1),
        None,
    );
    let resolver = crate::secrets::SecretResolver::new().with_env(env);
    backend.stamp_secret_resolver(Arc::new(resolver));
    let storage = backend.sign_in_storage().expect("a storage");
    let token = TokenInfo::from_response("access".to_owned(), None, None, None, None);
    storage.save("one", "url", &token).expect("it is saved");
    assert!(
        !storage.token_path("one", "url").exists(),
        "it is not encrypted"
    );
    assert!(matches!(storage.stored("one", "url"), Stored::Sealed(_)));
}
