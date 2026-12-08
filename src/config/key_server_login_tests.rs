// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Key-server `login` client: secret references and client separation.

use super::*;

const SECRET: &str = "SENTINEL_LOGIN_SECRET_9f8e";

fn provider(issuer: &str, audiences: &[&str], login_id: Option<&str>) -> KeyServerProviderConfig {
    KeyServerProviderConfig {
        issuer: issuer.to_string(),
        jwks_uri: None,
        discovery_url: None,
        auto_discover: true,
        audiences: audiences.iter().map(|a| (*a).to_string()).collect(),
        allowed_domains: Vec::new(),
        login: login_id.map(|id| KeyServerLoginConfig {
            client_id: id.to_string(),
            client_secret: "env:LOGIN_SECRET".to_string(),
        }),
    }
}

fn enabled(providers: Vec<KeyServerProviderConfig>) -> Config {
    let mut config = Config::default();
    config.key_server.enabled = true;
    config.key_server.oidc = providers;
    config
}

fn overlay(contents: &str) -> (tempfile::TempDir, EnvOverlay) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("login.env");
    std::fs::write(&path, contents).unwrap();
    let overlay = EnvOverlay::from_paths(std::slice::from_ref(&path));
    (dir, overlay)
}

fn login_secret(config: &Config) -> &str {
    let login = config.key_server.oidc[0].login.as_ref().unwrap();
    &login.client_secret
}

#[test]
fn login_client_secret_env_ref_resolves() {
    let (_dir, env) = overlay(&format!("LOGIN_SECRET={SECRET}\n"));
    let mut config = enabled(vec![provider("https://a.example", &["gw"], Some("web"))]);
    let seen = config.resolve_secret_refs(&env);
    assert_eq!(login_secret(&config), SECRET);
    assert!(seen.contains("LOGIN_SECRET"), "name recorded: {seen:?}");
    config.validate_required_env_references(&env).unwrap();
}

#[test]
fn login_client_secret_env_ref_unresolvable_refuses() {
    let (_dir, env) = overlay("OTHER=x\n");
    let mut config = enabled(vec![provider("https://a.example", &["gw"], Some("web"))]);
    config.resolve_secret_refs(&env);
    let e = config.validate_required_env_references(&env).unwrap_err();
    let msg = e.to_string();
    assert!(msg.contains("login.client_secret"), "{msg}");
    assert!(msg.contains("LOGIN_SECRET"), "{msg}");
}

#[test]
fn login_client_in_audiences_refused_at_startup() {
    let config = enabled(vec![
        provider("https://a.example", &["gw"], Some("web")),
        provider("https://b.example", &["gw-b", "web"], None),
    ]);
    let e = config.key_server.validate().unwrap_err();
    assert!(e.to_string().contains("audiences"), "{e}");
}

#[test]
fn duplicate_login_client_refused() {
    let config = enabled(vec![
        provider("https://a.example", &["gw"], Some("web")),
        provider("https://b.example", &["gw"], Some("web")),
    ]);
    let e = config.key_server.validate().unwrap_err();
    assert!(e.to_string().contains("more than one"), "{e}");
}

#[test]
fn distinct_login_clients_outside_audiences_accepted() {
    let config = enabled(vec![
        provider("https://a.example", &["gw"], Some("web-a")),
        provider("https://b.example", &["gw"], Some("web-b")),
    ]);
    config.key_server.validate().unwrap();
}

#[test]
fn login_secret_absent_from_debug() {
    let mut config = enabled(vec![provider("https://a.example", &["gw"], Some("web"))]);
    config.key_server.oidc[0]
        .login
        .as_mut()
        .unwrap()
        .client_secret = SECRET.to_string();
    let dbg = format!("{:?}", config.key_server);
    assert!(!dbg.contains(SECRET), "leaked login secret: {dbg}");
    assert!(dbg.contains("web"), "client id stays visible: {dbg}");
}
