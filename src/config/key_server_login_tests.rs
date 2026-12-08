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
    // The reference stays in the config; its value is never inlined, so it
    // cannot be read back as a second reference or echoed by an error.
    assert_eq!(login_secret(&config), "env:LOGIN_SECRET");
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

const ENTRA: &str = "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0";

fn login_mut(config: &mut Config) -> &mut KeyServerLoginConfig {
    config.key_server.oidc[0].login.as_mut().unwrap()
}

#[test]
fn shared_issuer_with_a_login_provider_refused() {
    let config = enabled(vec![
        provider("https://a.example", &["gw"], Some("web")),
        provider("https://a.example", &["gw-2"], None),
    ]);
    let e = config.key_server.validate().unwrap_err();
    assert!(e.to_string().contains("issuer 'https://a.example'"), "{e}");
    // Falsifier: the same pair without `login` stays a valid config.
    let plain = enabled(vec![
        provider("https://a.example", &["gw"], None),
        provider("https://a.example", &["gw-2"], None),
    ]);
    plain.key_server.validate().unwrap();
}

#[test]
fn blank_login_client_id_refused() {
    for id in ["", "  "] {
        let config = enabled(vec![provider("https://a.example", &["gw"], Some(id))]);
        let e = config.key_server.validate().unwrap_err();
        assert!(e.to_string().contains("login.client_id"), "{id:?}: {e}");
    }
}

#[test]
fn blank_login_client_secret_refused_after_resolution() {
    // An `env:` reference to a variable that is set but blank.
    let (_dir, env) = overlay("LOGIN_SECRET=\n");
    let config = enabled(vec![provider("https://a.example", &["gw"], Some("web"))]);
    let e = config.validate_required_env_references(&env).unwrap_err();
    assert!(e.to_string().contains("is blank"), "env ref: {e}");
    // A literal whitespace secret.
    let mut config = enabled(vec![provider("https://a.example", &["gw"], Some("web"))]);
    login_mut(&mut config).client_secret = "   ".to_string();
    let e = config
        .validate_required_env_references(&EnvOverlay::none())
        .unwrap_err();
    assert!(e.to_string().contains("is blank"), "literal: {e}");
    // Falsifier: a non-blank literal passes.
    login_mut(&mut config).client_secret = SECRET.to_string();
    config
        .validate_required_env_references(&EnvOverlay::none())
        .unwrap();
}

#[test]
fn entra_allowed_domains_refused_at_startup() {
    let mut config = enabled(vec![provider(ENTRA, &["gw"], None)]);
    config.key_server.oidc[0].allowed_domains = vec!["example.com".to_string()];
    let msg = config.key_server.validate().unwrap_err().to_string();
    assert!(msg.contains("tenant is the membership boundary"), "{msg}");
    assert!(msg.contains("`email` is never trusted"), "{msg}");
    // Falsifier: the same Entra provider without `allowed_domains` is valid,
    // and a non-Entra provider keeps its `allowed_domains`.
    config.key_server.oidc[0].allowed_domains.clear();
    config.key_server.validate().unwrap();
    let mut plain = enabled(vec![provider("https://a.example", &["gw"], None)]);
    plain.key_server.oidc[0].allowed_domains = vec!["example.com".to_string()];
    plain.key_server.validate().unwrap();
}

/// A secret whose VALUE begins `env:` stays opaque: never parsed as another
/// reference, and no fragment of it appears in a validation error.
#[test]
fn login_secret_value_starting_with_env_is_opaque() {
    let (_dir, vars) = overlay("LOGIN_SECRET=env:LEAKSUFFIX42\n");
    let mut cfg = enabled(vec![provider("https://a.example", &["gw"], Some("web"))]);
    cfg.resolve_secret_refs(&vars);
    let outcome = cfg.validate_required_env_references(&vars);
    assert!(outcome.is_ok(), "{outcome:?}");
}

/// A rule scoped to `iss` (if any) that matches on `domain` or `group`.
fn scoped(iss: Option<&str>, domain: Option<&str>, group: Option<&str>) -> KeyServerPolicyConfig {
    let m = PolicyMatchConfig {
        issuer: iss.map(str::to_string),
        domain: domain.map(str::to_string),
        group: group.map(str::to_string),
        email: None,
    };
    let scopes = PolicyScopesConfig::default();
    KeyServerPolicyConfig {
        match_criteria: m,
        scopes,
    }
}

/// A policy scoped to an Entra issuer that matches on email or domain could
/// never match; it is refused by index instead of silently skipped.
#[test]
fn entra_scoped_email_policy_refused_at_startup() {
    let v1 = "https://sts.windows.net/9188040d-6c67-4c5b-b112-36a304b66dad/";
    for iss in [ENTRA, v1] {
        let mut ks = enabled(vec![provider("https://a.example", &["gw"], None)]).key_server;
        ks.policies = vec![scoped(Some(iss), Some("corp.com"), None)];
        let msg = ks.validate().unwrap_err().to_string();
        assert!(msg.contains("policies[0]"), "{iss}: {msg}");
        let mut by_email = scoped(Some(iss), None, None);
        by_email.match_criteria.email = Some("a@corp.com".to_string());
        ks.policies = vec![scoped(None, None, Some("g")), by_email];
        let msg = ks.validate().unwrap_err().to_string();
        assert!(msg.contains("policies[1]"), "{iss}: {msg}");
        // Falsifiers: a group rule on Entra, and a domain rule elsewhere.
        let elsewhere = scoped(Some("https://a.example"), Some("corp.com"), None);
        ks.policies = vec![scoped(Some(iss), None, Some("g")), elsewhere];
        ks.validate().unwrap();
    }
}
