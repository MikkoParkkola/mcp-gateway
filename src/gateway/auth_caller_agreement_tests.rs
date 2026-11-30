// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! MIK-8659 phase 1: the shared F0 agreement oracle and gateway mints.
//!
//! Every reader test compares its own reader against [`expected_api_key`]
//! over [`mints`], plus its module-local mints (stdio, key-server, OIDC).

use super::AuthenticatedClient;
use crate::security::audit::CredentialKind;

/// MIK-8659 oracle: an API key name is visible only when the client both
/// holds an API-key credential and authenticated with it.
pub(crate) fn expected_api_key(c: &AuthenticatedClient) -> Option<&str> {
    (c.authenticated && c.credential_kind == CredentialKind::ApiKey).then_some(c.name.as_str())
}

/// MIK-8659 gateway mints: bearer and API key through a real [`super::Auth`]
/// value's `validate_token`, plus dashboard, anonymous and public through
/// their real constructors. Then the bad pairs of T1b/T1e as plain struct
/// literals, each labelled, so every reader test also pins them.
pub(crate) fn mints() -> Vec<(&'static str, AuthenticatedClient)> {
    let secret_api = "mik-8659-api-key-secret";
    let secret_bearer = "mik-8659-bearer-secret";
    let auth_config = crate::config::AuthConfig {
        enabled: true,
        bearer_token: Some(secret_bearer.to_owned()),
        api_keys: vec![crate::config::ApiKeyConfig {
            key: None,
            key_sha256: Some(crate::config::api_key_digest_spec(secret_api.as_bytes())),
            expires_at: None,
            name: "k".to_owned(),
            rate_limit: 0,
            backends: vec!["*".to_owned()],
            allowed_tools: None,
            denied_tools: None,
            admin: true,
            kind: crate::config::ApiKeyKind::Shared,
            ..Default::default()
        }],
        ..crate::config::AuthConfig::default()
    };
    let resolved = super::ResolvedAuthConfig::try_from_config(
        &auth_config,
        &crate::config::EnvOverlay::none(),
        crate::gateway::record_principal::TEST_RECORD_KEY,
    )
    .expect("fixture auth resolves");
    let bearer = resolved
        .validate_token(secret_bearer)
        .expect("bearer validates");
    let api_key = resolved
        .validate_token(secret_api)
        .expect("api key validates");
    let mut out = vec![
        ("bearer", bearer),
        ("api_key", api_key),
        ("dashboard", super::dashboard_client()),
        ("anonymous", super::anonymous_client()),
        ("public", super::public_client()),
        (
            "bad_unauthenticated_api_key_T1b",
            AuthenticatedClient {
                previous_secret: false,
                name: "k".to_owned(),
                rate_limit: 0,
                backends: vec!["*".to_owned()],
                allowed_tools: None,
                denied_tools: None,
                admin: false,
                // MIK-6704.IDENT.1a: a synthetic fixture, not an authorization path.
                principal: crate::gateway::record_principal::InternalPrincipal::new("p".to_owned()),
                quota_principal: None,
                authenticated: false,
                credential_kind: CredentialKind::ApiKey,
            },
        ),
        (
            "bad_empty_principal_T1e",
            AuthenticatedClient {
                previous_secret: false,
                name: "k".to_owned(),
                rate_limit: 0,
                backends: vec!["*".to_owned()],
                allowed_tools: None,
                denied_tools: None,
                admin: false,
                principal: crate::gateway::record_principal::InternalPrincipal::new(String::new()),
                quota_principal: None,
                authenticated: true,
                credential_kind: CredentialKind::ApiKey,
            },
        ),
    ];
    debug_assert_eq!(out.len(), 7, "five mints plus two bad pairs");
    out.sort_by(|a, b| a.0.cmp(b.0));
    out
}

/// Build a caller context from a client, mirroring
/// `dispatch_tools_call.rs` (api key name, credential principal,
/// authentication, credential kind; everything else anonymous).
fn context_for(client: &AuthenticatedClient) -> crate::gateway::meta_mcp::MetaMcpCallerContext<'_> {
    crate::gateway::meta_mcp::MetaMcpCallerContext {
        api_key_name: Some(client.name.as_str()),
        credential_principal: Some(client.principal.storage_form()),
        record_principal: crate::gateway::record_principal::RecordPrincipal::none(),
        authentication: crate::gateway::meta_mcp::Authentication::of(Some(client)),
        credential_kind: CredentialKind::of(Some(client)),
        ..crate::gateway::meta_mcp::anonymous_caller()
    }
}

/// MIK-8659 T1a (GREEN): the five gateway mints agree on every F0 reader
/// reachable here: client identity, context cost key and grant key all equal
/// the oracle. The key-server, OIDC and stdio mints are pinned in their own
/// modules against the same oracle.
#[cfg(tp4)]
#[test]
fn t1a_gateway_mints_agree_on_api_key_identity() {
    for (label, client) in mints() {
        if label.starts_with("bad_") {
            continue;
        }
        let expected = expected_api_key(&client);
        assert_eq!(
            client.api_key_identity(),
            expected,
            "{label}: client api_key_identity"
        );
        let ctx = context_for(&client);
        assert_eq!(ctx.cost_key(), expected, "{label}: context cost_key");
        assert_eq!(
            ctx.scope().grant_key,
            expected,
            "{label}: context grant_key"
        );
    }
}

/// MIK-8659 T1b (RED): an unauthenticated API-key pair gives no identity
/// anywhere. `cost_key` does not check `authenticated` yet, so it reports
/// `Some("k")` and this fails.
#[cfg(tp4)]
#[test]
fn t1b_unauthenticated_api_key_gives_none_everywhere() {
    let (_, client) = mints()
        .into_iter()
        .find(|(label, _)| *label == "bad_unauthenticated_api_key_T1b")
        .expect("T1b bad pair is labelled");
    assert_eq!(expected_api_key(&client), None, "oracle pins None");
    assert_eq!(
        client.api_key_identity(),
        None,
        "client api_key_identity refuses"
    );
    let ctx = context_for(&client);
    assert_eq!(ctx.cost_key(), None, "context cost_key refuses");
    assert_eq!(ctx.scope().grant_key, None, "context grant_key refuses");
}

/// MIK-8659 T3 (GREEN): the persisted owner prefix is pinned literally, so a
/// change to the encoding fails here rather than drifting silently.
#[cfg(tp4)]
#[test]
fn t3_credential_owner_prefix_is_pinned() {
    assert_eq!(super::CREDENTIAL_OWNER_PREFIX, "credential:");
}

/// W3u's session half (ROTATE.2, the flag-route delta): every request on a
/// dashboard session is judged with the one client a validated session
/// carries, which takes nothing from the key that opened the session. So a
/// session opened with a key's old secret never shows the flag; that key's
/// own sign-in does (w3u, router/signin_rotate_tests.rs). Its red is the
/// planted fault "the session client carries the flag".
#[cfg(tp4)]
#[test]
fn w3u_a_dashboard_session_client_never_shows_the_old_secret() {
    let session = super::dashboard_client();
    assert_eq!(
        session.credential_kind,
        CredentialKind::DashboardSession,
        "premise: the session client is the dashboard-session kind"
    );
    assert!(
        !session.previous_secret,
        "a dashboard session carries an old-secret match"
    );
}

/// The production part of every source file the crate compiles outside test:
/// reached from `src/lib.rs` and `src/main.rs` along `mod` declarations,
/// skipping each module the shared judgement marks test-only (its `mod` line
/// carries `#[cfg(test)]`, whatever its file or folder is called), with the
/// test-only items inside each reached file blanked. Each entry is the path
/// relative to `src/` and that production text.
fn production_sources() -> Vec<(String, String)> {
    use std::path::{Path, PathBuf};
    /// The `#[path = "..."]` a module declaration names, if any.
    fn path_attr(attrs: &[syn::Attribute]) -> Option<String> {
        attrs
            .iter()
            .find(|a| a.path().is_ident("path"))
            .and_then(|a| {
                let syn::Meta::NameValue(nv) = &a.meta else {
                    return None;
                };
                let syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(s),
                    ..
                }) = &nv.value
                else {
                    return None;
                };
                Some(s.value())
            })
    }
    /// Follow the `mod x;` lines in `items`: `here` is the folder a child's
    /// own file is looked up in, `file` the file declaring them.
    fn follow(items: &[syn::Item], file: &Path, here: &Path, out: &mut Vec<(PathBuf, String)>) {
        for item in items {
            let syn::Item::Mod(module) = item else {
                continue;
            };
            if crate::test_source_text::test_only(&module.attrs) {
                continue;
            }
            let name = module.ident.to_string();
            if let Some((_, inner)) = &module.content {
                follow(inner, file, &here.join(&name), out);
                continue;
            }
            let child = match path_attr(&module.attrs) {
                Some(rel) => file.parent().expect("a folder").join(rel),
                None if here.join(format!("{name}.rs")).exists() => here.join(format!("{name}.rs")),
                None => here.join(&name).join("mod.rs"),
            };
            visit(&child, out);
        }
    }
    fn visit(file: &Path, out: &mut Vec<(PathBuf, String)>) {
        // Resolve `..` in a `#[path]`, so each file has one spelling.
        let file = &std::fs::canonicalize(file)
            .unwrap_or_else(|e| panic!("premise: {} exists: {e}", file.display()));
        let text = std::fs::read_to_string(file)
            .unwrap_or_else(|e| panic!("premise: {} reads: {e}", file.display()));
        let ast = syn::parse_file(&text)
            .unwrap_or_else(|e| panic!("premise: {} parses: {e}", file.display()));
        // A `mod.rs`, `lib.rs` or `main.rs` owns its folder; any other file
        // `a/b.rs` owns `a/b/`.
        let owns_folder = matches!(
            file.file_name().and_then(|n| n.to_str()),
            Some("mod.rs" | "lib.rs" | "main.rs")
        );
        let here = if owns_folder {
            file.parent().expect("a folder").to_path_buf()
        } else {
            file.with_extension("")
        };
        follow(&ast.items, file, &here, out);
        out.push((
            file.to_path_buf(),
            crate::test_source_text::production_text(&text),
        ));
    }
    let root = std::fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("src"))
        .expect("src exists");
    let mut out = Vec::new();
    visit(&root.join("lib.rs"), &mut out);
    if root.join("main.rs").exists() {
        visit(&root.join("main.rs"), &mut out);
    }
    out.into_iter()
        .map(|(path, text)| {
            // Relative to src/ where it lies there (one spelling on every
            // platform: CI runs Windows too); a module file elsewhere keeps
            // its full path.
            let rel = path
                .strip_prefix(&root)
                .map_or_else(|_| path.display().to_string(), |p| p.display().to_string());
            (rel.replace('\\', "/"), text)
        })
        .collect()
}

/// The source half of w3u's session pin (ROTATE.2, delta :96 and :101): the
/// unit row above proves something only if every validated session is judged
/// with `dashboard_client()`. So exactly one place in the production sources
/// builds a dashboard-session client, `dashboard_client` itself, and the
/// session paths (the cookie attach, the session `who`, the live re-check)
/// take their client from it. A second builder, or a path that stops naming
/// it, fails here.
#[cfg(tp4)]
#[test]
fn w3u_every_session_path_takes_the_one_session_client() {
    let sources = production_sources();
    let builders: Vec<&str> = sources
        .iter()
        .filter(|(_, text)| {
            text.lines().any(|line| {
                line.contains("credential_kind:")
                    && line.contains("CredentialKind::DashboardSession")
            })
        })
        .map(|(path, _)| path.as_str())
        .collect();
    assert_eq!(
        builders,
        ["gateway/auth_clients.rs"],
        "a dashboard-session client is built outside dashboard_client()"
    );
    let text = |path: &str| {
        &sources
            .iter()
            .find(|(p, _)| p == path)
            .unwrap_or_else(|| panic!("premise: {path} is a source"))
            .1
    };
    for (path, call) in [
        ("gateway/auth.rs", "insert(dashboard_client())"),
        (
            "gateway/auth.rs",
            "from_request(Some(&dashboard_client()), None, key)",
        ),
        ("gateway/auth_live.rs", "found(dashboard_client(), None)"),
    ] {
        assert!(
            text(path).contains(call),
            "{path} no longer takes the session client from dashboard_client(): {call}"
        );
    }
}
