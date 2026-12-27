// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `add google-…` writes a whole entry for one of Google's own MCP
//! servers, with the user's OAuth client named by reference and never by value.

use std::collections::HashMap;

use sha2::Digest as _;

use super::*;
use crate::config::{Config, TransportConfig};

const ID: &str = "GOOGLE_MCP_CLIENT_ID";
const SECRET: &str = "GOOGLE_MCP_CLIENT_SECRET";
const SCOPE: &str = "https://www.googleapis.com/auth/";

/// Every entry: name, host, whether it writes, and the checksum of its scopes
/// (see [`checksum`]). A changed checksum is a changed permission: compare the
/// entry's scopes with Google's page for that server first.
const ENTRIES: [(&str, &str, bool, &str); 9] = [
    ("google-calendar", "calendarmcp", true, "92e3bc6dc3186c73"),
    ("google-chat", "chatmcp", false, "80cbbca7b0268840"),
    ("google-docs", "docsmcp", true, "bfb196c374958a6d"),
    ("google-drive", "drivemcp", true, "566f11da6497f152"),
    ("google-gmail", "gmailmcp", true, "d613ead930b1c1de"),
    ("google-people", "people", false, "cdc95a648903daac"),
    ("google-sheets", "sheetsmcp", true, "57ddd553f8d9f5ad"),
    ("google-slides", "slidesmcp", true, "7c9b650d937f82bf"),
    ("google-tasks", "tasksmcp", true, "027691e8f1eb62f1"),
];

/// The first 16 hex digits of the SHA-256 of the sorted scopes, one per line.
fn checksum(scopes: &[String]) -> String {
    let mut sorted = scopes.to_vec();
    sorted.sort_unstable();
    hex::encode(&sha2::Sha256::digest(sorted.join("\n").as_bytes())[..8])
}

/// A config whose env file sets `vars`, kept alive by the returned dir.
fn config_with_env_file(vars: &str) -> (tempfile::TempDir, Config) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("secrets.env");
    crate::gateway::test_helpers::write_owner_only(&path, vars).unwrap();
    let config = Config {
        env_files: vec![path.display().to_string()],
        ..Config::default()
    };
    (dir, config)
}

fn google(name: &str) -> ResolvedBackend {
    resolve_backend(name, None, None, None, HashMap::new()).expect("a Google entry")
}

#[test]
fn add_writes_the_address_the_client_references_and_the_scopes() {
    let (_dir, mut config) = config_with_env_file(&format!("{ID}=an-id\n{SECRET}=canary\n"));
    let notes = add_backend(&mut config, "google-calendar", google("google-calendar")).unwrap();
    let written = &config.backends["google-calendar"];
    assert!(written.enabled, "both names resolve: {notes:?}");
    let TransportConfig::Http {
        http_url,
        streamable_http,
        ..
    } = &written.transport
    else {
        panic!("expected http, got {:?}", written.transport);
    };
    assert_eq!(http_url, "https://calendarmcp.googleapis.com/mcp/v1");
    assert_eq!(*streamable_http, Some(true));
    let oauth = written.oauth.as_ref().expect("an oauth stanza");
    assert!(oauth.enabled && !oauth.shared_account);
    assert_eq!(
        oauth.client_id.as_deref(),
        Some("${GOOGLE_MCP_CLIENT_ID}"),
        "the name is written, never the value"
    );
    assert_eq!(
        oauth.client_secret.as_deref(),
        Some("${GOOGLE_MCP_CLIENT_SECRET}")
    );
    assert!(written.env.is_empty(), "an http backend has no child env");
    assert!(!notes.join("\n").contains("canary"), "{notes:?}");
}

#[test]
fn a_missing_name_adds_the_entry_disabled_and_names_it() {
    for (vars, field, missing) in [
        (format!("{ID}=\n{SECRET}=canary\n"), "client_id", ID),
        (format!("{ID}=an-id\n{SECRET}=\n"), "client_secret", SECRET),
    ] {
        let (_dir, mut config) = config_with_env_file(&vars);
        let notes = add_backend(&mut config, "google-calendar", google("google-calendar")).unwrap();
        assert!(!config.backends["google-calendar"].enabled, "{notes:?}");
        let field = format!("backends.google-calendar.oauth.{field}");
        assert!(
            notes
                .iter()
                .any(|n| n.contains(&field) && n.contains(missing)),
            "a note names the field and the variable: {notes:?}"
        );
        let refused = update_backend(
            &mut config,
            "google-calendar",
            BackendUpdate {
                enabled: Some(true),
                ..BackendUpdate::default()
            },
        )
        .expect_err("it cannot be switched on before the name resolves");
        assert!(refused.contains(missing), "{refused}");
    }
}

#[test]
fn a_client_value_given_with_dash_e_is_refused_by_name_only() {
    for var in [ID, SECRET] {
        let env = HashMap::from([(var.to_string(), "canary-value".to_string())]);
        let refused = resolve_backend("google-calendar", None, None, None, env)
            .err()
            .expect("a client value on the command line is refused");
        assert!(refused.contains(var), "it names the variable: {refused}");
        assert!(!refused.contains("canary-value"), "{refused}");
    }
}

#[test]
fn the_registry_holds_exactly_the_nine_google_servers() {
    let mut names: Vec<_> = server_registry::all()
        .iter()
        .map(|e| e.name)
        .filter(|name| name.starts_with("google-"))
        .collect();
    names.sort_unstable();
    assert_eq!(names, ENTRIES.map(|(name, ..)| name));

    for (name, host, writes, _) in ENTRIES {
        let entry = server_registry::lookup(name).unwrap();
        assert!(!entry.default_enabled(), "{name} must not be on in init");
        assert_eq!(entry.required_env, [ID, SECRET], "{name}");
        assert_eq!(
            (
                entry.description.contains("read and write"),
                entry.description.contains("read-only")
            ),
            (writes, !writes),
            "{name}: {}",
            entry.description
        );

        let mut config = Config::default();
        let notes = add_backend(&mut config, name, google(name)).unwrap();
        let written = &config.backends[name];
        match &written.transport {
            TransportConfig::Http { http_url, .. } => {
                assert_eq!(*http_url, format!("https://{host}.googleapis.com/mcp/v1"));
            }
            other => panic!("{name}: expected http, got {other:?}"),
        }
        let notes = notes.join("\n");
        for told in [
            "Desktop app",
            "Personal",
            "publish an External one first",
            "AI-powered agent",
            "env_files",
            "`account:`",
            "`oauth.shared_account: true`",
        ] {
            assert!(notes.contains(told), "{name}: no '{told}' in: {notes}");
        }
    }
}

/// An entry that names no scopes makes the gateway ask for everything the
/// server advertises, which for Calendar is full access. Each entry names its own.
#[test]
fn every_google_entry_names_the_scopes_it_asks_for() {
    for (name, _, _, expected) in ENTRIES {
        let scopes = google(name).backend.oauth.expect("an oauth stanza").scopes;
        assert_eq!(checksum(&scopes), expected, "{name}: other scopes");
        assert!(
            scopes.iter().all(|scope| scope.starts_with(SCOPE)),
            "{name}: a scope that is not Google's"
        );
    }
}

/// An unset name in an enabled entry stops the load, so an entry added before
/// its names are set must be off, or the next start fails for every server.
#[test]
fn an_entry_added_before_its_names_are_set_is_off_and_the_gateway_loads() {
    let (dir, mut config) = config_with_env_file(&format!("{ID}=\n{SECRET}=\n"));
    let notes = add_backend(&mut config, "google-gmail", google("google-gmail")).unwrap();
    let notes = notes.join("\n");
    for missing in [ID, SECRET] {
        assert!(notes.contains(missing), "{missing} is not named: {notes}");
    }
    let path = dir.path().join("gateway.yaml");
    crate::gateway::test_helpers::write_config_fixture(&path, &config).unwrap();
    let loaded = Config::load(Some(&path)).expect("the config loads");
    let entry = &loaded.backends["google-gmail"];
    assert!(!entry.enabled);
    assert_eq!(
        entry.oauth.as_ref().unwrap().client_secret.as_deref(),
        Some("${GOOGLE_MCP_CLIENT_SECRET}"),
        "the reference is kept for when the name is set"
    );
}
