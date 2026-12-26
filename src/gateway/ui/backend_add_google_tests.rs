// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `add google-…` writes a whole entry for one of Google's own MCP
//! servers, with the user's OAuth client named by reference and never by value.

use std::collections::HashMap;

use super::*;
use crate::config::{Config, OAuthConfig, TransportConfig};

const ID: &str = "GOOGLE_MCP_CLIENT_ID";
const SECRET: &str = "GOOGLE_MCP_CLIENT_SECRET";
const SCOPE: &str = "https://www.googleapis.com/auth/";

/// Every entry: name, host, whether it writes, and its scopes.
const ENTRIES: [(&str, &str, bool, &[&str]); 9] = [
    (
        "google-calendar",
        "calendarmcp",
        true,
        &[
            "calendar.calendarlist.readonly",
            "calendar.events.freebusy",
            "calendar.events.readonly",
            "calendar.events",
        ],
    ),
    (
        "google-chat",
        "chatmcp",
        false,
        &[
            "chat.spaces.readonly",
            "chat.memberships.readonly",
            "chat.messages.readonly",
        ],
    ),
    (
        "google-docs",
        "docsmcp",
        true,
        &[
            "drive.readonly",
            "documents.readonly",
            "drive.file",
            "documents",
        ],
    ),
    (
        "google-drive",
        "drivemcp",
        true,
        &["drive.readonly", "drive.file"],
    ),
    (
        "google-gmail",
        "gmailmcp",
        true,
        &["gmail.readonly", "gmail.compose", "gmail.modify"],
    ),
    (
        "google-people",
        "people",
        false,
        &["userinfo.profile", "contacts.readonly"],
    ),
    (
        "google-sheets",
        "sheetsmcp",
        true,
        &[
            "drive.readonly",
            "spreadsheets.readonly",
            "drive.file",
            "spreadsheets",
        ],
    ),
    (
        "google-slides",
        "slidesmcp",
        true,
        &[
            "drive.readonly",
            "presentations.readonly",
            "drive.file",
            "presentations",
        ],
    ),
    (
        "google-tasks",
        "tasksmcp",
        true,
        &["tasks.readonly", "tasks"],
    ),
];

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

/// An `env:` reference in the client fields that does not resolve is refused
/// before anything is written, as one in `headers` or `env` is.
#[test]
fn an_unresolved_env_reference_in_the_client_fields_is_refused_before_the_write() {
    let (_dir, config) = config_with_env_file("OAUTH_REF_UNSET=\n");
    let backend = BackendConfig {
        oauth: Some(OAuthConfig {
            client_secret: Some("env:OAUTH_REF_UNSET".to_string()),
            ..OAuthConfig::default()
        }),
        ..BackendConfig::default()
    };
    let refused = backend
        .check_secret_references("mine", &config.env_overlay())
        .expect_err("the reference does not resolve");
    assert!(
        refused[0].contains("backends.mine.oauth.client_secret"),
        "{refused:?}"
    );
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

    for (name, host, writes, scopes) in ENTRIES {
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
        let wanted: Vec<_> = scopes.iter().map(|s| format!("{SCOPE}{s}")).collect();
        assert_eq!(written.oauth.as_ref().unwrap().scopes, wanted, "{name}");

        let notes = notes.join("\n");
        assert!(!notes.contains("shared_account"), "{name}: {notes}");
        for told in ["Desktop app", "Personal", "AI-powered agent", "env_files"] {
            assert!(notes.contains(told), "{name}: no '{told}' in: {notes}");
        }
    }
}

/// Guard: an enabled entry whose names are not set stops no start. Only that
/// server fails, when its client is built.
#[test]
fn an_enabled_entry_with_unset_names_still_loads() {
    let (dir, mut config) = config_with_env_file(&format!("{ID}=\n{SECRET}=\n"));
    config.backends.insert(
        "google-calendar".to_string(),
        BackendConfig {
            transport: TransportConfig::Http {
                http_url: "https://calendarmcp.googleapis.com/mcp/v1".to_string(),
                streamable_http: Some(true),
                protocol_version: None,
            },
            oauth: Some(OAuthConfig {
                client_id: Some(format!("${{{ID}}}")),
                client_secret: Some(format!("${{{SECRET}}}")),
                ..OAuthConfig::default()
            }),
            ..BackendConfig::default()
        },
    );
    let path = dir.path().join("gateway.yaml");
    crate::gateway::test_helpers::write_config_fixture(&path, &config).unwrap();
    let loaded = Config::load(Some(&path)).expect("the config loads");
    let entry = &loaded.backends["google-calendar"];
    assert!(entry.enabled);
    assert_eq!(
        entry.oauth.as_ref().unwrap().client_secret.as_deref(),
        Some("${GOOGLE_MCP_CLIENT_SECRET}"),
        "the loaded config holds the written text"
    );
}
