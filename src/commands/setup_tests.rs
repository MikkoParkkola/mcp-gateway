// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The setup wizard's rows. Moved from `setup.rs` for the file-size ceiling.

use super::*;

/// The selection prompt and the import lines show a client's server
/// name, and a stdio command's first word, escaped.
#[test]
fn setup_shows_a_client_name_escaped() {
    let server = DiscoveredServer::new(
        "srv\u{1b}[31m\u{202e}x".to_string(),
        String::new(),
        DiscoverySource::ClaudeDesktop,
        TransportConfig::Stdio {
            command: "np\u{1b}\u{202e}x tool".to_string(),
            cwd: None,
            protocol_version: None,
        },
        mcp_gateway::discovery::ServerMetadata::default(),
    );
    let mut plain_name = server.clone();
    plain_name.name = "srv".to_string();
    for text in [
        select_label(&server),
        quoted_name(&server.name),
        // The transport alone: the name is plain, so only the command's
        // first word can carry the escape.
        select_label(&plain_name),
    ] {
        for raw in ['\u{1b}', '\u{202e}', '\u{2028}'] {
            assert!(!text.contains(raw), "{raw:?} in {text:?}");
        }
        assert!(text.contains("\\u{1b}"), "{text}");
    }
}

#[test]
fn transport_label_hides_url_credentials() {
    let ws: TransportConfig = serde_json::from_value(serde_json::json!({
        "ws_url": "ws://user:pass@host/mcp?token=x"
    }))
    .unwrap();
    let http: TransportConfig = serde_json::from_value(serde_json::json!({
        "http_url": "http://user:pass@host/mcp?token=x"
    }))
    .unwrap();
    for label in [transport_label(&ws), transport_label(&http)] {
        assert!(label.contains("host"), "{label}");
        assert!(
            !label.contains("pass") && !label.contains("token=x"),
            "{label}"
        );
    }
}
use mcp_gateway::config::{BackendConfig, Config, TransportConfig};
use mcp_gateway::discovery::{DiscoveredServer, DiscoverySource, ServerMetadata};

fn make_stdio_server(name: &str, source: DiscoverySource) -> DiscoveredServer {
    DiscoveredServer::new(
        name.to_string(),
        format!("{name} description"),
        source,
        TransportConfig::Stdio {
            command: format!("npx -y @test/{name}"),
            cwd: None,
            protocol_version: None,
        },
        ServerMetadata::default(),
    )
}

/// The setup import overlapping a gateway's
/// locked mutation loads the file under the lock it writes with, so the
/// mutation's backend and the imported server both survive. The row
/// drives `import_servers`, the only write `run_setup_command` makes.
#[tokio::test]
async fn setup_import_racing_a_gateway_mutation_keeps_both() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gateway.yaml");
    mcp_gateway::gateway::test_helpers::write_owner_only(
        &path,
        "backends:\n  a:\n    command: a\n",
    )
    .expect("write");
    let at = path.clone();
    let mutated = mcp_gateway::config_reload::mutate_config_and_reload(&path, None, |config| {
        let queued = mcp_gateway::gateway::test_helpers::when_waiting_for_config_lock(&at);
        let import = at.clone();
        let cli = std::thread::spawn(move || {
            let server = make_stdio_server("tavily", DiscoverySource::ClaudeDesktop);
            import_servers(&import, CommentLoss::Refuse, &[&server]).map_err(|_| "import failed")
        });
        assert!(
            queued
                .recv_timeout(std::time::Duration::from_secs(10))
                .is_ok(),
            "the setup import never waited for the config lock"
        );
        let x = crate::yaml::from_str("command: x\n").expect("backend");
        config.backends.insert("x".into(), x);
        Ok::<_, String>(cli)
    })
    .await;
    let Ok(mcp_gateway::config_reload::ConfigMutation::Applied(cli, _)) = mutated else {
        panic!("mutation not applied");
    };
    assert_eq!(cli.join().expect("cli thread"), Ok(1));
    let config = Config::load_literal(Some(&path)).expect("loads");
    let mut names: Vec<_> = config.backends.keys().map(String::as_str).collect();
    names.sort_unstable();
    assert_eq!(names, ["a", "tavily", "x"]);
}
/// CLIADD.5 (S1, S2): the import stores a credential-named literal in
/// the secret store and writes its reference; an ordinary setting
/// (`DEBUG=1`) is written as given. The files store is pinned.
#[test]
fn s1_setup_import_stores_a_credential_literal() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gateway.yaml");
    mcp_gateway::gateway::test_helpers::write_owner_only(&path, "secrets:\n  store: files\n")
        .expect("write");
    let mut server = make_stdio_server("tool", DiscoverySource::ClaudeDesktop);
    server.env = [
        ("API_KEY".to_string(), "sk-live-0123456789".to_string()),
        ("DEBUG".to_string(), "1".to_string()),
    ]
    .into_iter()
    .collect();

    let added = import_servers(&path, CommentLoss::Refuse, &[&server]).expect("imported");

    assert_eq!(added, 1);
    let text = std::fs::read_to_string(&path).expect("read");
    assert!(!text.contains("sk-live-0123456789"), "{text}");
    let config = Config::load_literal(Some(&path)).expect("loads");
    let env = &config.backends["tool"].env;
    assert_eq!(env["DEBUG"], "1");
    let written = &env["API_KEY"];
    assert!(written.starts_with("file:"), "{written}");
    let stored = std::fs::read_to_string(written.trim_start_matches("file:")).expect("entry");
    assert_eq!(stored.trim_end(), "sk-live-0123456789");
}

/// CLIADD.5 (S3, code review r1): an imported value the shared rule
/// refuses (a literal default) fails the import; the file is unchanged.
#[test]
fn s3_setup_refuses_a_literal_default() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gateway.yaml");
    let before = "secrets:\n  store: files\n";
    mcp_gateway::gateway::test_helpers::write_owner_only(&path, before).expect("write");
    let mut server = make_stdio_server("tool", DiscoverySource::ClaudeDesktop);
    server.env = [(
        "API_KEY".to_string(),
        "${MISSING:-sk-live-0123456789}".to_string(),
    )]
    .into_iter()
    .collect();

    assert!(import_servers(&path, CommentLoss::Refuse, &[&server]).is_err());

    assert_eq!(std::fs::read_to_string(&path).expect("read"), before);
}

/// Empty discovery on an existing config: with `--configure-client` the dry run still runs the client export's
/// dry run, as the real run still exports. An unusable `server.public_url` makes that export refuse before it
/// touches any client file, so a failing exit proves it ran; without `--configure-client` the preview alone
/// succeeds. Either way the config keeps its bytes, and no lock file is made: like the real run, the dry run plans
/// no merge over a config it leaves alone.
#[cfg(feature = "config-export")]
#[tokio::test]
async fn empty_discovery_dry_run_still_previews_the_client_export() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gateway.yaml");
    let text = "server:\n  public_url: not a url\n";
    mcp_gateway::gateway::test_helpers::write_owner_only(&path, text).unwrap();

    let dry = RewriteMode::DryRun;
    let without = handle_empty_discovery(&path, CommentLoss::Refuse, false, dry).await;
    let with = handle_empty_discovery(&path, CommentLoss::Refuse, true, dry).await;

    assert_eq!(without, ExitCode::SUCCESS);
    assert_ne!(
        with,
        ExitCode::SUCCESS,
        "the export ran and refused the URL"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    assert!(
        !dir.path().join(".gateway.yaml.lock").exists(),
        "the dry run took the config lock"
    );
}

#[test]
fn b3j_merge_refuses_a_server_whose_secret_reference_does_not_resolve() {
    let mut config = Config::default();
    let server = unresolved_server("tool");
    let refused =
        merge_servers_into_config(&mut config, &[&server]).expect_err("refused before writing");
    assert!(refused.contains("backends.tool.env.API_KEY"), "{refused}");
    assert!(config.backends.is_empty());
}

fn unresolved_server(name: &str) -> DiscoveredServer {
    let mut server = make_stdio_server(name, DiscoverySource::ClaudeDesktop);
    server.env = [(
        "API_KEY".to_string(),
        "file:/nonexistent/mcp-gateway-b3/token".to_string(),
    )]
    .into_iter()
    .collect();
    server
}

#[test]
fn b3j_merge_skips_an_existing_server_without_checking_its_references() {
    let mut config = Config::default();
    config
        .backends
        .insert("x".to_string(), BackendConfig::default());
    let x = unresolved_server("x");
    let y = make_stdio_server("y", DiscoverySource::ClaudeCode);
    let added = merge_servers_into_config(&mut config, &[&x, &y])
        .expect("merged")
        .added
        .len();
    assert_eq!(added, 1);
    assert!(config.backends.contains_key("y"));
}

#[test]
fn b3j_merge_checks_only_the_first_of_a_repeated_name() {
    let mut config = Config::default();
    let first = make_stdio_server("x", DiscoverySource::ClaudeCode);
    let repeat = unresolved_server("x");
    let added = merge_servers_into_config(&mut config, &[&first, &repeat])
        .expect("merged")
        .added
        .len();
    assert_eq!(added, 1);
    assert!(config.backends.contains_key("x"));
}
#[test]
fn merge_servers_adds_new_backends() {
    // GIVEN: an empty config and two discovered servers
    let mut config = Config::default();
    let s1 = make_stdio_server("tavily", DiscoverySource::ClaudeDesktop);
    let s2 = make_stdio_server("github", DiscoverySource::ClaudeCode);
    let selected: Vec<&DiscoveredServer> = vec![&s1, &s2];

    // WHEN: merging
    let added = merge_servers_into_config(&mut config, &selected)
        .expect("merged")
        .added
        .len();

    // THEN: two backends are created
    assert_eq!(added, 2);
    assert!(config.backends.contains_key("tavily"));
    assert!(config.backends.contains_key("github"));
}

#[test]
fn merge_servers_skips_duplicates() {
    // GIVEN: a config that already has "tavily"
    let mut config = Config::default();
    config
        .backends
        .insert("tavily".to_string(), BackendConfig::default());

    let s = make_stdio_server("tavily", DiscoverySource::ClaudeDesktop);
    let selected: Vec<&DiscoveredServer> = vec![&s];

    // WHEN: merging
    let merged = merge_servers_into_config(&mut config, &selected).expect("merged");

    // THEN: nothing new is added, and the skip names the server
    assert_eq!(merged.added.len(), 0);
    assert_eq!(
        describe_skipped(&merged.skipped),
        "\"tavily\": already_in_config (backends.tavily)"
    );
    assert_eq!(config.backends.len(), 1);
}

#[test]
fn merge_servers_empty_selection_adds_nothing() {
    // GIVEN: a config with one backend
    let mut config = Config::default();
    config
        .backends
        .insert("existing".to_string(), BackendConfig::default());

    // WHEN: merging an empty selection
    let added = merge_servers_into_config(&mut config, &[])
        .expect("merged")
        .added
        .len();

    // THEN: nothing changes
    assert_eq!(added, 0);
    assert_eq!(config.backends.len(), 1);
}

#[tokio::test]
async fn empty_discovery_bootstraps_local_profile_when_config_missing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gateway.yaml");

    let code = handle_empty_discovery(&path, CommentLoss::Refuse, false, RewriteMode::Apply).await;

    assert_eq!(code, ExitCode::SUCCESS);
    assert!(path.exists());
    assert!(
        dir.path()
            .join("capabilities/knowledge/weather_current.yaml")
            .exists()
    );
    assert!(
        dir.path()
            .join("capabilities/knowledge/public_holidays.yaml")
            .exists()
    );
}

#[tokio::test]
async fn empty_discovery_preserves_existing_config() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gateway.yaml");
    let existing = "server:\n  host: 127.0.0.1\n  port: 39400\n";
    mcp_gateway::gateway::test_helpers::write_owner_only(&path, existing).unwrap();

    let code = handle_empty_discovery(&path, CommentLoss::Refuse, false, RewriteMode::Apply).await;

    assert_eq!(code, ExitCode::SUCCESS);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), existing);
    assert!(
        !dir.path()
            .join("capabilities/knowledge/weather_current.yaml")
            .exists()
    );
}

#[test]
fn first_run_import_path_preserves_local_sample_capabilities() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gateway.yaml");
    let server = make_stdio_server("surrealdb", DiscoverySource::RunningProcess);

    // The import step itself: bootstrap the missing file, then the locked
    // merge write, in that order.
    let added = import_servers(&path, CommentLoss::Refuse, &[&server]).expect("imports");

    let reloaded = Config::load(Some(&path)).unwrap();
    assert_eq!(added, 1);
    assert!(reloaded.backends.contains_key("surrealdb"));
    assert!(
        dir.path()
            .join("capabilities/knowledge/weather_current.yaml")
            .exists()
    );
}

#[test]
fn source_label_covers_all_variants() {
    // GIVEN: all known DiscoverySource variants
    let sources = [
        DiscoverySource::ClaudeDesktop,
        DiscoverySource::ClaudeCode,
        DiscoverySource::VsCode,
        DiscoverySource::Cursor,
        DiscoverySource::Windsurf,
        DiscoverySource::Zed,
        DiscoverySource::Continue,
        DiscoverySource::Codex,
        DiscoverySource::McpConfig,
        DiscoverySource::RunningProcess,
        DiscoverySource::Environment,
    ];
    // WHEN / THEN: none produce an empty label
    for source in &sources {
        assert!(
            !source_label(source).is_empty(),
            "Empty label for {source:?}"
        );
    }
}

#[test]
fn write_config_round_trips_through_yaml() {
    // GIVEN: a config with one backend
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.yaml");
    let mut config = Config::default();
    config.backends.insert(
        "test".to_string(),
        DiscoveredServer::new(
            "test".to_string(),
            "a test server".to_string(),
            DiscoverySource::ClaudeDesktop,
            TransportConfig::Stdio {
                command: "npx -y test".to_string(),
                cwd: None,
                protocol_version: None,
            },
            ServerMetadata::default(),
        )
        .to_backend_config(),
    );

    // WHEN: writing to disk
    write_config_fixture(&path, &config).expect("write must succeed");

    // THEN: the file can be re-loaded and contains the backend
    let loaded = Config::load(Some(&path)).expect("must reload");
    assert!(loaded.backends.contains_key("test"));
}
