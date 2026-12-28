// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! MIK-7787: `add <registry name>` writes the whole backend — login stanza,
//! header or env templates, transport flavour — and never writes an enabled
//! backend the next config load would refuse.
//!
//! Environment-sensitive cases go through an `env_files` entry, which the
//! overlay prefers over the process environment, so a developer's own
//! `TAVILY_API_KEY` cannot change a verdict here.

use std::collections::HashMap;
use std::path::PathBuf;

use super::*;
use crate::config::{Config, TransportConfig};

fn env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

fn registry(name: &str, user_env: &[(&str, &str)]) -> ResolvedBackend {
    resolve_backend(name, None, None, None, env(user_env)).expect("registry entry")
}

/// A config whose `env_files` sets `vars`, kept alive by the returned dir.
fn config_with_env_file(vars: &str) -> (tempfile::TempDir, Config) {
    let dir = tempfile::tempdir().unwrap();
    let path: PathBuf = dir.path().join("secrets.env");
    // Owner-only: a group- or world-readable env file is refused (CONFIG.2),
    // which would fall back to the process environment.
    crate::gateway::test_helpers::write_owner_only(&path, vars).unwrap();
    let config = Config {
        env_files: vec![path.display().to_string()],
        ..Config::default()
    };
    (dir, config)
}

#[test]
fn an_oauth_entry_is_written_with_an_enabled_oauth_stanza_over_streamable_http() {
    let resolved = registry("notion", &[]);
    let oauth = resolved
        .backend
        .oauth
        .as_ref()
        .expect("notion must carry an oauth stanza so the existing login flow runs");
    assert!(oauth.enabled);
    assert!(
        oauth.client_id.is_none(),
        "no client_id: dynamic registration"
    );
    match &resolved.backend.transport {
        TransportConfig::Http {
            http_url,
            streamable_http,
            ..
        } => {
            assert_eq!(http_url, "https://mcp.notion.com/mcp");
            assert_eq!(
                *streamable_http,
                Some(true),
                "notion speaks Streamable HTTP"
            );
        }
        other => panic!("expected http, got {other:?}"),
    }
}

/// No catalog entry is on the legacy handshake any more, so the mapping is
/// checked on an entry built here: an SSE flavour must not be written as
/// Streamable HTTP.
#[test]
fn an_sse_entry_keeps_the_legacy_handshake() {
    use crate::registry::server_registry::{
        Auth, CatalogTransport, HttpFlavor, Reach, ServerCatalogEntry, Setup,
    };
    let entry = ServerCatalogEntry {
        name: "legacy",
        description: "an /sse endpoint",
        command: "",
        required_env: &[],
        optional_env: &[],
        transport: CatalogTransport::Http {
            default_url: "https://mcp.example.test/sse",
            flavor: HttpFlavor::Sse,
        },
        category: "dev-tools",
        homepage: "https://mcp.example.test",
        auth: Auth::None,
        reach: Reach::Bounded,
        setup: Setup::Ready,
    };
    match registry_backend(&entry, None, HashMap::new())
        .expect("an SSE entry resolves")
        .transport
    {
        TransportConfig::Http {
            streamable_http, ..
        } => assert_eq!(streamable_http, Some(false), "an /sse endpoint"),
        other => panic!("expected http, got {other:?}"),
    }
}

#[test]
fn a_header_entry_writes_the_template_and_no_env() {
    let resolved = registry("github", &[]);
    assert_eq!(
        resolved
            .backend
            .headers
            .get("Authorization")
            .map(String::as_str),
        Some("Bearer ${GITHUB_TOKEN}")
    );
    assert!(
        resolved.backend.env.is_empty(),
        "an http backend has no child env"
    );
}

#[test]
fn a_header_variable_given_with_dash_e_goes_into_the_header() {
    // An env: entry cannot feed a header: expansion reads the overlay, not
    // backend.env. So the supplied value is put where it is used.
    let resolved = registry("github", &[("GITHUB_TOKEN", "ghp_test")]);
    assert_eq!(
        resolved
            .backend
            .headers
            .get("Authorization")
            .map(String::as_str),
        Some("Bearer ghp_test")
    );
    assert!(!resolved.backend.env.contains_key("GITHUB_TOKEN"));
}

#[test]
fn a_stdio_entry_writes_a_template_for_each_required_variable() {
    // The child environment is cleared (transport/stdio.rs), so without this
    // the server starts with no key at all.
    let resolved = registry("tavily", &[]);
    assert_eq!(
        resolved
            .backend
            .env
            .get("TAVILY_API_KEY")
            .map(String::as_str),
        Some("${TAVILY_API_KEY}")
    );
    let given = registry("tavily", &[("TAVILY_API_KEY", "tvly-x")]);
    assert_eq!(
        given.backend.env.get("TAVILY_API_KEY").map(String::as_str),
        Some("tvly-x")
    );
}

#[test]
fn an_arbitrary_reach_entry_is_added_disabled_with_its_reason() {
    let mut config = Config::default();
    let notes = add_backend(&mut config, "playwright", registry("playwright", &[])).unwrap();
    assert!(!config.backends["playwright"].enabled);
    assert!(
        notes.iter().any(|n| n.contains("can open any address")),
        "the reason must be shown: {notes:?}"
    );
}

/// `sqlite` is off for its reach; the variable it also needs is still named.
#[test]
fn an_entry_that_is_off_anyway_still_names_its_unset_variable() {
    let (_dir, mut config) = config_with_env_file("SQLITE_DATABASE=\n");
    let notes = add_backend(&mut config, "sqlite", registry("sqlite", &[])).unwrap();
    assert!(!config.backends["sqlite"].enabled);
    // The reason names the variable too, so look for the note's own words.
    assert!(
        notes
            .iter()
            .any(|n| n.contains("references ${SQLITE_DATABASE}, which is not set")),
        "the note names the variable: {notes:?}"
    );
}

#[test]
fn a_required_variable_the_loader_cannot_resolve_adds_the_backend_disabled() {
    let (_dir, mut config) = config_with_env_file("TAVILY_API_KEY=\n");
    let notes = add_backend(&mut config, "tavily", registry("tavily", &[])).unwrap();
    assert!(
        !config.backends["tavily"].enabled,
        "an empty value is unset (C4): enabled would make the next load fail"
    );
    assert!(
        notes.iter().any(|n| n.contains("TAVILY_API_KEY")),
        "the note names the variable: {notes:?}"
    );
}

#[test]
fn a_required_variable_set_in_an_env_file_adds_the_backend_enabled() {
    let (_dir, mut config) = config_with_env_file("TAVILY_API_KEY=tvly-x\n");
    let notes = add_backend(&mut config, "tavily", registry("tavily", &[])).unwrap();
    assert!(config.backends["tavily"].enabled, "notes: {notes:?}");
}

#[test]
fn an_explicit_command_is_added_enabled_with_nothing_to_say() {
    let mut config = Config::default();
    let resolved =
        resolve_backend("mine", Some("node server.js"), None, None, HashMap::new()).unwrap();
    let notes = add_backend(&mut config, "mine", resolved).unwrap();
    assert!(config.backends["mine"].enabled);
    assert!(notes.is_empty(), "{notes:?}");
}

#[test]
fn enabling_a_backend_with_an_unresolved_reference_is_refused() {
    let (_dir, mut config) = config_with_env_file("TAVILY_API_KEY=\n");
    add_backend(&mut config, "tavily", registry("tavily", &[])).unwrap();
    let refused = update_backend(
        &mut config,
        "tavily",
        BackendUpdate {
            enabled: Some(true),
            ..BackendUpdate::default()
        },
    );
    let message = refused.expect_err("enabling would write a config the next load refuses");
    assert!(message.contains("TAVILY_API_KEY"), "{message}");
    assert!(!config.backends["tavily"].enabled);
}

#[test]
fn what_add_writes_survives_the_config_file_and_loads() {
    // Disabled-with-unresolved and enabled-with-header must both persist and
    // load: the point of the readiness rule is a file the gateway accepts.
    let (dir, mut config) = config_with_env_file("TAVILY_API_KEY=\n");
    add_backend(&mut config, "tavily", registry("tavily", &[])).unwrap();
    add_backend(
        &mut config,
        "github",
        registry("github", &[("GITHUB_TOKEN", "ghp_roundtrip")]),
    )
    .unwrap();
    let path = dir.path().join("gateway.yaml");
    crate::gateway::test_helpers::write_config_fixture(&path, &config).unwrap();
    let loaded = Config::load(Some(&path)).expect("the written config loads");
    assert!(!loaded.backends["tavily"].enabled);
    assert!(loaded.backends["github"].enabled);
    assert_eq!(
        loaded.backends["github"]
            .headers
            .get("Authorization")
            .map(String::as_str),
        Some("Bearer ghp_roundtrip")
    );
}

#[test]
fn an_optional_variable_the_gateway_holds_is_forwarded_and_an_unset_one_is_left_out() {
    let (_dir, mut config) = config_with_env_file("AWS_PROFILE=work\nAWS_REGION=\n");
    add_backend(&mut config, "aws", registry("aws", &[])).unwrap();
    let aws = &config.backends["aws"];
    assert!(aws.enabled, "optional variables never block enabling");
    assert_eq!(
        aws.env.get("AWS_PROFILE").map(String::as_str),
        Some("${AWS_PROFILE}"),
        "a profile chosen in the gateway environment must reach the cleared child"
    );
    assert!(
        !aws.env.contains_key("AWS_REGION"),
        "an empty optional variable is not forwarded"
    );
}

/// MIK-7816.FIX.3: an empty `-e VAR=` for a required variable is not a value.
/// The reference stays, the unresolved check sees it, and the backend is added
/// disabled with the variable named, on the stdio and the header path alike.
#[test]
fn an_empty_value_for_a_required_variable_is_unresolved() {
    for (name, var) in [
        ("tavily", "TAVILY_API_KEY"),
        ("stripe", "STRIPE_SECRET_KEY"),
    ] {
        let (_dir, mut config) = config_with_env_file(&format!("{var}=\n"));
        let notes = add_backend(&mut config, name, registry(name, &[(var, "")])).unwrap();
        assert!(!config.backends[name].enabled, "{name}: {notes:?}");
        assert!(
            notes.iter().any(|n| n.contains(var)),
            "{name}: the note names the variable: {notes:?}"
        );
    }
}

/// MIK-7816.FIX.2: an entry that needs arguments appended to its command is
/// added disabled, with what to append, since the registry path takes none.
#[test]
fn an_entry_that_needs_arguments_is_added_disabled() {
    let mut config = Config::default();
    let notes = add_backend(&mut config, "filesystem", registry("filesystem", &[])).unwrap();
    assert!(!config.backends["filesystem"].enabled, "{notes:?}");
    assert!(
        notes
            .iter()
            .any(|n| n.contains("the directories it may access")),
        "the note says what to append: {notes:?}"
    );
}

/// MIK-7816.FIX.1 (server side): an OAuth entry is added enabled and still
/// carries its login note; the UI tells the two apart by `enabled`.
#[test]
fn an_oauth_entry_is_added_enabled_with_its_login_note() {
    let mut config = Config::default();
    let notes = add_backend(&mut config, "linear", registry("linear", &[])).unwrap();
    assert!(config.backends["linear"].enabled, "{notes:?}");
    assert!(
        notes
            .iter()
            .any(|n| n.contains("Logs in through your browser")),
        "{notes:?}"
    );
}

/// What must be in place before a server added in 4.0.0 can do anything.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Needs {
    /// A variable: added off until it resolves.
    Variable,
    /// A browser sign-in: added on, no tools before it (`boot1_…` in
    /// `warmstart/login_tests.rs`).
    SignIn,
    /// A sign-in the vendor's own program does: added on, and it may show
    /// tools before that ([`SIGNS_IN_OUTSIDE_THE_GATEWAY`]).
    LocalLogin,
    /// A settings file named in its command: added off, and the command does
    /// not start without one.
    SettingsFile,
    /// The user's consent to what it can do on this computer: added off with
    /// the reason. Its sign-in is the vendor's own too.
    Consent,
}

/// The only servers that may show tools before their sign-in: it belongs to
/// the vendor's own program, and the description says where it happens.
const SIGNS_IN_OUTSIDE_THE_GATEWAY: [&str; 2] = ["aws", "azure"];

/// Every listed server, added with nothing set. One left on without a sign-in
/// through the gateway needs none, or is one of the two above.
#[test]
fn only_two_servers_can_show_tools_before_their_sign_in() {
    // They use a local service or program and work without an account.
    let needs_no_account = ["redis", "semgrep"];
    let mut on = Vec::new();
    for entry in server_registry::all() {
        let unset: Vec<String> = entry
            .required_env
            .iter()
            .map(|var| format!("{var}="))
            .collect();
        let (_dir, mut config) = config_with_env_file(&unset.join("\n"));
        add_backend(&mut config, entry.name, registry(entry.name, &[])).unwrap();
        let written = &config.backends[entry.name];
        if written.enabled
            && !written.oauth.as_ref().is_some_and(|oauth| oauth.enabled)
            && !entry.default_enabled()
            && !needs_no_account.contains(&entry.name)
        {
            on.push(entry.name);
        }
    }
    on.sort_unstable();
    assert_eq!(on, SIGNS_IN_OUTSIDE_THE_GATEWAY);
    // These are added off, but their sign-in is outside the gateway too.
    let added_off = ["firebase", "kubernetes", "microsoft-365"];
    for name in SIGNS_IN_OUTSIDE_THE_GATEWAY.into_iter().chain(added_off) {
        let description = server_registry::lookup(name).unwrap().description;
        assert!(
            description.contains("you sign in") || description.contains("the sign-in is"),
            "{name} does not say where the sign-in happens: {description}"
        );
    }
}

const ADDED_IN_4_0_0: [(&str, Needs); 13] = [
    ("azure", Needs::LocalLogin),
    ("bigquery", Needs::Variable),
    ("canva", Needs::SignIn),
    ("firebase", Needs::Consent),
    ("hugging-face", Needs::SignIn),
    ("kubernetes", Needs::SettingsFile),
    ("microsoft-365", Needs::Consent),
    ("miro", Needs::SignIn),
    ("netlify", Needs::SignIn),
    ("sqlite", Needs::Variable),
    ("todoist", Needs::SignIn),
    ("wix", Needs::SignIn),
    ("wordpress-com", Needs::SignIn),
];

/// The gateway starts and lists only `config.backends`. None of these is there
/// before `add`, in a default config or in the one `init` writes, and `add`
/// leaves a server off while a variable, settings file or consent is missing.
#[test]
fn a_new_server_is_absent_until_added_and_off_until_its_variable_is_set() {
    let unset = "SQLITE_DATABASE=\nGOOGLE_MCP_CLIENT_ID=\nGOOGLE_MCP_CLIENT_SECRET=\n";
    for (name, needs) in ADDED_IN_4_0_0 {
        let entry = server_registry::lookup(name).expect("the server is listed");
        assert!(!entry.default_enabled(), "{name} must not be on in init");
        let (_dir, mut config) = config_with_env_file(unset);
        assert_eq!(config.enabled_backends().count(), 0, "{name}: before add");

        let notes = add_backend(&mut config, name, registry(name, &[])).unwrap();
        let written = &config.backends[name];
        assert_eq!(
            written.enabled,
            matches!(needs, Needs::SignIn | Needs::LocalLogin),
            "{name}: {notes:?}"
        );
        assert_eq!(
            written.oauth.as_ref().is_some_and(|oauth| oauth.enabled),
            needs == Needs::SignIn || name == "bigquery",
            "{name}: a hosted server signs in"
        );
    }
}

/// A sign-in that names no scopes asks for everything the server advertises.
#[test]
fn a_sign_in_asks_for_read_scopes_where_the_service_has_them() {
    for (name, expected) in [
        (
            "canva",
            &[
                "profile:read",
                "design:meta:read",
                "design:content:read",
                "folder:read",
                "brandtemplate:meta:read",
                "brandtemplate:content:read",
                "comment:read",
                "asset:read",
                "brandkit:read",
                "help:answers:read",
            ][..],
        ),
        ("hugging-face", &["read-mcp", "read-repos"]),
        ("miro", &["boards:read"]),
        // `offline_access` is the refresh token, without which every expiry
        // is a new browser sign-in.
        ("netlify", &["read", "offline_access"]),
    ] {
        let mut config = Config::default();
        let notes = add_backend(&mut config, name, registry(name, &[])).unwrap();
        let oauth = config.backends[name].oauth.as_ref().expect("a sign-in");
        assert_eq!(oauth.scopes, expected, "{name}");
        assert!(oauth.enabled && oauth.client_id.is_none(), "{name}");
        assert!(
            notes
                .iter()
                .any(|n| n.contains("Logs in through your browser")),
            "{name}: {notes:?}"
        );
    }
}

/// Azure's server reports usage unless these are `false`, and no switch does it.
#[test]
fn azure_is_written_with_usage_reporting_off() {
    let var = "AZURE_MCP_COLLECT_TELEMETRY";
    let written = registry("azure", &[]).backend.env;
    for off in [var, "AZURE_MCP_COLLECT_TELEMETRY_MICROSOFT"] {
        assert_eq!(written.get(off).map(String::as_str), Some("false"), "{off}");
    }
    let chosen = registry("azure", &[(var, "true")]).backend.env;
    assert_eq!(chosen.get(var).map(String::as_str), Some("true"), "-e wins");
}

/// Without it Semgrep's server sends the git user name, repository and branch
/// of a scanned project. `SEMGREP_SEND_METRICS=off` would refuse default scans.
#[test]
fn semgrep_is_written_with_tracing_off() {
    let written = registry("semgrep", &[]).backend.env;
    assert_eq!(
        written
            .get("SEMGREP_MCP_DISABLE_TRACING")
            .map(String::as_str),
        Some("true")
    );
    assert!(!written.contains_key("SEMGREP_SEND_METRICS"));
}
