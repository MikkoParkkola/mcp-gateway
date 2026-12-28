// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Tests for the curated server registry.

use super::*;

#[test]
fn all_returns_non_empty_slice() {
    // GIVEN: the static registry
    // WHEN: all() is called
    // THEN: the result contains at least 20 entries
    assert!(
        all().len() >= 20,
        "Expected at least 20 entries, got {}",
        all().len()
    );
}

#[test]
fn lookup_known_name_returns_entry() {
    // GIVEN: a server known to be in the registry
    // WHEN: looking up by exact name
    // THEN: the correct entry is returned
    let entry = lookup("tavily").expect("tavily must be in registry");
    assert_eq!(entry.name, "tavily");
    assert_eq!(entry.category, "search");
    assert!(entry.required_env.contains(&"TAVILY_API_KEY"));
}

#[test]
fn lookup_is_case_insensitive() {
    // GIVEN: the registry has "github"
    // WHEN: looking up with uppercase letters
    // THEN: the entry is still found
    assert!(lookup("GitHub").is_some());
    assert!(lookup("GITHUB").is_some());
}

#[test]
fn lookup_unknown_name_returns_none() {
    // GIVEN: a name that does not exist in the registry
    // WHEN: looking it up
    // THEN: None is returned
    assert!(lookup("definitely-not-a-real-mcp-server").is_none());
}

#[test]
fn search_by_category_returns_matching_entries() {
    // GIVEN: the registry contains multiple "database" category entries
    // WHEN: searching for "database"
    // THEN: all entries with category == "database" are included in the results
    //       (search also matches on name/description so results may include more)
    let results = search("database");
    assert!(
        results.len() >= 2,
        "Expected at least 2 entries matching 'database', got {}",
        results.len()
    );
    // All dedicated database-category servers must be present.
    let database_entries: Vec<_> = all().iter().filter(|e| e.category == "database").collect();
    for db_entry in database_entries {
        assert!(
            results.iter().any(|r| r.name == db_entry.name),
            "database-category entry '{}' missing from search results",
            db_entry.name
        );
    }
}

#[test]
fn search_by_description_term_returns_matching_entries() {
    // GIVEN: entries with "memory" in their descriptions
    // WHEN: searching "memory"
    // THEN: at least the memory server is returned
    let results = search("memory");
    assert!(
        results.iter().any(|e| e.name == "memory"),
        "expected 'memory' entry in search results"
    );
}

#[test]
fn search_empty_query_returns_all() {
    // GIVEN: an empty query matches every entry
    // WHEN: searching ""
    // THEN: all entries are returned
    assert_eq!(search("").len(), all().len());
}

#[test]
fn context7_has_http_transport() {
    // GIVEN: context7 is an HTTP-only server
    // WHEN: looking it up
    // THEN: its transport is Http with a non-empty default URL
    let entry = lookup("context7").expect("context7 must be in registry");
    match entry.transport {
        CatalogTransport::Http { default_url, .. } => assert!(!default_url.is_empty()),
        CatalogTransport::Stdio => panic!("expected Http transport for context7"),
    }
}

#[test]
fn all_stdio_entries_have_non_empty_command() {
    // GIVEN: every stdio entry must have a launchable command
    // WHEN: iterating all entries
    // THEN: none have an empty command string
    for entry in all() {
        if let CatalogTransport::Stdio = entry.transport {
            assert!(
                !entry.command.is_empty(),
                "{} has Stdio transport but empty command",
                entry.name
            );
        }
    }
}

#[test]
fn registry_names_are_unique() {
    // GIVEN: names must be unique for lookup to be unambiguous
    let mut seen = std::collections::HashSet::new();
    for entry in all() {
        assert!(
            seen.insert(entry.name),
            "duplicate name in registry: {}",
            entry.name
        );
    }
}

// ── MIK-7787: login, reach and setup ────────────────────────────────────────

fn names(filter: impl Fn(&ServerCatalogEntry) -> bool) -> Vec<&'static str> {
    let mut names: Vec<_> = all().iter().filter(|e| filter(e)).map(|e| e.name).collect();
    names.sort_unstable();
    names
}

/// `${NAME}` references in a header template.
fn template_vars(value: &str) -> Vec<&str> {
    value
        .split("${")
        .skip(1)
        .filter_map(|rest| rest.split_once('}').map(|(name, _)| name))
        .collect()
}

#[test]
fn each_login_kind_matches_its_transport_and_variables() {
    for e in all() {
        let http = matches!(e.transport, CatalogTransport::Http { .. });
        match e.auth {
            Auth::None => assert!(
                e.required_env.is_empty(),
                "{}: no login, no required env",
                e.name
            ),
            Auth::EnvVars => assert!(
                !http && !e.required_env.is_empty(),
                "{}: EnvVars is a stdio server with required env",
                e.name
            ),
            Auth::OAuth => assert!(
                http && e.required_env.is_empty(),
                "{}: OAuth is a hosted server and needs no env",
                e.name
            ),
            Auth::OAuthClient {
                client_id,
                client_secret,
                scopes,
                ..
            } => {
                assert!(http, "{}: a sign-in goes on an http backend", e.name);
                assert_eq!(e.required_env, [client_id, client_secret], "{}", e.name);
                assert!(!scopes.is_empty(), "{}: no scopes asks for all", e.name);
            }
            Auth::Header { value, .. } => {
                assert!(http, "{}: a header goes on an http backend", e.name);
                let mut vars = template_vars(value);
                vars.sort_unstable();
                let mut required = e.required_env.to_vec();
                required.sort_unstable();
                assert_eq!(
                    vars, required,
                    "{}: header variables are the required env",
                    e.name
                );
            }
        }
    }
}

#[test]
fn the_init_starter_set_is_exactly_the_no_login_ready_servers() {
    // Lead decision 2026-10-02. semgrep is out: warm start would download its
    // engine at gateway start (src/gateway/server/warmstart.rs).
    assert_eq!(
        names(ServerCatalogEntry::default_enabled),
        ["context7", "memory", "sequential-thinking", "time"]
    );
}

#[test]
fn every_server_that_can_reach_any_address_is_classified_on_purpose() {
    assert_eq!(
        names(|e| matches!(e.reach, Reach::Arbitrary { .. })),
        ["chrome-devtools", "fetch", "git", "playwright"]
    );
    assert!(
        all()
            .iter()
            .all(|e| e.reach_allows_on() == matches!(e.reach, Reach::Bounded))
    );
}

/// Asana retired its `/sse` endpoint (HTTP 410), the last catalog entry on
/// the legacy handshake. A new one is a deliberate change to this list.
#[test]
fn no_catalog_entry_speaks_the_legacy_sse_handshake() {
    assert_eq!(
        names(|e| matches!(
            e.transport,
            CatalogTransport::Http {
                flavor: HttpFlavor::Sse,
                ..
            }
        )),
        Vec::<&str>::new()
    );
}

/// chrome-devtools-mcp drives a local Chrome; the entry says so before the
/// user adds it, instead of the first tool call failing.
#[test]
fn chrome_devtools_names_its_chrome_prerequisite() {
    let entry = lookup("chrome-devtools").expect("chrome-devtools is listed");
    assert!(
        matches!(entry.setup, Setup::NeedsService { hint } if hint.contains("Chrome")),
        "{:?}",
        entry.setup
    );
}

/// From 2027-01-11 Stripe's server refuses full-access secret keys and
/// restricted keys that are not agent keys, so the entry names the one key kind
/// that keeps working and where to make it. The variable name stays.
#[test]
fn stripe_asks_for_an_agent_api_key() {
    let entry = lookup("stripe").expect("stripe is listed");
    assert!(
        entry.description.contains("agent API key")
            && entry
                .description
                .contains("https://docs.stripe.com/keys#agent-keys"),
        "{}",
        entry.description
    );
    assert!(
        !entry.description.contains("restricted"),
        "{}",
        entry.description
    );
    assert_eq!(entry.required_env, ["STRIPE_SECRET_KEY"]);
}

/// MIK-8511: the three reference servers move to 2.0.0 (operator ruling
/// 2026-10-22), whose packages recommend Node 24. `init` writes memory and
/// sequential-thinking enabled, so the descriptions carry the floor where
/// users list servers.
const REFERENCE_SERVERS_2_0_0: [(&str, &str); 3] = [
    (
        "filesystem",
        "npx -y @modelcontextprotocol/server-filesystem@2.0.0",
    ),
    ("memory", "npx -y @modelcontextprotocol/server-memory@2.0.0"),
    (
        "sequential-thinking",
        "npx -y @modelcontextprotocol/server-sequential-thinking@2.0.0",
    ),
];

#[test]
fn the_reference_servers_are_pinned_to_2_0_0() {
    for (name, command) in REFERENCE_SERVERS_2_0_0 {
        let entry = lookup(name).expect("a reference server is listed");
        assert_eq!(entry.command, command, "{name}");
    }
}

#[test]
fn the_reference_servers_recommend_node_24_in_their_description() {
    for (name, _) in REFERENCE_SERVERS_2_0_0 {
        let entry = lookup(name).expect("a reference server is listed");
        assert!(
            entry.description.ends_with("(Node 24+ recommended)"),
            "{name}: {}",
            entry.description
        );
    }
}

/// What the gateway acts on in a pinned upstream package, read from the
/// package itself at review time (MIK-8510): the version, and the
/// `readOnlyHint` / `idempotentHint` of its one tool. The gateway reads the
/// read-only hint for the `role` filter of `gateway_list_tools` and for
/// response-cache eligibility, so a
/// bump that flips it changes visible behaviour (it did, between the date-based
/// `2026.8.31`, `true` / `true`, and `1.0.0`, `false` / `false`).
const SEQUENTIAL_THINKING_REVIEWED: (&str, bool, bool) = ("2.0.0", false, false);

/// MIK-8511: 2.0.0's `dist/index.js` keeps `readOnlyHint: false` and
/// `idempotentHint: false`, the same as 1.0.0, so the move changes nothing the
/// gateway acts on.
#[test]
fn the_reviewed_sequential_thinking_hints_are_those_of_2_0_0() {
    assert_eq!(SEQUENTIAL_THINKING_REVIEWED, ("2.0.0", false, false));
}

/// A later bump of the `sequential-thinking` pin must come with a fresh read of
/// the tool annotations in the new package (`dist/index.js`, the `annotations`
/// block) and an update of the row above; changing the pin alone fails here.
#[test]
fn the_sequential_thinking_hints_are_reviewed_for_the_pinned_version() {
    let (version, read_only, idempotent) = SEQUENTIAL_THINKING_REVIEWED;
    let entry = lookup("sequential-thinking").expect("sequential-thinking is in the registry");
    assert!(
        entry
            .command
            .ends_with(&format!("server-sequential-thinking@{version}")),
        "the pin moved from {version}: read readOnlyHint ({read_only}) and idempotentHint \
         ({idempotent}) in the new package's dist/index.js, then update \
         SEQUENTIAL_THINKING_REVIEWED. Command: {}",
        entry.command
    );
}
