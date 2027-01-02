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
            Auth::OAuthScopes(scopes) => assert!(
                http && e.required_env.is_empty() && !scopes.is_empty(),
                "{}: a hosted sign-in that names its scopes and needs no env",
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
        [
            "chrome-devtools",
            "fetch",
            "firebase",
            "git",
            "microsoft-365",
            "playwright",
            "sqlite"
        ]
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

/// The reference servers' npm packages, which recommend Node 24. `init` writes
/// memory and sequential-thinking enabled, so the descriptions carry the floor
/// where users list servers.
const REFERENCE_SERVERS_NPM: [(&str, &str); 3] = [
    (
        "filesystem",
        "npx -y @modelcontextprotocol/server-filesystem@2.6.0",
    ),
    ("memory", "npx -y @modelcontextprotocol/server-memory@2.2.4"),
    (
        "sequential-thinking",
        "npx -y @modelcontextprotocol/server-sequential-thinking@2.2.2",
    ),
];

/// The reference servers' Python packages.
const REFERENCE_SERVERS_PYPI: [(&str, &str); 3] = [
    ("fetch", "uvx mcp-server-fetch@2026.12.25"),
    ("time", "uvx mcp-server-time@2026.12.25"),
    ("git", "uvx mcp-server-git@2026.12.25"),
];

/// Earlier releases of most of these servers have published security
/// advisories: check upstream's advisory page before changing a pin.
#[test]
fn the_reference_servers_are_pinned_to_the_reviewed_releases() {
    for (name, command) in REFERENCE_SERVERS_NPM
        .into_iter()
        .chain(REFERENCE_SERVERS_PYPI)
    {
        let entry = lookup(name).expect("a reference server is listed");
        assert_eq!(entry.command, command, "{name}");
    }
}

/// The switches that keep these servers from writing, from reusing the user's
/// browser profile, or from reporting usage. The version is left out on
/// purpose: whoever bumps it checks that the new release still honours them.
#[test]
fn safety_switches_survive_a_version_bump() {
    for (name, switches) in [
        ("postgres", "--access-mode=restricted"),
        ("mongodb", "--readOnly --disabledTools connect"),
        ("supabase", "--read-only"),
        ("grafana", "--disable-write"),
        ("playwright", "--headless --isolated"),
        (
            "chrome-devtools",
            "--headless --isolated --no-usage-statistics --no-performance-crux",
        ),
        ("azure", "--read-only"),
        // No file after it: the server exits instead of starting with write
        // access. See `kubernetes_names_the_two_lines_its_file_needs`.
        ("kubernetes", "--config"),
        ("microsoft-365", "--read-only"),
    ] {
        let entry = lookup(name).expect("the server is listed");
        assert!(
            entry.command.ends_with(&format!(" {switches}")),
            "{name}: {}",
            entry.command
        );
    }
}

/// `core` leaves out the default `config` toolset, whose `configuration_view`
/// returns the kubeconfig with its credentials.
#[test]
fn kubernetes_names_the_two_lines_its_file_needs() {
    let entry = lookup("kubernetes").expect("the server is listed");
    let Setup::NeedsArgs { hint } = entry.setup else {
        panic!("kubernetes must be added off until its settings file is named");
    };
    for line in ["read_only = true", "toolsets = ['core']"] {
        assert!(entry.description.contains(line), "{}", entry.description);
        assert!(hint.contains(line), "{hint}");
    }
    // `add` copies the variable only when it is set at that moment; without it
    // the server uses the default file, which may be another cluster.
    assert!(
        entry
            .description
            .contains("set KUBECONFIG before `add`, or write it under this server's `env`"),
        "{}",
        entry.description
    );
}

/// A server with no read-only switch says that it can change data, before the
/// user adds it.
#[test]
fn servers_without_a_read_only_switch_say_they_can_change_data() {
    for name in [
        "wix",
        "todoist",
        "sqlite",
        "firebase",
        "wordpress-com",
        "bigquery",
    ] {
        let entry = lookup(name).expect("the server is listed");
        assert!(
            entry.description.contains("can change"),
            "{name}: {}",
            entry.description
        );
    }
    let bigquery = lookup("bigquery").expect("listed").description;
    assert!(bigquery.contains("queries cost money"), "{bigquery}");
    let microsoft = lookup("microsoft-365").expect("listed").description;
    assert!(microsoft.contains("community server"), "{microsoft}");
}

/// Both can write to a folder a tool call names: firebase-tools through
/// `firebase_update_environment` and `firebase_init`, the Microsoft 365 server
/// through `download-bytes-to-file`, which its `--read-only` keeps.
#[test]
fn servers_that_write_to_any_folder_say_so() {
    for name in ["firebase", "microsoft-365"] {
        let entry = lookup(name).expect("the server is listed");
        assert!(
            entry.description.contains("in any folder"),
            "{name}: {}",
            entry.description
        );
    }
}

/// `--read-only` hides the server's own `login` tool, so the sign-in is a
/// command. It carries the same switch: the permissions asked for follow it.
#[test]
fn microsoft_365_signs_in_with_its_own_command_and_switch() {
    let entry = lookup("microsoft-365").expect("the server is listed");
    let sign_in = format!("`{} --login`", entry.command);
    let Setup::NeedsService { hint } = entry.setup else {
        panic!("microsoft-365 needs a sign-in first");
    };
    let Reach::Arbitrary { reason } = entry.reach else {
        panic!("microsoft-365 is added off, with a reason that says what to do");
    };
    for text in [hint, reason] {
        assert!(text.contains(&sign_in), "{text}");
    }
    for text in [entry.description, hint, reason] {
        assert!(!text.contains("login tool"), "{text}");
    }
}

/// The standalone `semgrep-mcp` package is archived; the `semgrep` program has
/// the server now. It scans only inside its start folder, which `add` does not
/// set, and still reports usage when a scan fetches rules. Every start asks
/// semgrep.dev for its sign-in settings, and fails without an answer.
#[test]
fn semgrep_says_what_it_sends_and_which_folder_it_needs() {
    let entry = lookup("semgrep").expect("the server is listed");
    assert!(
        entry.command.starts_with("uvx semgrep@") && entry.command.ends_with(" mcp"),
        "{}",
        entry.command
    );
    let Setup::NeedsService { hint } = entry.setup else {
        panic!("semgrep needs a download and a start folder");
    };
    assert!(hint.contains("`cwd`"), "{hint}");
    for text in [entry.description, hint] {
        assert!(text.contains("usage metrics"), "{text}");
        assert!(text.contains("contacts semgrep.dev"), "{text}");
        assert!(text.contains("offline"), "{text}");
    }
}

/// The name alone reads as the product's own server, or its current one.
#[test]
fn servers_that_are_not_the_vendors_current_one_say_so() {
    for (name, says) in [
        ("airtable", "(community server)"),
        ("hubspot", "HubSpot's older local package"),
        ("mysql", "(community server)"),
        ("postgres", "community server, by Crystal DBA"),
        ("slack", "(community server)"),
    ] {
        let entry = lookup(name).expect("the server is listed");
        assert!(
            entry.description.contains(says),
            "{name}: {}",
            entry.description
        );
    }
}

#[test]
fn every_fixed_variable_belongs_to_a_stdio_server_and_is_not_also_asked_for() {
    for (name, var, _) in FIXED_ENV {
        let entry = lookup(name).expect("a fixed variable names a listed server");
        assert_eq!(entry.transport, CatalogTransport::Stdio, "{name}");
        assert!(
            !entry.required_env.contains(var) && !entry.optional_env.contains(var),
            "{name}: {var}"
        );
    }
}

#[test]
fn the_reference_servers_recommend_node_24_in_their_description() {
    for (name, _) in REFERENCE_SERVERS_NPM {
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
const SEQUENTIAL_THINKING_REVIEWED: (&str, bool, bool) = ("2.2.2", false, false);

/// 2.2.2's `dist/index.js` keeps `readOnlyHint: false` and
/// `idempotentHint: false`, the same as 1.0.0 and 2.0.0, so the move changes
/// nothing the gateway acts on.
#[test]
fn the_reviewed_sequential_thinking_hints_are_those_of_2_2_2() {
    assert_eq!(SEQUENTIAL_THINKING_REVIEWED, ("2.2.2", false, false));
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
