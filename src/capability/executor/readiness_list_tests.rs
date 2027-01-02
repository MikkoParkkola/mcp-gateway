// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! MIK-7787: `cap list` says why a keyed capability is not served.

#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "test code reads the host clock (MIK-8202 AC.14)"
    )
)]
use std::sync::Arc;

use super::super::CapabilityExecutor;
use crate::config::{EnvOverlay, LiveEnv, ResolvedEnvFiles};

fn executor_holding(vars: &str) -> (tempfile::TempDir, CapabilityExecutor) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("keys.env");
    crate::gateway::test_helpers::write_owner_only(&path, vars).expect("write env file");
    let env = Arc::new(LiveEnv::new(
        Arc::new(EnvOverlay::from_paths(&[path])),
        ResolvedEnvFiles::default(),
    ));
    (dir, CapabilityExecutor::new().with_env(env))
}

fn cap(name: &str, key: &str) -> crate::capability::CapabilityDefinition {
    let yaml = format!(
        "name: {name}\ndescription: Keyed\nproviders:\n  primary:\n    service: rest\n    \
         config:\n      base_url: https://api.invalid\n      path: /k\nauth:\n  required: true\n  \
         type: bearer\n  key: \"{key}\"\n"
    );
    crate::capability::parse_capability(&yaml).unwrap()
}

#[test]
fn a_capability_whose_key_is_missing_is_marked_off_and_names_the_key() {
    let (_dir, executor) = executor_holding("MIK7787_PRESENT=x\n");
    let line = executor.list_line(&cap("gone", "env:MIK7787_ABSENT_KEY"));
    assert_eq!(
        line,
        "  gone - Keyed [bearer] off: needs MIK7787_ABSENT_KEY"
    );
}

#[test]
fn a_capability_whose_key_is_set_is_listed_plainly() {
    let (_dir, executor) = executor_holding("MIK7787_PRESENT=x\n");
    let line = executor.list_line(&cap("here", "env:MIK7787_PRESENT"));
    assert_eq!(line, "  here - Keyed [bearer]");
}

/// Within one listing a variable is read once, whichever spelling names it:
/// a change under the walk cannot list one capability of a key and hide its
/// twin. The next listing reads the variable again.
#[test]
fn a_listing_reads_each_variable_once_and_the_next_reads_it_again() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("keys.env");
    crate::gateway::test_helpers::write_owner_only(&path, "LISTED_ONCE_KEY=x\n")
        .expect("write env file");
    let (with_key, without_key) = (
        Arc::new(EnvOverlay::from_paths(&[path])),
        Arc::new(EnvOverlay::none()),
    );
    let env = Arc::new(LiveEnv::new(
        Arc::clone(&without_key),
        ResolvedEnvFiles::default(),
    ));
    let executor = CapabilityExecutor::new().with_env(Arc::clone(&env));
    let first = cap("first", "env:LISTED_ONCE_KEY").auth;
    let twins = [
        cap("second", "env:LISTED_ONCE_KEY").auth,
        cap("third", "{env.LISTED_ONCE_KEY}").auth,
        cap("fourth", "LISTED_ONCE_KEY").auth,
    ];
    let missing = Some("LISTED_ONCE_KEY".to_string());
    for (at_start, later, answer) in [
        (&without_key, &with_key, missing.clone()),
        (&with_key, &without_key, None),
        (&without_key, &with_key, missing),
    ] {
        env.set(Arc::clone(at_start));
        let mut listing = std::collections::HashMap::new();
        assert_eq!(executor.missing_credential(&first, &mut listing), answer);
        env.set(Arc::clone(later));
        for twin in &twins {
            let (got, measured) = crate::gateway::alloc_meter::measure(|| {
                executor.missing_credential(twin, &mut listing)
            });
            assert_eq!(got, answer);
            // Only the name a missing answer returns.
            let copies = u64::from(answer.is_some());
            assert_eq!(measured.calls, copies, "{measured:?}");
        }
    }
}

#[test]
fn an_oauth_capability_without_a_login_says_which_login() {
    let (_dir, executor) = executor_holding("MIK7787_PRESENT=x\n");
    let line = executor.list_line(&cap("login", "oauth:mik7787-no-such-provider"));
    assert_eq!(
        line,
        "  login - Keyed [bearer] off: needs a mik7787-no-such-provider login"
    );
}

/// A config declaring one shared and one per-caller (personal) account.
fn config_with_accounts() -> crate::config::Config {
    let yaml = "accounts:\n  schema_version: accounts.v1\n  enabled: true\n  \
         deployment: single_process\n  instance_id: gw\n  store_dir: /nonexistent/s\n  \
         authority_dir: /nonexistent/a\n  current_key_id: current\n  \
         keys:\n    current: env:UNUSED\n  \
         descriptors:\n    \
         mine:\n      mode: personal_managed\n      provider: p\n      \
         resource: https://api.example.invalid/\n      \
         issuer: https://issuer.example.invalid\n      \
         authorization_endpoint: https://issuer.example.invalid/authorize\n      \
         token_endpoint: https://issuer.example.invalid/token\n      \
         client_id: c\n      redirect_uri: https://gw.example.invalid/cb\n      \
         scopes: [s]\n      send_resource_parameter: true\n    \
         ours:\n      mode: shared\n      provider: p\n";
    crate::yaml::from_str(yaml).expect("config parses")
}

#[test]
fn a_shared_account_key_is_checked_and_a_per_caller_one_is_not() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("keys.env");
    crate::gateway::test_helpers::write_owner_only(&path, "MIK7787_PRESENT=x\n").unwrap();
    let env = Arc::new(LiveEnv::new(
        Arc::new(EnvOverlay::from_paths(&[path])),
        ResolvedEnvFiles::default(),
    ));
    let executor = CapabilityExecutor::for_command_line(&config_with_accounts(), env);
    let with_account = |name: &str, account: &str| {
        let mut def = cap(name, "env:MIK7787_ABSENT_KEY");
        def.auth.account = Some(account.to_string());
        def
    };
    assert_eq!(
        executor.list_line(&with_account("shared", "ours")),
        "  shared - Keyed [bearer] off: needs MIK7787_ABSENT_KEY"
    );
    assert_eq!(
        executor.list_line(&with_account("personal", "mine")),
        "  personal - Keyed [bearer]"
    );
}

/// `cap test` and `tool invoke`: a shared account is the gateway's own login
/// and is used. A per-caller one is refused, as it was before they read the
/// config; without a config both are.
#[tokio::test]
async fn a_call_uses_a_shared_account_and_refuses_a_per_caller_one() {
    let env = Arc::new(LiveEnv::default());
    let with_config = CapabilityExecutor::for_command_line(&config_with_accounts(), env);
    let without = CapabilityExecutor::new();
    let refusal = async |executor: &CapabilityExecutor, account: &str| {
        let mut def = cap("account", "oauth:p");
        def.auth.account = Some(account.to_owned());
        let context = crate::capability::CapabilityExecutionContext::default();
        let answer = executor.prepare_account_context(&def, context).await;
        answer.err().map(|error| error.to_string())
    };

    assert_eq!(refusal(&with_config, "ours").await, None);
    let said = refusal(&with_config, "mine").await.expect("a refusal");
    assert!(said.contains("no account strategy is installed"), "{said}");
    for account in ["ours", "mine"] {
        let said = refusal(&without, account).await.expect("a refusal");
        assert!(said.contains("no account catalogue"), "{said}");
    }
}

/// A config that switches local programs off binds `cap test` and
/// `tool invoke` too: the call stops at the setting, before the pin is read.
#[tokio::test]
async fn a_call_from_the_command_line_runs_no_program_the_config_forbids() {
    let mut config = crate::config::Config::default();
    config.capabilities.process_execution = crate::config::ProcessExecution::Disabled;
    let env = Arc::new(LiveEnv::default());
    let executor = CapabilityExecutor::for_command_line(&config, env);
    let tool = crate::capability::parse_capability(
        "name: local\ndescription: Local program\nproviders:\n  primary:\n    service: cli\n    \
         config:\n      command: 'true'\n",
    )
    .unwrap();
    let context = crate::capability::CapabilityExecutionContext::default();
    let refusal = executor
        .execute_with_context(&tool, serde_json::json!({}), context)
        .await
        .expect_err("a refusal")
        .to_string();
    assert!(
        refusal.contains("capabilities.process_execution is disabled"),
        "{refusal}"
    );
}

// MIK-7856.OAUTH.1 and .4: an oauth capability is listed while a usable token
// exists (cached, or in the token file), and not for an expired token that
// cannot be refreshed, or one that cannot be read.

fn oauth_cap(endpoint: bool) -> crate::capability::CapabilityDefinition {
    let endpoint = if endpoint {
        "  token_endpoint: https://issuer.invalid/token\n"
    } else {
        ""
    };
    let yaml = format!(
        "name: oauthy\ndescription: Keyed\nproviders:\n  primary:\n    service: rest\n    \
         config:\n      base_url: https://api.invalid\n      path: /k\nauth:\n  required: true\n  \
         type: oauth\n  key: \"oauth:mik7856\"\n{endpoint}"
    );
    crate::capability::parse_capability(&yaml).unwrap()
}

fn token(expires_in: i64, refresh: bool) -> crate::oauth::TokenInfo {
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    let mut token: crate::oauth::TokenInfo =
        serde_json::from_value(serde_json::json!({"access_token": "t"})).unwrap();
    token.expires_at = Some(u64::try_from(now + expires_in).unwrap());
    token.refresh_token = refresh.then(|| "r".to_string());
    token
}

fn executor_with_storage() -> (
    tempfile::TempDir,
    Arc<crate::oauth::TokenStorage>,
    CapabilityExecutor,
) {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = Arc::new(crate::oauth::TokenStorage::new(dir.path().to_path_buf()).unwrap());
    let executor = CapabilityExecutor::with_token_storage(Arc::clone(&storage));
    (dir, storage, executor)
}

fn off(executor: &CapabilityExecutor, endpoint: bool) -> bool {
    executor
        .missing_credential(
            &oauth_cap(endpoint).auth,
            &mut std::collections::HashMap::new(),
        )
        .is_some()
}

#[test]
fn a_cached_token_and_a_token_file_each_turn_an_oauth_capability_on() {
    let (_dir, storage, executor) = executor_with_storage();
    assert!(off(&executor, false), "no login yet");
    storage
        .save("mik7856", "mik7856", &token(3600, false))
        .unwrap();
    assert!(!off(&executor, false), "a valid token file lists it");

    let (_dir, _storage, cached) = executor_with_storage();
    cached
        .oauth_tokens
        .read()
        .insert("mik7856".to_string(), token(3600, false));
    assert!(!off(&cached, false), "a valid cached token lists it");
}

/// A variable and a provider of one name keep their own answers in one
/// listing, whichever is asked first, and a login asked again copies nothing.
#[test]
fn a_variable_and_a_provider_of_one_name_answer_apart() {
    let (_dir, _storage, executor) = executor_with_storage();
    executor
        .oauth_tokens
        .read()
        .insert("mik7856".to_string(), token(3600, false));
    let (variable, provider) = (cap("var", "env:mik7856").auth, oauth_cap(false).auth);
    for order in [[&variable, &provider], [&provider, &variable]] {
        let mut listing = std::collections::HashMap::new();
        for auth in order {
            executor.missing_credential(auth, &mut listing);
        }
        let unset = executor.missing_credential(&variable, &mut listing);
        assert_eq!(unset.as_deref(), Some("mik7856"), "the variable is unset");
        let (login, measured) = crate::gateway::alloc_meter::measure(|| {
            executor.missing_credential(&provider, &mut listing)
        });
        assert_eq!(login, None, "the login is in place");
        assert_eq!(measured.calls, 0, "{measured:?}");
    }
}

#[test]
fn an_expired_token_that_cannot_be_refreshed_does_not_list_the_capability() {
    let (_dir, storage, executor) = executor_with_storage();
    storage
        .save("mik7856", "mik7856", &token(-3600, false))
        .unwrap();
    assert!(
        off(&executor, false),
        "an expired file token is not a login"
    );
    // A refresh token needs the capability's token endpoint to be usable.
    storage
        .save("mik7856", "mik7856", &token(-3600, true))
        .unwrap();
    assert!(off(&executor, false), "refresh token without an endpoint");
    assert!(!off(&executor, true), "refreshable: still listed");

    let (_dir, _storage, cached) = executor_with_storage();
    cached
        .oauth_tokens
        .read()
        .insert("mik7856".to_string(), token(-3600, false));
    assert!(
        off(&cached, false),
        "an expired cached token is not a login"
    );
}

#[test]
fn an_unreadable_token_file_does_not_list_the_capability() {
    let (_dir, storage, executor) = executor_with_storage();
    let path = storage.token_path("mik7856", "mik7856");
    crate::gateway::test_helpers::write_owner_only(&path, "{not json").unwrap();
    assert!(off(&executor, false));
}

#[test]
fn a_cached_expired_refreshable_token_is_no_login_and_endpoints_are_judged_apart() {
    let (_dir, _storage, cached) = executor_with_storage();
    cached
        .oauth_tokens
        .read()
        .insert("mik7856".to_string(), token(-3600, true));
    assert!(off(&cached, true), "the cache is never refreshed");

    let (_dir, storage, shared) = executor_with_storage();
    storage
        .save("mik7856", "mik7856", &token(-3600, true))
        .unwrap();
    let (no_endpoint, with_endpoint) = (oauth_cap(false), oauth_cap(true));
    let mut seen = std::collections::HashMap::new();
    for _ in 0..2 {
        assert!(
            shared
                .missing_credential(&no_endpoint.auth, &mut seen)
                .is_some()
        );
        assert!(
            shared
                .missing_credential(&with_endpoint.auth, &mut seen)
                .is_none()
        );
    }
}

/// Guard: `{env.NAME:-}` may be empty, so the call works without the variable.
#[test]
fn a_tool_with_a_variable_that_may_be_empty_stays_on() {
    let yaml = "name: plan\ndescription: Open\nproviders:\n  primary:\n    service: rest\n    \
                config:\n      base_url: https://api.invalid\n      path: /k\n      headers:\n        \
                X-Plan: \"{env.LISTED_MAY_BE_EMPTY:-}\"\n";
    let (_dir, executor) = executor_holding("");
    let line = executor.list_line(&crate::capability::parse_capability(yaml).unwrap());
    assert_eq!(line, "  plan - Open");
}

/// A variable that only the body names is needed only when a body is sent.
#[test]
fn a_body_that_is_never_sent_hides_no_tool() {
    let (_dir, executor) = executor_holding("");
    for (method, named, off) in [
        ("GET", "", ""),
        ("POST", "none", ""),
        ("POST", "", " off: needs LISTED_BODY_KEY"),
        ("DELETE", "", " off: needs LISTED_BODY_KEY"),
    ] {
        let tool = serde_json::json!({
            "name": "plan",
            "description": "Open",
            "providers": { "primary": { "service": "rest", "config": {
                "base_url": "https://api.invalid",
                "path": "/k",
                "method": method,
                "body_content_type": named,
                "body": { "key": "{env.LISTED_BODY_KEY}" },
            } } },
        });
        let tool = crate::capability::parse_capability(&tool.to_string()).unwrap();
        let line = executor.list_line(&tool);
        assert_eq!(line, format!("  plan - Open{off}"), "{method} {named:?}");
    }
}

/// Guard: a shipped tool needs its own key and nothing else. A template that
/// reads another secret must not take it out of the listing.
#[test]
fn every_shipped_tool_is_listed_with_only_its_own_key() {
    let mut folders = vec![std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("capabilities")];
    let (_dir, bare) = executor_holding("");
    let (mut read, mut wrong) = (0, Vec::new());
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(folder).expect("a folder") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                folders.push(path);
                continue;
            }
            if path.extension().is_none_or(|kind| kind != "yaml") {
                continue;
            }
            let yaml = std::fs::read_to_string(&path).expect("reads");
            let cap = match crate::capability::parse_capability(&yaml) {
                Ok(cap) => cap,
                Err(error) => {
                    wrong.push(format!("{}: {error}", path.display()));
                    continue;
                }
            };
            read += 1;
            let line = bare.list_line(&cap);
            let Some((_, needs)) = line.split_once(" off: needs ") else {
                continue;
            };
            // A saved login is no variable: this listing cannot supply it.
            let login = needs.ends_with(" login");
            let (_dir, holding) = executor_holding(&format!("{needs}=x\n"));
            if !cap.auth.required || (!login && holding.list_line(&cap).contains(" off: ")) {
                wrong.push(line);
            }
        }
    }
    assert!(read > 100, "premise: the shipped tools are found, {read}");
    assert!(wrong.is_empty(), "{wrong:#?}");
}
