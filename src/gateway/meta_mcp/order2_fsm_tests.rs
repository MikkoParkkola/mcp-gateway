// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Remaining ORDER.2 FSM refusal, contaminated-state and compatibility cases.

use super::*;

const REFUSAL: &str = "Protocol error: The workflow state is per-session, and this connection has no session. MCP 2026-07-28 removed protocol-level sessions; capability visibility is decided by the authorization presented on each request.";

pub(super) fn assert_refusal(meta: &MetaMcp, response: &JsonRpcResponse) {
    let error = response
        .error
        .as_ref()
        .expect("state change must be refused");
    assert_eq!(error.code, -32600);
    assert_eq!(error.message, REFUSAL);
    assert!(
        response.result.is_none(),
        "refusal must not contain a result"
    );
    assert_eq!(meta.session_state.len(), 0, "refusal must not create state");
}

async fn assert_membership(meta: &MetaMcp, session: Option<&str>, expected: &[&str]) {
    // The FSM decides membership, never the caller, so these read as the
    // anonymous caller: an identity would add a second variable to a test that
    // is about workflow state.
    let caller = super::anonymous_caller();
    for (label, value) in [
        (
            "list",
            meta.list_tools(&json!({}), session, &caller).await.unwrap(),
        ),
        (
            "single-server list",
            meta.list_tools(&json!({"server": "staged"}), session, &caller)
                .await
                .unwrap(),
        ),
        (
            "search tools",
            meta.search_tools(&json!({"query": "staged"}), session, &caller)
                .await
                .unwrap(),
        ),
        (
            "code-mode search",
            meta.code_mode_search_anon(&json!({"query": "staged"}), session)
                .await
                .unwrap(),
        ),
    ] {
        assert_eq!(discovery_names(&value), expected, "{label}, {session:?}");
    }
}

/// MIK-7272.ORDER2.FSM.3: neither missing representation may mutate the store.
#[tokio::test]
async fn missing_and_empty_keys_are_explicitly_refused() {
    for session in [None, Some("")] {
        let meta = meta_with_state_staged_capabilities().await;
        let response = Box::pin(meta.handle_tools_call(
            RequestId::Number(31),
            "gateway_set_state",
            json!({"state": TARGET_STATE}),
            session,
            allow_all_ctx(),
        ))
        .await;
        assert_refusal(&meta, &response);
        assert_membership(&meta, session, STAGED_DEFAULT_TOOLS).await;
    }
}

/// MIK-7272.ORDER2.FSM.4: a write guard alone cannot fix old contaminated state.
#[tokio::test]
async fn old_empty_key_state_cannot_influence_any_discovery_reader() {
    let meta = meta_with_state_staged_capabilities().await;
    // Only this fixture bypasses the writer: the old forbidden entry must exist
    // independently of the repaired writer so omission of the read guard fails.
    meta.session_state.set_state("", TARGET_STATE);
    assert_eq!(meta.session_state.get_state(""), TARGET_STATE);
    assert_eq!(meta.session_state.len(), 1);

    for session in [None, Some("")] {
        assert_membership(&meta, session, STAGED_DEFAULT_TOOLS).await;
    }
    assert_eq!(meta.session_state.get_state(""), TARGET_STATE);
}

/// MIK-7272.ORDER2.FSM.5: retain real mutations for legacy and stdio state owners.
#[tokio::test]
async fn nonempty_legacy_and_stdio_keys_retain_isolated_state_changes() {
    for owner in ["legacy-session", "stdio-session"] {
        let meta = meta_with_state_staged_capabilities().await;
        assert_membership(&meta, Some(owner), STAGED_DEFAULT_TOOLS).await;
        let response = Box::pin(meta.handle_tools_call(
            RequestId::Number(51),
            "gateway_set_state",
            json!({"state": TARGET_STATE}),
            Some(owner),
            allow_all_ctx(),
        ))
        .await;
        assert!(response.error.is_none(), "{owner}: {:?}", response.error);
        assert!(response.result.is_some());
        assert_eq!(meta.session_state.get_state(owner), TARGET_STATE);
        assert_eq!(meta.session_state.len(), 1);
        assert_membership(&meta, Some(owner), STAGED_OTHER_STATE_TOOLS).await;
        assert_membership(&meta, Some("other-owner"), STAGED_DEFAULT_TOOLS).await;
        assert_membership(&meta, Some(""), STAGED_DEFAULT_TOOLS).await;
    }
}

/// F9-T7c: the FSM transition log names the session by fingerprint only.
#[tokio::test]
async fn a_state_transition_logs_the_session_by_fingerprint() {
    use crate::gateway::session_id::log_capture::{assert_fingerprinted, capture_debug};
    let meta = meta_with_state_staged_capabilities().await;
    let id = "gw-f5a70000-stateful-session";
    let (captured, guard) = capture_debug();
    let response = Box::pin(meta.handle_tools_call(
        RequestId::Number(41),
        "gateway_set_state",
        json!({"state": TARGET_STATE}),
        Some(id),
        allow_all_ctx(),
    ))
    .await;
    drop(guard);
    assert!(response.error.is_none(), "{response:?}");
    assert_fingerprinted(&captured.text(), "Session FSM state transition", id);
}

/// DUPNAME: two files that define one capability name. Every reader
/// shows only the definition a call invokes (the name index's), judged on its
/// own login, and the load warns once per shadowed name.
mod duplicate_names {
    use super::*;
    use crate::capability::{CapabilityBackend, CapabilityExecutor};
    use crate::config::{EnvOverlay, LiveEnv, ResolvedEnvFiles};

    const NAME: &str = "dup_cap";
    const SHADOW_WARNING: &str = "capability name is defined in more than one file";

    /// One capability file per directory, so the winner depends only on the
    /// order the directories were registered in, never on a directory walk.
    struct Catalogue {
        meta: MetaMcp,
        cap: Arc<CapabilityBackend>,
        dirs: Vec<tempfile::TempDir>,
        _keys: tempfile::TempDir,
    }

    fn key_of(tag: &str) -> String {
        format!("DUPNAME_KEY_{}", tag.to_uppercase())
    }

    fn description_of(tag: &str) -> String {
        format!("duplicate from {tag}")
    }

    fn file_in(dir: &tempfile::TempDir) -> String {
        dir.path().join("dup.yaml").display().to_string()
    }

    /// Registers one directory per tag, in `tags` order, and loads each; then
    /// runs a real reload, the path that keeps both definitions today.
    async fn catalogue(tags: &[&str], keys_present: &[&str]) -> Catalogue {
        let keys = tempfile::tempdir().unwrap();
        let env_file = keys.path().join("keys.env");
        let vars: String = keys_present
            .iter()
            .map(|tag| key_of(tag) + "=x\n")
            .collect();
        crate::gateway::test_helpers::write_owner_only(&env_file, vars).unwrap();
        let env = Arc::new(LiveEnv::new(
            Arc::new(EnvOverlay::from_paths(&[env_file])),
            ResolvedEnvFiles::default(),
        ));
        let cap = Arc::new(CapabilityBackend::new(
            "dup",
            Arc::new(CapabilityExecutor::new().with_env(env)),
        ));
        let mut dirs = Vec::new();
        for tag in tags {
            let dir = tempfile::tempdir().unwrap();
            crate::gateway::test_helpers::write_owner_only(
                dir.path().join("dup.yaml"),
                format!(
                    "name: {NAME}\ndescription: {}\nproviders:\n  primary:\n    service: rest\n    \
                     config:\n      base_url: https://example.invalid\n      path: /{tag}\nauth:\n  \
                     required: true\n  type: bearer\n  key: \"env:{}\"\nmetadata:\n  category: area-{tag}\n",
                    description_of(tag),
                    key_of(tag)
                ),
            )
            .unwrap();
            cap.load_from_directory(dir.path().to_str().unwrap())
                .await
                .unwrap();
            dirs.push(dir);
        }
        cap.reload().await.unwrap();
        let meta = MetaMcp::new(Arc::new(BackendRegistry::new()));
        meta.set_capabilities(Arc::clone(&cap));
        Catalogue {
            meta,
            cap,
            dirs,
            _keys: keys,
        }
    }

    /// The registration orders each row runs in; the last tag is the winner.
    const ORDERS: [[&str; 2]; 2] = [["alpha", "bravo"], ["bravo", "alpha"]];

    /// The premise, asserted before any reader: dispatch resolves the name to
    /// the last registered directory's file. A fix may not move it.
    fn assert_winner(cat: &Catalogue, winner: &str) {
        let served = cat.cap.get(NAME).expect("the name resolves");
        assert_eq!(
            served.description,
            description_of(winner),
            "dispatch winner"
        );
    }

    /// Each of the four discovery readers, by label, with what it returned.
    async fn readers(meta: &MetaMcp) -> Vec<(&'static str, Value)> {
        let caller = super::super::anonymous_caller();
        vec![
            (
                "list",
                meta.list_tools(&json!({}), None, &caller).await.unwrap(),
            ),
            (
                "single-server list",
                meta.list_tools(&json!({"server": "dup"}), None, &caller)
                    .await
                    .unwrap(),
            ),
            (
                "search tools",
                meta.search_tools(&json!({"query": NAME}), None, &caller)
                    .await
                    .unwrap(),
            ),
            (
                "code-mode search",
                meta.code_mode_search_anon(&json!({"query": NAME}), None)
                    .await
                    .unwrap(),
            ),
        ]
    }

    fn entries(value: &Value) -> Vec<Value> {
        value
            .get("tools")
            .or_else(|| value.get("matches"))
            .and_then(Value::as_array)
            .unwrap_or_else(|| panic!("no tools/matches array: {value}"))
            .clone()
    }

    /// DUPNAME.1 and .2: every reader lists the name once, with the winner's
    /// description, exactly when the winner's own key is present.
    #[tokio::test]
    async fn every_reader_lists_only_the_winner_on_its_own_login() {
        for [loser, winner] in ORDERS {
            for (case, keys, listed) in [
                ("winner key", vec![winner], true),
                ("loser key", vec![loser], false),
                ("both keys", vec![winner, loser], true),
            ] {
                let cat = catalogue(&[loser, winner], &keys).await;
                assert_winner(&cat, winner);
                let expected: &[&str] = if listed { &[NAME] } else { &[] };
                for (label, value) in readers(&cat.meta).await {
                    let context = format!("{label}, {case}, winner {winner}");
                    assert_eq!(discovery_names(&value), expected, "{context}");
                    for entry in entries(&value) {
                        let text = entry["description"].as_str().unwrap_or_default();
                        assert!(text.contains(&description_of(winner)), "{context}: {entry}");
                    }
                }
            }
        }
    }

    /// DUPNAME.3: the listing and the `tools/list_changed` names hold the name
    /// exactly once when the winner's key is present, and not at all when
    /// only the shadowed definition's is.
    #[tokio::test]
    async fn the_listing_and_its_announcement_count_the_winner_once() {
        for [loser, winner] in ORDERS {
            for (keys, count) in [
                (vec![winner], 1),
                (vec![loser], 0),
                (vec![winner, loser], 1),
            ] {
                let cat = catalogue(&[loser, winner], &keys).await;
                assert_winner(&cat, winner);
                let tools = cat.cap.get_tools();
                let named = tools.iter().filter(|t| t.name == NAME).count();
                assert_eq!(named, count, "get_tools, keys {keys:?}");
                for tool in &tools {
                    assert_eq!(
                        tool.description.as_deref(),
                        Some(description_of(winner).as_str()),
                        "get_tools description, keys {keys:?}"
                    );
                }
                let announced = cat.cap.listed_names();
                let named = announced.iter().filter(|n| *n == NAME).count();
                assert_eq!(named, count, "listed_names, keys {keys:?}");
                let guided = cat
                    .cap
                    .routing_fields(&mut std::collections::HashMap::new())
                    .into_iter()
                    .filter(|(name, _, _)| name == NAME)
                    .count();
                assert_eq!(guided, count, "initialize guide, keys {keys:?}");
            }
        }
    }

    /// The other readers that show capabilities: the initialize guide's
    /// routing fields, the name list, and status (names and count).
    #[tokio::test]
    async fn the_guide_name_list_and_status_show_the_name_once() {
        for [loser, winner] in ORDERS {
            let cat = catalogue(&[loser, winner], &[winner, loser]).await;
            assert_winner(&cat, winner);
            let routed: Vec<(String, String)> = cat
                .cap
                .routing_fields(&mut std::collections::HashMap::new())
                .into_iter()
                .map(|(name, category, _)| (name, category))
                .collect();
            let expected = (NAME.to_owned(), format!("area-{winner}"));
            assert_eq!(
                routed,
                [expected],
                "routing_fields carry the winner's category"
            );
            assert_eq!(cat.cap.list(), [NAME], "list");
            let listed: Vec<String> = cat
                .cap
                .list_capabilities()
                .into_iter()
                .map(|c| c.description)
                .collect();
            assert_eq!(
                listed,
                [description_of(winner)],
                "list_capabilities (webhook routes)"
            );
            let status = cat.cap.status();
            assert_eq!(status.capabilities, [NAME], "status names");
            assert_eq!(status.capabilities_count, 1, "status count");
            assert_eq!(cat.cap.len(), 1, "public count");
            let (snapshot, _) = cat.cap.catalogue_snapshot();
            let described: Vec<&str> = snapshot.iter().map(|c| c.description.as_str()).collect();
            assert_eq!(
                described,
                [description_of(winner)],
                "webhook/events snapshot"
            );
        }
    }

    /// DUPNAME.4 on reload: three files of one name warn ONCE, naming the
    /// served file and both shadowed ones; a second duplicated name gets its
    /// own line, so one line for the whole catalogue fails.
    #[tokio::test]
    async fn a_reload_warns_once_per_shadowed_name() {
        let cat = catalogue(&["alpha", "bravo", "charlie"], &[]).await;
        assert_winner(&cat, "charlie");
        let second = |dir: &tempfile::TempDir| dir.path().join("two.yaml").display().to_string();
        for dir in &cat.dirs[..2] {
            crate::gateway::test_helpers::write_owner_only(
                second(dir),
                "name: dup_two\ndescription: second name\nproviders:\n  primary:\n    \
                 service: rest\n    config:\n      base_url: https://example.invalid\n      \
                 path: /two\n",
            )
            .unwrap();
        }
        let (captured, guard) = crate::gateway::session_id::log_capture::capture_debug();
        cat.cap.reload().await.unwrap();
        drop(guard);
        let text = captured.text();
        let lines: Vec<&str> = text
            .lines()
            .filter(|l| l.contains(SHADOW_WARNING))
            .collect();
        assert_eq!(lines.len(), 2, "one warning per name:\n{text}");
        for line in &lines {
            assert!(line.contains(" WARN "), "logged at WARN: {line}");
        }
        let [alpha, bravo, charlie] = [&cat.dirs[0], &cat.dirs[1], &cat.dirs[2]].map(file_in);
        let first = lines
            .iter()
            .find(|l| l.contains(NAME))
            .expect("a dup_cap line");
        assert!(first.contains(&format!("served={charlie}")), "{first}");
        assert!(first.contains(&alpha) && first.contains(&bravo), "{first}");
        let other = lines
            .iter()
            .find(|l| l.contains("dup_two"))
            .expect("a dup_two line");
        assert!(
            other.contains(&format!("served={}", second(&cat.dirs[1]))),
            "{other}"
        );
        assert!(other.contains(&second(&cat.dirs[0])), "{other}");
    }

    /// A partial reload warns about the files it admitted, and only those: an
    /// unreadable directory's file stays in the file map, but this load did
    /// not admit it, so the one warning names the two readable files alone.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_partial_reload_names_no_file_it_did_not_admit() {
        use std::os::unix::fs::PermissionsExt as _;
        let cat = catalogue(&["alpha", "bravo", "charlie"], &[]).await;
        let unread = cat.dirs[0].path();
        std::fs::set_permissions(unread, std::fs::Permissions::from_mode(0o000)).unwrap();
        // The premise: a process that can still read it (root) proves nothing.
        assert!(
            std::fs::read_dir(unread).is_err(),
            "the directory is unreadable"
        );
        let (captured, guard) = crate::gateway::session_id::log_capture::capture_debug();
        let reloaded = cat.cap.reload().await;
        drop(guard);
        std::fs::set_permissions(unread, std::fs::Permissions::from_mode(0o755)).unwrap();
        reloaded.unwrap();
        let text = captured.text();
        let warned: Vec<&str> = text
            .lines()
            .filter(|l| l.contains(SHADOW_WARNING))
            .collect();
        assert_eq!(warned.len(), 1, "the admitted pair warns once:\n{text}");
        let line = warned[0];
        let [alpha, bravo, charlie] = [&cat.dirs[0], &cat.dirs[1], &cat.dirs[2]].map(file_in);
        assert!(line.contains(" WARN "), "logged at WARN: {line}");
        assert!(line.contains(&format!("served={charlie}")), "{line}");
        assert!(line.contains(&bravo), "{line}");
        assert!(
            !line.contains(&alpha),
            "the unread file is not this load's: {line}"
        );
    }

    /// When the served file's own directory cannot be read, the reload serves
    /// the next registered file, and its one warning names that file as served.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_partial_reload_that_loses_the_served_file_names_the_new_one() {
        use std::os::unix::fs::PermissionsExt as _;
        let cat = catalogue(&["alpha", "bravo", "charlie"], &[]).await;
        let hidden = cat.dirs[2].path();
        assert_winner(&cat, "charlie");
        std::fs::set_permissions(hidden, std::fs::Permissions::from_mode(0o000)).unwrap();
        assert!(
            std::fs::read_dir(hidden).is_err(),
            "premise: charlie's folder is unreadable"
        );
        let (captured, guard) = crate::gateway::session_id::log_capture::capture_debug();
        let outcome = cat.cap.reload().await;
        drop(guard);
        std::fs::set_permissions(hidden, std::fs::Permissions::from_mode(0o755)).unwrap();
        outcome.unwrap();
        assert_winner(&cat, "bravo");
        let text = captured.text();
        let mut warned = text.lines().filter(|l| l.contains(SHADOW_WARNING));
        let line = warned
            .next()
            .unwrap_or_else(|| panic!("no warning:\n{text}"));
        assert!(warned.next().is_none(), "one warning:\n{text}");
        let [alpha, bravo, charlie] = [&cat.dirs[0], &cat.dirs[1], &cat.dirs[2]].map(file_in);
        assert!(line.contains(&format!("served={bravo}")), "{line}");
        assert!(line.contains(&alpha), "{line}");
        assert!(!line.contains(&charlie), "charlie was not read: {line}");
    }

    /// Nested registered directories reach one file twice, by one path: that
    /// is one file, not a duplicate, so the reload names no shadowed file.
    #[tokio::test]
    async fn one_file_reached_through_nested_directories_is_not_shadowed() {
        let outer = tempfile::tempdir().unwrap();
        let inner = outer.path().join("inner");
        std::fs::create_dir(&inner).unwrap();
        crate::gateway::test_helpers::write_owner_only(
            inner.join("once.yaml"),
            "name: once\ndescription: one file\nproviders:\n  primary:\n    service: rest\n    \
             config:\n      base_url: https://example.invalid\n      path: /once\n",
        )
        .unwrap();
        let cap = CapabilityBackend::new("dup", Arc::new(CapabilityExecutor::new()));
        for dir in [outer.path(), inner.as_path()] {
            cap.load_from_directory(dir.to_str().unwrap())
                .await
                .unwrap();
        }
        // Edited after the load, so only a reload that reads the file again
        // serves the new description.
        crate::gateway::test_helpers::write_owner_only(
            inner.join("once.yaml"),
            "name: once\ndescription: one file, edited\nproviders:\n  primary:\n    service: rest\n    \
             config:\n      base_url: https://example.invalid\n      path: /once\n",
        )
        .unwrap();
        let (captured, guard) = crate::gateway::session_id::log_capture::capture_debug();
        cap.reload().await.unwrap();
        drop(guard);
        let text = captured.text();
        assert_eq!(
            cap.get("once")
                .expect("the one file is still served")
                .description,
            "one file, edited",
            "the reload read the file again"
        );
        assert!(
            !text.contains(SHADOW_WARNING),
            "one file, no warning:\n{text}"
        );
    }

    /// A registration of the same name between the reload's swap and its
    /// publish does not change what the reload warns: the served file is the
    /// one the reload installed, read under its swap lock.
    #[test]
    fn a_registration_after_the_swap_leaves_the_warning_alone() {
        use crate::capability::op_gate::{self, Gate, Step};
        let runtime = || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a runtime")
        };
        let cat = runtime().block_on(catalogue(&["alpha", "bravo"], &[]));
        let (gate, arrived, release) = Gate::open(Step::BeforePublish);
        let held = Arc::clone(&cat.cap);
        let reload = std::thread::spawn(move || {
            // The reload polls on this thread, so this is the gate it reaches.
            op_gate::arm(vec![gate]);
            let (captured, guard) = crate::gateway::session_id::log_capture::capture_debug();
            runtime().block_on(held.reload()).expect("the reload");
            drop(guard);
            captured.text()
        });
        arrived
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the reload reached the gap before its publish");
        let newcomer = crate::capability::parse_capability(&format!(
            "name: {NAME}\ndescription: registered meanwhile\nproviders:\n  primary:\n    \
             service: rest\n    config:\n      base_url: https://example.invalid\n      path: /new\n"
        ))
        .expect("the definition parses");
        cat.cap.register_capability(newcomer).expect("registered");
        let served = cat.cap.get(NAME).expect("the name resolves");
        assert_eq!(
            served.description, "registered meanwhile",
            "premise: the newcomer is served"
        );
        release.send(()).expect("the reload waits");
        let text = reload.join().expect("the reload thread");
        let mut warned = text.lines().filter(|l| l.contains(SHADOW_WARNING));
        let line = warned
            .next()
            .unwrap_or_else(|| panic!("no warning:\n{text}"));
        assert!(warned.next().is_none(), "one warning:\n{text}");
        let [alpha, bravo] = [&cat.dirs[0], &cat.dirs[1]].map(file_in);
        assert!(line.contains(&format!("served={bravo}")), "{line}");
        assert!(line.contains(&alpha), "{line}");
    }
}
