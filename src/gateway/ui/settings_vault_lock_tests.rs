// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Each lib test row keeps its secrets in its own directory, so a UI write on
//! a files config must not queue behind the vault lock of the one home every
//! test in the process resolves. A real build keeps the per-user lock.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use axum::extract::{Path as Named, Query, State};
use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

use super::super::backends::secret_slot_tests::Panel;
use super::super::settings_unused::{StoreQuery, delete_unused_entry, list_unused};
use super::test_support::{BASE, Route, client, decode, secret};
use crate::gateway::routes;
use crate::gateway::test_helpers::write_owner_only;
use crate::gateway::ui::guard::Guard;

/// A name the files store could have made, which no row ever stored.
const NEVER_STORED: &str = "mcp-gateway.x.1.0123456789abcdef";

/// What the panel answers when the vault lock stays held past its wait.
const RETRY_LATER: &str =
    "the secret store could not take the values now; nothing was written; retry";

/// The vault lock of the home this process resolves, which every row shares.
fn home_lock() -> PathBuf {
    crate::home_dir::home_dir()
        .expect("a test build has a home")
        .join(".mcp-gateway-secrets.lock")
}

/// Takes `lock` as the vault itself does; held until the guard drops.
fn hold(lock: &Path) -> crate::fs_lock::ExclusiveFileLock {
    crate::config_persistence::lock::lock_file_blocking(
        lock,
        "a row holding a vault lock",
        Instant::now() + crate::test_wait::HANG_BOUND,
    )
    .unwrap_or_else(|_| panic!("could not take {}", lock.display()))
}

/// The panel add of three credential-named env values.
async fn add_three(panel: &Panel) -> (StatusCode, Value) {
    panel
        .add(
            json!({"name": "b", "url": "http://127.0.0.1:9/mcp", "env": {
                "API_KEY": "sk-own-lock-a-7d21",
                "X_AUTH_TOKEN": "sk-own-lock-b-8e32",
                "DB_PASSWORD": "sk-own-lock-c-9f43",
            }}),
        )
        .await
}

fn stored_fields(body: &Value) -> Vec<&str> {
    body["secrets_stored"]
        .as_array()
        .map(|stored| stored.iter().filter_map(|s| s["field"].as_str()).collect())
        .unwrap_or_default()
}

/// An entry name the files store could have made: slug, time, 16 hex digits.
const PLANTED: &str = "mcp-gateway.t1.1.0000000000000a17";

/// Leaves [`PLANTED`] beside `route`'s config as the files store leaves an
/// unused entry: a live line added to its index and the entry's own file.
/// Called after a save, so the store made its entries folder itself: on
/// Windows the store refuses a folder whose access list it did not set.
fn plant_unused(route: &Route) {
    let dir = route.dir.path();
    std::fs::create_dir_all(dir.join("secrets")).expect("entries dir");
    write_owner_only(dir.join("secrets").join(PLANTED), "planted").expect("entry file");
    let index = dir.join("secrets-index.jsonl");
    let kept = std::fs::read_to_string(&index).unwrap_or_default();
    let line = json!({"name": PLANTED, "store": "files", "created_at": 1});
    write_owner_only(&index, format!("{kept}{line}\n")).expect("index line");
}

async fn list(route: &Route) -> (StatusCode, Value) {
    let guard = Guard::for_route(routes::UI_SETTINGS_UNUSED, &Method::GET, Some(client(true)));
    decode(list_unused(State(Arc::clone(&route.state)), guard).await).await
}

async fn delete(route: &Route, name: &str, store: &str) -> (StatusCode, Value) {
    let guard = Guard::for_route(
        routes::UI_SETTINGS_UNUSED_ENTRY,
        &Method::DELETE,
        Some(client(true)),
    );
    let query = Ok(Query(StoreQuery {
        store: store.to_owned(),
    }));
    let answer = delete_unused_entry(
        State(Arc::clone(&route.state)),
        guard,
        Named(name.to_owned()),
        query,
    )
    .await;
    decode(answer).await
}

/// With the shared home's vault lock held by this row, the panel add, a
/// settings save, the unused list and a files delete each finish at once on a
/// files config. Holding the row's OWN lock still makes the add wait and
/// answer 503: the lock moved, it did not go away. Run it filtered: on a tree
/// where a site still takes the home lock, each call waits out its bound.
#[tokio::test]
async fn ui_writes_on_a_files_config_skip_the_shared_home_lock() {
    const ROW: &str = "ui_writes_on_a_files_config_skip_the_shared_home_lock";
    let panel = Panel::new().await;
    let route = Route::new(BASE).await;
    let shared = hold(&home_lock());

    let (status, body) = add_three(&panel).await;
    assert_eq!(status, StatusCode::CREATED, "{ROW} panel add: {body}");
    assert_eq!(
        stored_fields(&body),
        ["env.API_KEY", "env.DB_PASSWORD", "env.X_AUTH_TOKEN"],
        "{ROW} panel add: {body}"
    );

    let (status, body) = route.save(json!([secret("own-lock-settings-7a90")])).await;
    assert_eq!(status, StatusCode::OK, "{ROW} settings save: {body}");
    plant_unused(&route);

    let (status, body) = list(&route).await;
    assert_eq!(status, StatusCode::OK, "{ROW} list: {body}");
    let listed: Vec<(&str, &str)> = body["entries"]
        .as_array()
        .map(|entries| {
            entries
                .iter()
                .map(|e| {
                    (
                        e["name"].as_str().unwrap_or(""),
                        e["store"].as_str().unwrap_or(""),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(listed, [(PLANTED, "files")], "{ROW} list: {body}");
    assert_eq!(body["errors"], json!([]), "{ROW} list errors: {body}");

    let (status, body) = delete(&route, PLANTED, "files").await;
    let file = route.dir.path().join("secrets").join(PLANTED);
    if cfg!(unix) {
        assert_eq!(status, StatusCode::OK, "{ROW} delete: {body}");
        assert!(!file.exists(), "{ROW} the deleted entry's file is gone");
    } else {
        // Off Unix the files delete is refused before the vault is opened: nothing attempted.
        assert_eq!(status, StatusCode::CONFLICT, "{ROW} delete: {body}");
        assert!(file.is_file(), "{ROW} the refused entry's file stays");
    }
    drop(shared);

    let other = Panel::new().await;
    let own = hold(&other.dir.path().join("vault.lock"));
    let (status, body) = add_three(&other).await;
    drop(own);
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{ROW} own lock held: {body}"
    );
    assert_eq!(body["error"], RETRY_LATER, "{ROW} own lock held: {body}");
}

/// A keychain delete on a files config never takes the row's own lock. A test
/// build has no keychain client on any target (`os_secret_store()` is `None`),
/// so every target answers that there is none, before the vault. Which
/// lock a real keychain delete takes is pinned by the opener's own rows and by
/// the delete site's source row.
#[tokio::test]
async fn a_keychain_delete_on_a_files_config_takes_no_own_lock() {
    const ROW: &str = "a_keychain_delete_on_a_files_config_takes_no_own_lock";
    let route = Route::new(BASE).await;
    let (status, body) = delete(&route, NEVER_STORED, "keychain").await;
    let own = route.dir.path().join("vault.lock");
    assert!(
        !own.exists(),
        "{ROW} no lock in the row's directory: {body}"
    );
    assert_eq!(status, StatusCode::CONFLICT, "{ROW}: {body}");
    assert_eq!(body["error"], "no_keychain", "{ROW}: {body}");
}

/// Whether the reload lock or the config sidecar is held elsewhere: taking
/// both, in their order, is refused as busy within a short wait.
#[cfg(unix)]
async fn config_locks_held(ctx: &crate::config_reload::ReloadContext) -> bool {
    matches!(
        // limit-under-test (fires-only): a Busy answer within the wait proves the lock is held; a slow runner only delays the poll
        ctx.hold_config(std::time::Duration::from_millis(50)).await,
        Err(crate::config_reload::ConfigWriteError::Busy)
    )
}

/// A request dropped while its delete's worker is parked on the vault lock
/// leaves the reload lock and the config sidecar held until the worker ends,
/// then frees them. The worker parks because this row holds its own vault
/// lock. Off Unix the files delete is refused before the vault, so no worker
/// parks there.
#[cfg(unix)]
#[tokio::test]
async fn a_dropped_delete_keeps_the_config_locks_until_its_worker_ends() {
    const ROW: &str = "a_dropped_delete_keeps_the_config_locks_until_its_worker_ends";
    let route = Route::new(BASE).await;
    let (status, body) = route.save(json!([secret("dropped-delete-5b18")])).await;
    assert_eq!(status, StatusCode::OK, "{ROW} settings save: {body}");
    plant_unused(&route);
    let ctx = route
        .state
        .meta_mcp
        .reload_context()
        .expect("fixture: a reload context");
    let vault = hold(&route.dir.path().join("vault.lock"));
    let guard = Guard::for_route(
        routes::UI_SETTINGS_UNUSED_ENTRY,
        &Method::DELETE,
        Some(client(true)),
    );
    let query = Ok(Query(StoreQuery {
        store: "files".to_owned(),
    }));
    let request = tokio::spawn(delete_unused_entry(
        State(Arc::clone(&route.state)),
        guard,
        Named(PLANTED.to_owned()),
        query,
    ));
    let bound = Instant::now() + crate::test_wait::HANG_BOUND;
    while !config_locks_held(&ctx).await {
        assert!(
            Instant::now() < bound,
            "{ROW}: the delete never took the locks"
        );
        tokio::task::yield_now().await;
    }
    request.abort();
    assert!(request.await.is_err(), "{ROW}: the request was not dropped");
    assert!(
        config_locks_held(&ctx).await,
        "{ROW}: the dropped request released the locks while its worker ran"
    );
    // The sidecar alone, the lock another gateway process would wait on.
    assert!(
        matches!(
            crate::config_persistence::lock::lock_config_deferred(&ctx.config_path, Instant::now())
                .await,
            Err(crate::config_persistence::lock::NotLocked::Busy)
        ),
        "{ROW}: the config sidecar was released while its worker ran"
    );
    drop(vault);
    while config_locks_held(&ctx).await {
        assert!(
            Instant::now() < bound,
            "{ROW}: the locks outlived the worker"
        );
        tokio::task::yield_now().await;
    }
}

/// Every Rust file under src/gateway/ui as (file name, text), sorted; with
/// `tests` the test files (a name holding "test"), else the others.
fn ui_files(tests: bool) -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/gateway/ui");
    let mut paths = Vec::new();
    crate::test_source_files::rust_files(&root, &mut paths);
    paths.sort();
    paths
        .into_iter()
        .filter_map(|path| {
            let name = path
                .strip_prefix(&root)
                .ok()?
                .to_string_lossy()
                .replace('\\', "/");
            (name.contains("test") == tests).then_some((name, path))
        })
        .map(|(name, path)| {
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
            (name, text)
        })
        .collect()
}

/// The text between the braces of the first block after `head` in `code`.
fn block_after<'a>(code: &'a str, head: &str) -> Option<&'a str> {
    let open = code.find(head)?;
    let open = open + code[open..].find('{')?;
    let mut depth = 0_u32;
    for (at, c) in code[open..].char_indices() {
        if c == '{' {
            depth += 1;
        } else if c == '}' {
            depth -= 1;
            if depth == 0 {
                return code.get(open + 1..open + at);
            }
        }
    }
    None
}

/// Outside test builds the UI opens its vault in one place, with the per-user
/// lock: the opener's non-test body is that single call, no other production
/// line under src/gateway/ui opens a vault, the own-lock form exists only in a
/// test-only item, and the opener is called from exactly the three sites.
#[test]
fn ui_vaults_outside_tests_take_the_per_user_lock() {
    use crate::test_source_text::{production_text, sanitize};
    const ROW: &str = "ui_vaults_outside_tests_take_the_per_user_lock";
    let (mut per_user, mut own_any, mut own_built, mut calls) = (vec![], vec![], vec![], 0);
    let mut opener = None;
    for (name, text) in ui_files(false) {
        let code = sanitize(&text);
        let built = sanitize(&production_text(&text));
        for _ in built.matches("Vault::for_config_dir(") {
            per_user.push(name.clone());
        }
        for _ in code.matches("Vault::with_lock(") {
            own_any.push(name.clone());
        }
        for _ in built.matches("with_lock(") {
            own_built.push(name.clone());
        }
        calls += built.matches("ui_vault(").count() - built.matches("fn ui_vault(").count();
        if let Some(body) = block_after(&built, "fn ui_vault(") {
            opener = Some(body.split_whitespace().collect::<String>());
        }
    }
    assert_eq!(
        opener.as_deref(),
        Some("Vault::for_config_dir(config_dir)"),
        "{ROW}: the opener's non-test body"
    );
    assert_eq!(per_user, ["secret_slots.rs"], "{ROW}: per-user opens");
    assert!(
        own_built.is_empty(),
        "{ROW}: own locks outside tests {own_built:?}"
    );
    assert_eq!(own_any, ["secret_slots.rs"], "{ROW}: own-lock opens");
    assert_eq!(calls, 3, "{ROW}: call sites of the opener");
}

/// The delete locks for the store its request names: inside the locked
/// delete, the one opener call passes the request's store as its target. No
/// route row can see that argument once a test build has no keychain client.
#[test]
fn the_delete_site_locks_for_the_requests_store() {
    const ROW: &str = "the_delete_site_locks_for_the_requests_store";
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/gateway/ui/settings_unused.rs");
    let text = std::fs::read_to_string(path).expect("settings_unused.rs");
    let code = crate::test_source_text::sanitize(&text);
    let body = block_after(&code, "fn locked_delete(")
        .unwrap_or_else(|| panic!("{ROW}: no locked delete"));
    let calls: Vec<String> = body
        .match_indices("ui_vault(")
        .map(|(at, _)| {
            let rest = &body[at..];
            let mut depth = 0_i32;
            let end = rest
                .char_indices()
                .find_map(|(i, c)| {
                    depth += match c {
                        '(' => 1,
                        ')' => -1,
                        _ => 0,
                    };
                    (c == ')' && depth == 0).then_some(i + 1)
                })
                .unwrap_or(rest.len());
            rest[..end].split_whitespace().collect()
        })
        .collect();
    assert_eq!(
        calls,
        ["ui_vault(config_dir(&worker.config_path),configured,target_store)"],
        "{ROW}: the delete handler's opener call"
    );
}

/// The value of each string literal in `src`, comments skipped: plain strings
/// with `\n`, `\"`, `\\` and line-continuation escapes read; raw strings as
/// written.
fn string_values(src: &str) -> Vec<String> {
    let b = src.as_bytes();
    let (mut found, mut i) = (Vec::new(), 0);
    while i < b.len() {
        let rest = &b[i..];
        if rest.starts_with(b"//") {
            i += rest.iter().position(|&c| c == b'\n').unwrap_or(rest.len());
        } else if rest.starts_with(b"/*") {
            i += rest
                .windows(2)
                .position(|w| w == b"*/")
                .map_or(rest.len(), |p| p + 2);
        } else if rest.starts_with(b"'\"'") {
            i += 3;
        } else if b[i] == b'r' && matches!(rest.get(1), Some(b'"' | b'#')) {
            let hashes = rest[1..].iter().take_while(|&&c| c == b'#').count();
            if rest.get(1 + hashes) != Some(&b'"') {
                i += 1;
                continue;
            }
            let close = format!("\"{}", "#".repeat(hashes));
            let start = i + 2 + hashes;
            let end = src[start..].find(&close).map_or(src.len(), |p| start + p);
            found.push(src[start..end].to_owned());
            i = end + close.len();
        } else if b[i] == b'"' {
            let base = i + 1;
            let mut value = String::new();
            let mut chars = src[base..].char_indices();
            i = src.len();
            while let Some((at, c)) = chars.next() {
                match c {
                    '"' => {
                        i = base + at + 1;
                        break;
                    }
                    '\\' => match chars.next().map(|(_, e)| e) {
                        Some('n') => value.push('\n'),
                        Some('\n') => {
                            while chars.clone().next().is_some_and(|(_, w)| w.is_whitespace()) {
                                chars.next();
                            }
                        }
                        Some(other) => value.push(other),
                        None => {}
                    },
                    _ => value.push(c),
                }
            }
            found.push(value);
        } else {
            i += 1;
        }
    }
    found
}

/// Whether `config` puts its secrets on the files store: a top-level
/// `secrets:` line whose next line sets `store: files`.
fn on_files_store(config: &str) -> bool {
    let lines: Vec<&str> = config.lines().collect();
    lines
        .windows(2)
        .any(|pair| pair[0].trim_end() == "secrets:" && pair[1].trim() == "store: files")
}

/// Every config text a UI test fixture writes (a string literal with a line
/// starting `backends:`) is on the files store, so its secrets and its vault
/// lock stay in the row's directory. This file is skipped: its own patterns
/// are literals. Fails on an empty scan, and prints the count it judged.
#[test]
fn every_ui_fixture_config_is_on_the_files_store() {
    const ROW: &str = "every_ui_fixture_config_is_on_the_files_store";
    const OWN: &str = "settings_vault_lock_tests.rs";
    // (file, why): fixture configs that may stay off the files store.
    const LISTED: &[(&str, &str)] = &[
        (
            "config_history_restore_tests.rs",
            "no row here calls a route that opens a vault",
        ),
        (
            "keys_create_refusal_tests.rs",
            "no row here calls a route that opens a vault",
        ),
        (
            "keys_file_tests.rs",
            "no row here calls a route that opens a vault",
        ),
        (
            "keys_first_key_tests.rs",
            "no row here calls a route that opens a vault",
        ),
    ];
    let (mut judged, mut off) = (0, Vec::new());
    for (name, text) in ui_files(true) {
        if name == OWN {
            continue;
        }
        for value in string_values(&text) {
            if !value.lines().any(|line| line.starts_with("backends:")) {
                continue;
            }
            judged += 1;
            if !on_files_store(&value) && !LISTED.iter().any(|(file, _)| *file == name) {
                off.push(format!("{name}: {}", value.lines().next().unwrap_or("")));
            }
        }
    }
    println!("{ROW}: judged {judged} fixture configs");
    assert!(judged > 0, "{ROW}: the scan judged no fixture config");
    assert!(off.is_empty(), "{ROW}: off the files store: {off:#?}");
}
