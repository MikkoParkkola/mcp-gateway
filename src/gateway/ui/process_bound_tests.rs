// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! PLAN SEAT PENDING: committed locally only; not pushed or queued until the
//! test plan's last reviews are seated.
//!
//! The control-plane read with a process scan that never answers: it still
//! answers at the scan timeout, with the client finds and no process finds
//! (P1), and it starts both halves together (P1b).

use tokio::sync::Notify;
use tokio::time::{Duration, advance};

use super::*;
use crate::discovery::listing::ProcessSource;
use crate::test_stall_bound::{clock_runtime, within_thirty_real_seconds};

/// A process scan that starts and never answers.
struct Silent {
    started: Notify,
}

impl ProcessSource for Silent {
    fn scan(&self) -> BoxFuture<'_, crate::Result<Vec<DiscoveredServer>>> {
        Box::pin(async move {
            self.started.notify_one();
            std::future::pending::<crate::Result<Vec<DiscoveredServer>>>().await
        })
    }
}

/// The radar's asset names with one `ownership`, from one control-plane body.
/// Filtered by ownership, so finds from the runner's own environment
/// (`MCP_SERVER_*_URL`) cannot change the answer. A body with no asset array
/// fails here, so a missing list is never read as "no process find".
fn names_owned_by(body: &Value, ownership: &str) -> Vec<String> {
    body["shadow_radar"]["control_plane_assets"]
        .as_array()
        .unwrap_or_else(|| panic!("no control_plane_assets array: {body}"))
        .iter()
        .filter(|asset| asset["ownership"] == ownership)
        .map(|asset| {
            asset["display_name"]
                .as_str()
                .unwrap_or_else(|| panic!("a {ownership} asset with no display_name: {asset}"))
                .to_string()
        })
        .collect()
}

/// The state with a client source over `c-alpha` and a silent process scan.
async fn silent_state() -> (
    Arc<AppState>,
    Arc<Scripted>,
    Arc<Silent>,
    crate::gateway::router::tests::FixtureDir,
    tempfile::TempDir,
) {
    let (state, fixture) = state().await;
    let files = tempfile::tempdir().expect("tempdir");
    let client = Scripted::new(files.path(), &["c-alpha"]);
    let silent = Arc::new(Silent {
        started: Notify::new(),
    });
    let cache = DiscoveryCache::new(Arc::clone(&client) as Arc<dyn ScanSource>)
        .with_processes(Arc::clone(&silent) as Arc<dyn ProcessSource>);
    state.meta_mcp.set_discovery_cache(Arc::new(cache));
    (state, client, silent, fixture, files)
}

/// P1: the read answers at the scan timeout and not before, with the client
/// find and no process find.
#[test]
fn a_silent_process_scan_holds_the_read_for_the_timeout_and_no_longer() {
    within_thirty_real_seconds(|| clock_runtime().block_on(silent_scan_bounds_the_read()));
}

async fn silent_scan_bounds_the_read() {
    tokio::time::pause();
    let (state, _client, silent, _fixture, _files) = silent_state().await;
    let read = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { admin_get(&state, "/ui/api/control-plane").await })
    };
    // limit-under-test (paused-clock): a missing process scan fails at once
    tokio::time::timeout(Duration::from_millis(1), silent.started.notified())
        .await
        .expect("the read started the process scan");
    advance(Duration::from_millis(9_999)).await;
    tokio::task::yield_now().await;
    assert!(
        !read.is_finished(),
        "before the timeout the read still waits"
    );
    // limit-under-test (paused-clock): a manual step past the scan timeout
    advance(Duration::from_millis(2)).await;
    // limit-under-test (paused-clock): the answer is already due on the paused clock
    let (status, body) = tokio::time::timeout(Duration::from_millis(1), read)
        .await
        .expect("answered by 10_001 ms")
        .expect("the read task");
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        names_owned_by(&body, "client_config"),
        ["c-alpha"],
        "{body}"
    );
    assert!(
        names_owned_by(&body, "local_process").is_empty(),
        "no process find: {body}"
    );
}

/// P1b: the process half starts while the client half is still scanning, so
/// the two are awaited together and not one after the other.
#[test]
fn the_two_halves_start_together() {
    within_thirty_real_seconds(|| clock_runtime().block_on(both_halves_start()));
}

async fn both_halves_start() {
    tokio::time::pause();
    let (state, client, silent, _fixture, _files) = silent_state().await;
    client.hang(true);
    let read = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { admin_get(&state, "/ui/api/control-plane").await })
    };
    // limit-under-test (paused-clock): no time passes before both halves start
    tokio::time::timeout(Duration::from_millis(1), silent.started.notified())
        .await
        .expect("the process half started while the client scan hung");
    assert_eq!(client.scans(), 1, "and the client scan had started too");
    read.abort();
    let _ = read.await;
}

/// P6: the cache the gateway's own start-up builds carries the real process
/// scan, so dropping it there fails here and not silently in production.
#[tokio::test]
async fn the_started_gateway_cache_carries_a_process_source() {
    let (state, _fixture) = state().await;
    let files = tempfile::tempdir().expect("tempdir");
    let (stop, shutdown) = tokio::sync::broadcast::channel(1);
    let _decisions = crate::gateway::ui::decisions::start_with_source(
        &state.meta_mcp,
        None,
        shutdown,
        Scripted::new(files.path(), &[]),
    );
    let cache = state
        .meta_mcp
        .discovery_cache()
        .expect("start-up attaches the cache");
    assert!(
        cache.has_process_source(),
        "start-up attaches the process scan"
    );
    let _ = stop.send(());
}
