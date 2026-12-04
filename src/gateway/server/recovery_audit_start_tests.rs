// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Every reload context a serving gateway builds writes
//! its recovery intent to the audit log before a pending journal is applied.
//! A row parks the recovery at the journal's pre-restore pause and reads the
//! disk there.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use crate::config_persistence::commit::FileRevision;
use crate::config_persistence::journal::{self, fault};
use crate::gateway::Gateway;
use crate::test_wait::HANG_BOUND;

struct Case {
    dir: Arc<tempfile::TempDir>,
    config: PathBuf,
    first: String,
}

fn case() -> Case {
    let dir = crate::test_dir_keep::kept_tempdir();
    let at = |name: &str| format!("{:?}", dir.path().join(name).display().to_string());
    let digest = format!("{:?}", crate::config::api_key_digest_spec(b"row-key"));
    let first = [
        "server: {host: 127.0.0.1, port: 0}".to_owned(),
        format!("auth: {{enabled: true, api_keys: [{{name: row, key_sha256: {digest}}}]}}"),
        format!(
            "security: {{transparency_log: {{enabled: true, path: {}}}}}",
            at("audit.jsonl")
        ),
        format!("tasks: {{store_dir: {}}}", at("tasks")),
        String::new(),
    ]
    .join("\n");
    let config = dir.path().join("gateway.yaml");
    crate::gateway::test_helpers::write_owner_only(&config, &first).expect("config written");
    Case { dir, config, first }
}

impl Case {
    async fn gateway(&self) -> Gateway {
        let _folder = super::test_seams::data_dir_for_constructions(self.dir.path().to_path_buf());
        let config = crate::config::Config::load(Some(&self.config)).expect("loads");
        Gateway::new_with_path(config, Some(self.config.clone()))
            .await
            .expect("builds")
            .with_data_dir(self.dir.path().to_path_buf())
    }

    /// A `staged` journal over `original`, made under the config lock; with
    /// `renamed`, those bytes also replace the config.
    async fn pend(&self, original: &str, renamed: Option<&str>) {
        let lock =
            crate::config_persistence::lock::lock_config(&self.config, Instant::now() + HANG_BOUND)
                .await
                .expect("lock");
        journal::stage_original(&self.config, original.as_bytes()).expect("staged");
        let revision = FileRevision::of(original.as_bytes()).as_str().to_owned();
        journal::begin(&self.config, revision).expect("journal");
        if let Some(bytes) = renamed {
            crate::gateway::test_helpers::write_owner_only(&self.config, bytes).expect("renamed");
        }
        drop(lock);
    }

    /// How many recovery intents name `bytes` as the file they found.
    fn intents_over(&self, bytes: &str) -> usize {
        let base = FileRevision::of(bytes.as_bytes());
        let log = std::fs::read_to_string(self.dir.path().join("audit.jsonl")).unwrap_or_default();
        log.lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .filter(|row| {
                row["event"] == "config_recovery_intent" && row["base_revision"] == base.as_str()
            })
            .count()
    }

    fn file(&self) -> String {
        std::fs::read_to_string(&self.config).unwrap_or_default()
    }

    fn pending(&self) -> bool {
        journal::journal_path(&self.config).exists()
    }
}

/// What a row saw while the recovery was parked before its restore.
#[derive(Debug, PartialEq)]
struct Parked {
    intents: usize,
    pending: bool,
    file: String,
}

/// Arms the journal's pause on `case`, runs `trigger`, and reads the disk
/// once the recovery is parked; the pause is released before returning.
async fn parked<F: std::future::Future>(
    case: &Case,
    before: &str,
    trigger: F,
) -> (Parked, F::Output) {
    let pause = Arc::new(fault::Pause::default());
    let armed = fault::set(&case.config, fault::Fault::Pause(Arc::clone(&pause)));
    let mut trigger = Box::pin(trigger);
    let waiting = tokio::task::spawn_blocking(move || pause.wait_entered());
    let seen = tokio::select! {
        _ = &mut trigger => panic!("the trigger finished before any recovery parked"),
        joined = waiting => {
            joined.expect("the pause wait");
            Parked { intents: case.intents_over(before), pending: case.pending(), file: case.file() }
        }
    };
    drop(armed);
    let out = tokio::time::timeout(HANG_BOUND, trigger)
        .await
        .expect("finishes once released");
    (seen, out)
}

async fn within<T>(what: &str, step: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(HANG_BOUND, step)
        .await
        .unwrap_or_else(|_| panic!("{what} within the bound"))
}

/// The reload context `meta` holds, once its session has installed it.
async fn context_of(
    meta: &crate::gateway::meta_mcp::MetaMcp,
) -> Arc<crate::config_reload::ReloadContext> {
    within("a reload context", async {
        loop {
            if let Some(ctx) = meta.reload_context() {
                return ctx;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
}

/// The context `run` builds for its own reloads (its file watcher is off
/// here, so this reload is the only one).
#[tokio::test]
async fn the_http_context_records_the_recovery_before_restoring() {
    let case = case();
    let mut gateway = case.gateway().await;
    gateway.test_seams.no_config_watcher = true;
    let meta = gateway.meta_mcp_for_test();
    let stop = gateway.shutdown_trigger_for_test();
    let server = tokio::spawn(async move { drop(Box::pin(gateway.run()).await) });
    let meta = within("the HTTP Meta-MCP", meta).await.expect("sent");
    let ctx = context_of(&meta).await;
    let original = format!("{}# the original\n", case.first);

    let (seen, reloaded) = parked(&case, &case.first, async {
        case.pend(&original, None).await;
        ctx.reload_outcome().await
    })
    .await;
    drop(stop);
    within("the HTTP gateway stops", server)
        .await
        .expect("joins");

    let want = Parked {
        intents: 1,
        pending: true,
        file: case.first.clone(),
    };
    assert_eq!(
        seen, want,
        "the HTTP gateway's reload restored before recording its recovery"
    );
    assert!(reloaded.is_ok(), "{reloaded:?}");
    assert_eq!(
        (case.pending(), case.file()),
        (false, original),
        "rolled back"
    );
}

/// The context `run_stdio_on` builds.
#[tokio::test]
async fn the_stdio_context_records_the_recovery_before_restoring() {
    let case = case();
    let mut gateway = case.gateway().await;
    let meta = gateway.meta_mcp_for_test();
    let (client, input) = tokio::io::duplex(1 << 16);
    let (output, replies) = tokio::io::duplex(1 << 16);
    let session =
        tokio::spawn(async move { drop(gateway.run_stdio_on(input, output, None).await) });
    let meta = within("the stdio Meta-MCP", meta).await.expect("sent");
    let ctx = context_of(&meta).await;
    let original = format!("{}# the original\n", case.first);

    let (seen, reloaded) = parked(&case, &case.first, async {
        case.pend(&original, None).await;
        ctx.reload_outcome().await
    })
    .await;
    drop((client, replies));
    within("the stdio session ends", session)
        .await
        .expect("joins");

    let want = Parked {
        intents: 1,
        pending: true,
        file: case.first.clone(),
    };
    assert_eq!(
        seen, want,
        "the stdio session's reload restored before recording its recovery"
    );
    assert!(reloaded.is_ok(), "{reloaded:?}");
    assert_eq!(
        (case.pending(), case.file()),
        (false, original),
        "rolled back"
    );
}

/// The context the HTTP gateway's file watcher builds: a crashed write
/// renamed over the config wakes it, and nothing else reloads.
#[tokio::test]
async fn the_http_watcher_records_the_recovery_before_restoring() {
    use crate::gateway::restart_config_floor::seams::ReloadSource;
    let case = case();
    let mut gateway = case.gateway().await;
    let port = gateway.bound_port_for_test();
    let stop = gateway.shutdown_trigger_for_test();
    let gate = gateway.backends.config_gate();
    let server = tokio::spawn(async move { drop(Box::pin(gateway.run()).await) });
    let port = within("the HTTP port", port).await.expect("sent");
    within("the gateway serves", async {
        let url = format!("http://127.0.0.1:{port}/livez");
        while !reqwest::get(&url)
            .await
            .is_ok_and(|r| r.status().is_success())
        {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await;
    let renamed = format!("{}# renamed in by a write that died\n", case.first);

    let (seen, ()) = parked(&case, &renamed, async {
        case.pend(&case.first, Some(&renamed)).await;
        while case.pending() {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await;
    within("the watcher's reload", async {
        while !gate
            .reload_log()
            .iter()
            .any(|e| matches!(e.source, ReloadSource::Watcher))
        {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await;
    drop(stop);
    within("the HTTP gateway stops", server)
        .await
        .expect("joins");

    let want = Parked {
        intents: 1,
        pending: true,
        file: renamed,
    };
    assert_eq!(
        seen, want,
        "the watcher restored before recording its recovery"
    );
    assert_eq!(case.file(), case.first, "rolled back");
}
