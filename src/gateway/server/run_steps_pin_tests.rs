// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A capability file whose bytes stopped matching their pin while the gateway
//! was down reaches To do after an HTTP startup: the startup scan records it
//! before readiness, and the decision set lists it as `capability_changed`.
//!
//! The rows read the decision set's `view()`, which is what
//! `GET /ui/api/decisions` serializes: the route adds only its admin guard
//! (src/gateway/ui/decisions.rs:51-68), which the existing route rows cover.

use std::sync::Arc;
use std::time::Duration;

use super::super::Gateway;
#[cfg(feature = "webui")]
use crate::capability::{compute_capability_hash, rewrite_with_pin};
use crate::config::Config;
use crate::gateway::meta_mcp::MetaMcp;
use crate::gateway::webhooks::WebhookRegistry;

#[cfg(feature = "webui")]
const CHANGED: &str = "
name: changed_tool
description: Trusted when it was pinned
providers:
  primary:
    service: rest
    config:
      base_url: https://example.com
      path: /v1
";

/// `CHANGED` pinned to its own hash, then edited so the pin no longer
/// matches: what a change made while the gateway was down leaves on disk.
#[cfg(feature = "webui")]
fn changed_while_down(dir: &std::path::Path) -> String {
    let text = rewrite_with_pin(CHANGED, &compute_capability_hash(CHANGED))
        .replace("Trusted when it was pinned", "Changed while down");
    let path = dir.join("changed.yaml");
    std::fs::write(&path, text).expect("VOID: write the capability");
    path.display().to_string()
}

/// What an HTTP startup's capability step leaves running: the Meta-MCP it
/// installed into, the shutdown sender that ends its tasks, and the file
/// watcher, which stops watching when dropped.
struct Started {
    meta: Arc<MetaMcp>,
    // Held in every build: the open sender keeps the step's tasks running.
    // Only the `webui` row sends on it.
    #[cfg_attr(not(feature = "webui"), allow(dead_code))]
    shutdown: tokio::sync::broadcast::Sender<()>,
    _watcher: Option<crate::capability::CapabilityWatcher>,
}

/// An HTTP startup's capability step over `dirs`, as `run` performs it, on
/// the gateway's own Meta-MCP.
async fn http_startup(dirs: &[&std::path::Path], setup: impl FnOnce(&mut Gateway)) -> Started {
    let mut config = Config::default();
    config.capabilities.enabled = true;
    config.capabilities.directories = dirs.iter().map(|d| d.display().to_string()).collect();
    let mut gateway = Gateway::new(config)
        .await
        .expect("VOID: the gateway builds");
    setup(&mut gateway);
    let meta = gateway
        .build_meta_mcp()
        .await
        .expect("VOID: the Meta-MCP builds")
        .meta_mcp;
    let webhooks = Arc::new(parking_lot::RwLock::new(WebhookRegistry::new(
        gateway.config.webhooks.clone(),
    )));
    let (shutdown, _) = tokio::sync::broadcast::channel(4);
    let watcher = Box::pin(gateway.start_capability_watcher(&meta, &webhooks, &shutdown))
        .await
        .expect("VOID: the capability step starts");
    // As run does after this step, once LiveConfig is built and before the
    // bind: a scan that parked becomes ready only through this attach.
    if let Some(backend) = meta.get_capabilities() {
        backend.attach_revision(Arc::new(crate::config_reload::LiveConfig::new(
            gateway.config.clone(),
        )));
    }
    Started {
        meta,
        shutdown,
        _watcher: watcher,
    }
}

async fn eventually(what: &str, f: impl Fn() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while !f() {
        assert!(tokio::time::Instant::now() < deadline, "never: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[cfg(feature = "webui")]
fn recorded(meta: &MetaMcp) -> Vec<String> {
    meta.capabilities
        .read()
        .clone()
        .expect("VOID: the capability backend is installed")
        .rug_pull_records()
        .into_iter()
        .map(|record| record.file)
        .collect()
}

/// A capability file nested 18 directories deep under `root`: the reader's
/// depth bound (16) stops the walk short of it, so the scan of `root` is
/// partial though every directory it opened was readable.
fn nested_past_the_depth_bound(root: &std::path::Path) {
    let mut deepest = root.to_path_buf();
    for level in 0..18 {
        deepest.push(format!("d{level}"));
    }
    std::fs::create_dir_all(&deepest).expect("VOID: nested directories");
    std::fs::write(deepest.join("x.yaml"), "name: x\n").expect("VOID: the capability");
}

/// An HTTP startup whose root hits a walk bound leaves the catalogue partial,
/// as a reload of the same root does, once the scan completes.
/// Mutant: the loader's partial flag dropped at startup: the catalogue reads
/// complete.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_http_startup_scan_that_hits_a_bound_leaves_the_catalogue_partial() {
    let root = tempfile::tempdir().expect("VOID: a temp dir");
    nested_past_the_depth_bound(root.path());
    let started = Box::pin(http_startup(&[root.path()], |_| {})).await;
    let backend = started
        .meta
        .get_capabilities()
        .expect("VOID: the capability backend is installed");
    eventually("the startup scan completes", || {
        backend.initial_scan_complete()
    })
    .await;
    assert!(
        !backend.initial_scan_loaded_every_directory(),
        "a root cut short by the depth bound must mark the catalogue partial"
    );
}

/// V9 (T12) through the real startup: a listed file edited while the gateway
/// was down, with no pin line, is recorded by the startup scan before the
/// scan is marked complete, and is not served. Dropping the startup scan
/// leaves no record at that moment.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_listed_file_edited_while_down_is_recorded_before_readiness() {
    let root = tempfile::tempdir().expect("VOID: a temp dir");
    let config_dir = tempfile::tempdir().expect("VOID: a config dir");
    let config = config_dir.path().join("gateway.yaml");
    std::fs::write(&config, "server:\n  port: 1\n").expect("VOID: the config");
    let approved = "name: listed_tool\ndescription: As approved\nproviders:\n  primary:\n    service: rest\n    config:\n      base_url: https://example.com\n      path: /v1\n";
    let lock = format!(
        "version: 1\nroots:\n  {}:\n    \"listed.yaml\": {{sha256: \"{}\", name: listed_tool}}\n",
        crate::yaml::double_quoted(&root.path().display().to_string()),
        crate::hashing::sha256_hex(approved.as_bytes())
    );
    std::fs::write(config_dir.path().join("capabilities.lock"), lock).expect("VOID: the lock");
    std::fs::write(
        root.path().join("listed.yaml"),
        approved.replace("As approved", "Edited while down"),
    )
    .expect("VOID: the edited file");
    let started = Box::pin(http_startup(&[root.path()], |gateway| {
        gateway.config_path = Some(config.clone());
    }))
    .await;
    let backend = started
        .meta
        .capabilities
        .read()
        .clone()
        .expect("VOID: the capability backend is installed");
    eventually("the startup scan completes", || {
        backend.initial_scan_complete()
    })
    .await;
    assert_eq!(
        backend.records_at_scan_complete.get(),
        Some(&1),
        "recorded before the scan was marked complete"
    );
    assert!(!backend.has_capability("listed_tool"), "the edit is held");
}

/// PIN.1a / PIN.2a / PIN.3: on the background-scan branch, the change is
/// recorded by the time the scan reports complete (readiness waits on it),
/// and the decision set lists it with no history.
/// Mutants: the HTTP startup detection dropped: no record, no item; moved
/// after the scan's complete mark: no record at readiness.
#[cfg(feature = "webui")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_capability_changed_while_down_reaches_the_decisions_after_http_startup() {
    use crate::discovery::config_scanner::ConfigScanner;
    use crate::discovery::config_scanner::client_scan::{ClientScan, Fingerprint};
    use crate::discovery::listing::ScanSource;
    use futures::future::BoxFuture;
    use serde_json::{Value, json};

    /// No client config files: the decision set's discovery source is empty.
    struct NoClients;

    impl ScanSource for NoClients {
        fn fingerprint(&self) -> Fingerprint {
            ConfigScanner::fingerprint(&[])
        }
        fn scan(&self) -> BoxFuture<'_, ClientScan> {
            Box::pin(async {
                ClientScan {
                    finds: Vec::new(),
                    fingerprint: ConfigScanner::fingerprint(&[]),
                    unreadable: Vec::new(),
                }
            })
        }
        fn now(&self) -> std::time::Instant {
            std::time::Instant::now()
        }
    }

    let dir = tempfile::tempdir().expect("VOID: a temp dir");
    let changed = changed_while_down(dir.path());
    let steady = "name: steady_tool\ndescription: Pinned and unchanged\nproviders:\n  primary:\n    service: rest\n    config:\n      base_url: https://api.fixture.test\n      path: /v2\n";
    std::fs::write(
        dir.path().join("steady.yaml"),
        rewrite_with_pin(steady, &compute_capability_hash(steady)),
    )
    .expect("VOID: write the neighbour");
    let started = Box::pin(http_startup(&[dir.path()], |_| {})).await;
    let (meta, shutdown) = (&started.meta, &started.shutdown);
    let backend = meta.capabilities.read().clone().expect("VOID: installed");
    eventually("the startup scan completes", || {
        backend.initial_scan_complete()
    })
    .await;
    // Snapshotted inside `mark_initial_scan_complete`, before the flag is
    // visible: deterministic whatever the check's timing.
    assert_eq!(
        backend.records_at_scan_complete.get(),
        Some(&1),
        "recorded before the scan was marked complete"
    );
    assert_eq!(
        recorded(meta),
        vec![changed],
        "only the changed file is recorded"
    );
    assert!(
        backend.has_capability("steady_tool"),
        "the pinned neighbour is served"
    );
    assert!(
        !backend.has_capability("changed_tool"),
        "the changed file is not"
    );

    let _set = crate::gateway::ui::decisions::start_with_source(
        meta,
        None,
        shutdown.subscribe(),
        Arc::new(NoClients),
    );
    let item = |meta: &MetaMcp| -> Option<Value> {
        meta.decisions()?
            .view()
            .ok()?
            .decisions
            .into_iter()
            .find(|item| item["kind"] == json!("capability_changed"))
    };
    eventually("a capability_changed item", || item(meta).is_some()).await;
    let item = item(meta).expect("VOID: seen above");
    assert_eq!(
        item["trusted_name"],
        json!(false),
        "never loaded here: {item}"
    );
    assert_eq!(item["before"], Value::Null, "{item}");
    assert_eq!(item["before_reason"], json!("no_history"), "{item}");
}

/// A configured directory that fails to load still completes the scan, so
/// a later edit in another directory reloads (the watcher gate never holds
/// reloads forever on a failed scan).
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_scan_with_a_failed_directory_still_lets_a_later_edit_reload() {
    use std::os::unix::fs::PermissionsExt as _;
    let failing = tempfile::tempdir().expect("VOID: a temp dir");
    let locked = failing.path().join("locked");
    std::fs::create_dir(&locked).expect("VOID: a subdirectory");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000))
        .expect("VOID: lock it");
    let good = tempfile::tempdir().expect("VOID: a temp dir");
    let yaml = |desc: &str| {
        format!(
            "name: a\ndescription: {desc}\nproviders:\n  primary:\n    service: rest\n    config:\n      base_url: https://api.invalid\n      path: /k\n"
        )
    };
    std::fs::write(good.path().join("a.yaml"), yaml("v1")).expect("VOID: write v1");
    let started = Box::pin(http_startup(&[failing.path(), good.path()], |_| {})).await;
    let meta = &started.meta;
    let backend = meta.capabilities.read().clone().expect("VOID: installed");
    eventually("the startup scan completes", || {
        backend.initial_scan_complete()
    })
    .await;
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700))
        .expect("VOID: unlock it");
    assert!(
        !backend.initial_scan_loaded_every_directory(),
        "premise: a directory failed to load"
    );
    std::fs::write(good.path().join("a.yaml"), yaml("v2-much-longer")).expect("VOID: write v2");
    let description = || {
        backend
            .list_capabilities()
            .into_iter()
            .find(|cap| cap.name == "a")
            .map(|cap| cap.description)
    };
    eventually("the edit reloads", || {
        description().as_deref() == Some("v2-much-longer")
    })
    .await;
}

/// A startup scan that panics part way is not completed by its exit: the
/// startup owner retries it after a backoff, and only the attempt that
/// publishes completes the scan, whole, so a later edit reloads. The panic is
/// armed through the gateway's test seam before the scan is spawned and fires
/// once.
/// Mutant: the exit guard completes a panicked scan: it is ready, partial, and
/// the retry never runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_startup_scan_that_panics_is_retried_until_it_publishes_whole() {
    let first = tempfile::tempdir().expect("VOID: a temp dir");
    let second = tempfile::tempdir().expect("VOID: a temp dir");
    let yaml = |desc: &str| {
        format!(
            "name: a\ndescription: {desc}\nproviders:\n  primary:\n    service: rest\n    config:\n      base_url: https://api.invalid\n      path: /k\n"
        )
    };
    std::fs::write(first.path().join("a.yaml"), yaml("v1")).expect("VOID: write v1");
    // Set before the scan is spawned, through the gateway's test seam: no
    // race with the scan's settle. The feed hears the catalogue nudge the
    // exit guard sends as it completes the scan.
    let (feed, mut nudges) = tokio::sync::mpsc::unbounded_channel();
    let started = Box::pin(http_startup(&[first.path(), second.path()], |gateway| {
        gateway
            .test_seams
            .capability_scan_panics
            .store(true, std::sync::atomic::Ordering::Release);
        gateway.backends.set_change_feed(feed);
    }))
    .await;
    let meta = &started.meta;
    let backend = meta.capabilities.read().clone().expect("VOID: installed");
    eventually("the retried scan publishes", || {
        backend.initial_scan_complete()
    })
    .await;
    assert!(
        backend.initial_scan_loaded_every_directory(),
        "the attempt that published read every directory"
    );
    assert_eq!(
        backend.scan_completions(),
        1,
        "completed once, by a publish"
    );
    // The publish marks the scan complete, then nudges: wait for it.
    let name = backend.name.clone();
    tokio::time::timeout(crate::test_wait::HANG_BOUND, async {
        while let Some(nudge) = nudges.recv().await {
            if matches!(
                &nudge,
                crate::backend::tools_nudge::ToolsNudge::Catalogue { name: announced } if *announced == name
            ) {
                return;
            }
        }
        panic!("the change feed closed with no catalogue nudge");
    })
    .await
    .expect("the guard announced the catalogue it completed");
    std::fs::write(first.path().join("a.yaml"), yaml("v2-much-longer")).expect("VOID: write v2");
    let description = || {
        backend
            .list_capabilities()
            .into_iter()
            .find(|cap| cap.name == "a")
            .map(|cap| cap.description)
    };
    eventually("the edit reloads", || {
        description().as_deref() == Some("v2-much-longer")
    })
    .await;
}

/// A scan attempt that panics after its catalogue is installed and before it
/// publishes is retried whole by the owner: the retry installs again (an
/// idempotent replace) and publishes, the scan completes once, and the
/// catalogue lists the capability once. The panic is armed through the
/// gateway's test seam `capability_scan_panics`, which fires once the staged
/// load has installed its roots, before the scan is spawned and fires once.
/// Mutants: the owner treating the installed catalogue as published (the scan
/// never completes); the install held across the retry so the capability is
/// listed twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_scan_that_panics_after_installing_is_retried_and_publishes_once() {
    let root = tempfile::tempdir().expect("VOID: a temp dir");
    let file = [
        "name: a",
        "description: after the install",
        "providers:",
        "  primary:",
        "    service: rest",
        "    config:",
        "      base_url: https://example.invalid",
        "      path: /after",
    ]
    .join("\n");
    std::fs::write(root.path().join("a.yaml"), file + "\n").expect("VOID: write a");
    let started = Box::pin(http_startup(&[root.path()], |gateway| {
        gateway
            .test_seams
            .capability_scan_panics
            .store(true, std::sync::atomic::Ordering::Release);
    }))
    .await;
    let backend = started
        .meta
        .capabilities
        .read()
        .clone()
        .expect("VOID: installed");
    eventually("the retried scan publishes", || {
        backend.initial_scan_complete()
    })
    .await;
    assert_eq!(
        backend.scan_completions(),
        1,
        "completed once, by the retry's publish"
    );
    let listed: Vec<String> = backend
        .list_capabilities()
        .into_iter()
        .map(|cap| cap.name)
        .collect();
    assert_eq!(listed, ["a"], "the capability is listed once");
}
