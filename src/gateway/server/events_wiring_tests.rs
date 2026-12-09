// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! T28-T30: the kill switch and the breakers mark every chart in
//! every events configuration, the default (events on, operational off)
//! included.

use std::sync::Arc;
use std::time::Duration;

use super::install;
use crate::backend::{Backend, BackendRegistry};
use crate::config::Config;
use crate::counters::{CounterStore, MarkerKind};
use crate::gateway::WebhookRegistry;
use crate::gateway::meta_mcp::MetaMcp;

/// Wire a gateway's events as the server does, with `events.enabled` and
/// `events.sources.operational` as given.
type Wired = (
    Arc<MetaMcp>,
    Arc<BackendRegistry>,
    Arc<CounterStore>,
    Arc<tempfile::TempDir>,
    Arc<parking_lot::RwLock<WebhookRegistry>>,
);

fn wire(events: bool, operational: bool) -> Wired {
    // The gateway's events opener keeps the registered dir its store lives in.
    let dir = crate::test_dir_keep::kept_tempdir();
    let mut config = Config::default();
    config.events.enabled = Some(events);
    config.events.sources.operational = operational;
    config.events.store_dir = dir.path().to_string_lossy().into_owned();
    install_from(&config, dir)
}

/// Install `config`'s events as the server does; `dir` is the kept dir its events store lives in.
fn install_from(config: &Config, dir: Arc<tempfile::TempDir>) -> Wired {
    let registry = Arc::new(BackendRegistry::new());
    let meta = Arc::new(MetaMcp::new(Arc::clone(&registry)));
    let store = Arc::new(CounterStore::new(0));
    let webhooks = Arc::new(parking_lot::RwLock::new(WebhookRegistry::new(
        crate::config::WebhookConfig::default(),
    )));
    let live = Arc::new(crate::config_reload::LiveConfig::new(config.clone()));
    install(
        config,
        &meta,
        &registry,
        &webhooks,
        &live,
        crate::events::LiveCredentials::default(),
        &store,
    )
    .expect("wired");
    (meta, registry, store, dir, webhooks)
}

/// Loads `events_section` (`{store}` is a kept store directory, `{vars}` an env file holding `vars`) through the real
/// loader and hands the config to the server's events wiring; answers whether the service was installed, whether its
/// catalogue offers an event type (the hub's half of the Events offer on `server/discover`), and the store directory.
fn wired_by(events_section: &str, vars: &str) -> (bool, bool, std::path::PathBuf) {
    let dir = crate::test_dir_keep::kept_tempdir();
    let files = tempfile::tempdir().expect("a config dir");
    let file = files.path().join("gateway.yaml");
    let env = files.path().join("vars.env");
    // The env file takes the store path raw, single-quoted, as a dotenv line does.
    let store = dir.path().display().to_string();
    crate::gateway::test_helpers::write_owner_only(&env, vars.replace("{store}", &store))
        .expect("the env file");
    // Backslashes escaped: a Windows path inside a double-quoted YAML scalar would read as escapes.
    let quoted = |p: &std::path::Path| p.display().to_string().replace('\\', "\\\\");
    let yaml = events_section
        .replace("{store}", &quoted(dir.path()))
        .replace("{vars}", &quoted(&env));
    crate::gateway::test_helpers::write_owner_only(&file, &yaml).expect("the config file");
    let config = Config::load(Some(&file)).unwrap_or_else(|e| panic!("does not load: {e}"));
    // Starting the events service spawns its tasks, so the install runs on a runtime this test owns. As in t30, the
    // hub and the webhook registry hold each other, so the loop is broken before the runtime goes, and the store's
    // directory must go with it.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let wired = runtime.block_on(async {
        let (meta, registry, store, dir, webhooks) = install_from(&config, dir);
        let wired = meta.events().is_some();
        let advertised = meta.events().is_some_and(|hub| hub.offers_events());
        let path = dir.path().to_path_buf();
        webhooks.write().clear_events();
        drop((meta, registry, store, dir, webhooks));
        (wired, advertised, path)
    });
    drop(runtime);
    wired
}

/// AUTO.5 end to end, for the riskiest reader: a file giving events only a store, and no `enabled`, runs them; the
/// loader turns the switch on and the wiring installs the events service. Events have no tools: a client reaches them
/// through the `events/*` methods and the Events extension on `server/discover`.
#[test]
fn events_configured_by_a_store_alone_are_wired() {
    let (on, advertised, path) = wired_by("events:\n  store_dir: \"{store}\"\n", "");
    assert!(on, "a store alone should run events");
    assert!(
        advertised,
        "the running events service is not advertised to clients"
    );
    assert!(!path.exists(), "the store directory outlived its owners");
}

/// The same end to end for a store given only by an env file the config names: the environment's presence installs
/// the service and advertises it, as the file's does.
#[test]
fn events_configured_by_the_environment_alone_are_wired() {
    let (on, advertised, path) = wired_by(
        "env_files:\n  - \"{vars}\"\n",
        "MCP_GATEWAY_EVENTS__STORE_DIR='{store}'\n",
    );
    assert!(on, "a store from the environment should run events");
    assert!(
        advertised,
        "the running events service is not advertised to clients"
    );
    assert!(!path.exists(), "the store directory outlived its owners");
}

/// Its other half: the same store beside an explicit `enabled: false` installs nothing, so the wiring reads the
/// switch, not the section's presence.
#[test]
fn events_switched_off_beside_a_store_are_not_wired() {
    let (on, advertised, path) =
        wired_by("events:\n  enabled: false\n  store_dir: \"{store}\"\n", "");
    assert!(!on, "enabled: false beside a store should leave events off");
    assert!(!advertised, "events off are still advertised");
    assert!(!path.exists(), "the store directory outlived its owners");
}

fn marks(store: &CounterStore) -> Vec<(MarkerKind, Option<String>)> {
    store
        .markers(0)
        .into_iter()
        .map(|m| (m.kind, m.subject))
        .collect()
}

/// T28, T29 and T30: a kill, a revive and a tripped breaker are three
/// markers, whatever the events configuration; a kill of a name nobody
/// configured is marked with no subject.
#[test]
fn t30_kill_switch_and_breaker_markers_in_every_events_configuration() {
    // The started hub's tasks hold it until their runtime is dropped, so the
    // runtime is owned here and the directories are checked after it goes.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let dirs = runtime.block_on(markers_in_every_events_configuration());
    drop(runtime);
    for (path, events, operational) in dirs {
        // The hub keeps its directory for as long as it lives, and it and the
        // webhook registry hold each other: with the loop broken, the directory
        // goes with the runtime instead of outliving the test binary.
        assert!(
            !path.exists(),
            "events {events}, operational {operational}: the store directory outlived its owners"
        );
    }
}

async fn markers_in_every_events_configuration() -> Vec<(std::path::PathBuf, bool, bool)> {
    let mut dirs = Vec::new();
    let backend = |name: &str| {
        Arc::new(Backend::new(
            name,
            crate::config::BackendConfig::default(),
            &crate::config::FailsafeConfig::default(),
            Duration::from_secs(300),
        ))
    };
    for (events, operational) in [(false, false), (true, false), (true, true)] {
        let (meta, registry, store, dir, webhooks) = wire(events, operational);
        let path = dir.path().to_path_buf();
        assert!(registry.register(backend("alpha")));
        let kill = meta.kill_switch();
        kill.kill("alpha");
        kill.revive("alpha");
        kill.kill("sk-live-SENTINEL-8854");
        let beta = backend("beta");
        assert!(registry.register(Arc::clone(&beta)));
        beta.trip_circuit_breaker("test");
        assert_eq!(
            marks(&store),
            vec![
                (MarkerKind::SwitchOff, Some("alpha".to_owned())),
                (MarkerKind::SwitchOn, Some("alpha".to_owned())),
                (MarkerKind::SwitchOff, None),
                (MarkerKind::Pause, Some("beta".to_owned())),
            ],
            "events {events}, operational {operational}"
        );
        webhooks.write().clear_events();
        drop((meta, registry, store, dir, webhooks));
        dirs.push((path, events, operational));
    }
    dirs
}
