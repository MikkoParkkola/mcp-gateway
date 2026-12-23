// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! MIK-8350: stdio startup installs the catalogue pieces its config enables,
//! and refuses to start a session it cannot serve.

use std::sync::Arc;

use super::super::Gateway;
use super::super::warmstart::{WarmStartMode, WarmerGuard};
use crate::config::{Config, LiveEnv};
use crate::gateway::meta_mcp::MetaMcp;

/// Stdio startup's catalogue step for `config`, on the gateway and Meta-MCP
/// the stdio loop builds: its outcome, and the Meta-MCP it installed into.
pub(super) async fn startup(config: Config) -> (crate::Result<()>, Arc<MetaMcp>) {
    let gateway = Gateway::new(config)
        .await
        .expect("VOID: the gateway builds");
    startup_on(gateway).await
}

/// [`startup`] on an already-built gateway.
async fn startup_on(gateway: Gateway) -> (crate::Result<()>, Arc<MetaMcp>) {
    let built = gateway
        .build_meta_mcp()
        .await
        .expect("VOID: the Meta-MCP builds");
    let warmer = WarmerGuard::new(&gateway.backends, WarmStartMode::Stdio, None);
    let outcome = gateway
        .install_stdio_startup_catalogue(
            &built.meta_mcp,
            &Arc::new(crate::config_reload::LiveConfig::new(
                gateway.config.clone(),
            )),
            None,
            &warmer,
            crate::config_reload::refusals::ReloadReporting::default(),
        )
        .await;
    (outcome, built.meta_mcp)
}

/// A stdio session serves the playbooks its config names: each directory is
/// loaded into the engine the session runs `gateway_run_playbook` against, and
/// a missing directory is skipped, not fatal.
/// Mutant: the loaded engine never installed (or a directory skipped): the
/// named playbook is not served by the session.
#[tokio::test(flavor = "current_thread")]
async fn stdio_startup_serves_the_configured_playbooks() {
    let dir = tempfile::tempdir().expect("VOID: a temp dir");
    std::fs::write(
        dir.path().join("good.yaml"),
        "playbook: '1.0'\nname: good\ndescription: d\nsteps:\n  - {name: ask, tool: ask, server: srv, arguments: {}}\n",
    )
    .expect("VOID: write the playbook");
    let mut config = Config::default();
    config.playbooks.enabled = Some(true);
    config.playbooks.directories = vec![
        dir.path().join("absent").display().to_string(),
        dir.path().display().to_string(),
    ];
    let (outcome, meta) = startup(config).await;
    outcome.expect("stdio startup with playbooks succeeds");
    let (servers, _digest) = meta
        .playbook_step_servers("good")
        .expect("the configured playbook is served on stdio");
    assert_eq!(servers, vec!["srv".to_string()]);
}

/// A stdio session whose config binds an enabled backend to a managed account
/// refuses to start when no account custody was started, as HTTP does: it
/// never serves that backend as though it were a shared one.
/// Mutant: the install error ignored on stdio: startup succeeds.
#[tokio::test(flavor = "current_thread")]
async fn stdio_startup_refuses_a_managed_binding_with_no_custody() {
    // The accounts key resolves through an env file, as a deployment's does,
    // so the gateway builds and only the stdio install can refuse.
    let dir = tempfile::tempdir().expect("VOID: a temp dir");
    let env_path = dir.path().join("accounts.env");
    crate::gateway::test_helpers::write_owner_only(
        &env_path,
        "STDIO_STARTUP_KEY=UVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVE=\n",
    )
    .expect("VOID: write the env file");
    let yaml = format!(
        "env_files:\n  - {}\n\
         backends:\n  mail:\n    http_url: https://backend.fixture.test/mcp\n    enabled: true\n    \
         account: work\n\
         accounts:\n  schema_version: accounts.v1\n  enabled: true\n  deployment: single_process\n  \
         instance_id: unit\n  store_dir: {}\n  authority_dir: {}\n  \
         current_key_id: primary\n  keys:\n    primary: env:STDIO_STARTUP_KEY\n  descriptors:\n    \
         work:\n      mode: personal_managed\n      provider: fixture\n      \
         resource: https://api.fixture.test/\n      issuer: https://issuer.fixture.test\n      \
         authorization_endpoint: https://issuer.fixture.test/authorize\n      \
         token_endpoint: https://issuer.fixture.test/token\n      client_id: fixture-client\n      \
         redirect_uri: https://gateway.fixture.test/callback\n      \
         scopes: [read]\n      send_resource_parameter: true\n",
        env_path.display(),
        dir.path().join("store").display(),
        dir.path().join("authority").display(),
    );
    let config_path = dir.path().join("config.yaml");
    crate::gateway::test_helpers::write_owner_only(&config_path, yaml)
        .expect("VOID: write the config");
    let evaluated = Config::load_evaluated(Some(&config_path)).expect("VOID: the config evaluates");
    let env = Arc::new(LiveEnv::new(evaluated.overlay, evaluated.env_paths));
    let gateway = Gateway::new_with_env(evaluated.config, env, Some(config_path.clone()))
        .await
        .expect("VOID: the gateway builds with no custody started");
    let (outcome, _meta) = startup_on(gateway).await;
    let error = outcome.expect_err("stdio must refuse a managed binding with no custody");
    let text = error.to_string();
    assert!(
        text.contains("no account custody was started") && text.contains("'mail'"),
        "{text}"
    );
}

/// The startup error for a failed account signing key: a configuration error
/// naming the stdio account signing key and carrying the random source's own
/// message, so an operator sees why stdio refused to start.
/// Mutant: another variant, or the source's message dropped.
#[test]
fn a_failed_signing_key_is_a_named_config_error() {
    let error = super::key_error("the system random source is unavailable");
    match error {
        crate::Error::Config(message) => assert_eq!(
            message,
            "stdio account signing key generation failed: the system random source is unavailable"
        ),
        other => panic!("a failed signing key must be a Config error: {other:?}"),
    }
}

/// A stdio startup whose root hits a walk bound leaves the catalogue partial,
/// as a reload of the same root does: a capability file 18 directories deep is
/// past the reader's depth bound (16) though every directory is readable.
/// Mutant: the loader's partial flag dropped at startup: the catalogue reads
/// complete.
#[tokio::test(flavor = "current_thread")]
async fn a_stdio_startup_that_hits_a_bound_leaves_the_catalogue_partial() {
    let root = tempfile::tempdir().expect("VOID: a temp dir");
    let mut deepest = root.path().to_path_buf();
    for level in 0..18 {
        deepest.push(format!("d{level}"));
    }
    std::fs::create_dir_all(&deepest).expect("VOID: nested directories");
    std::fs::write(deepest.join("x.yaml"), "name: x\n").expect("VOID: the capability");
    let mut config = Config::default();
    config.capabilities.enabled = true;
    config.capabilities.directories = vec![root.path().display().to_string()];

    let (outcome, meta) = startup(config).await;

    outcome.expect("stdio startup over a bounded root succeeds");
    let backend = meta
        .get_capabilities()
        .expect("VOID: the capability backend is installed");
    assert!(
        !backend.initial_scan_loaded_every_directory(),
        "a root cut short by the depth bound must mark the catalogue partial"
    );
}

/// A stdio startup attempt whose capability lock changes while the root is read
/// installs nothing and ends `Discarded`: the owner then starts it again. The
/// attempt that follows, with the lock stable, publishes.
/// Mutant: the attempt installs without the lock-change check (it then serves
/// `alpha`, read under the lock that approved it, and the scan counts as done).
#[tokio::test(flavor = "current_thread")]
async fn a_stdio_scan_whose_lock_changes_while_the_roots_are_read_is_discarded() {
    use crate::capability::op_gate::{self, Gate, Step};

    use super::super::startup_owner::ScanEnd;

    let root = tempfile::tempdir().expect("VOID: a temp dir");
    let config_dir = tempfile::tempdir().expect("VOID: a config dir");
    let config = config_dir.path().join("gateway.yaml");
    std::fs::write(&config, "server:\n  port: 1\n").expect("VOID: the config");
    let capability = [
        "name: alpha",
        "description: held back by the lock edit",
        "providers:",
        "  primary:",
        "    service: rest",
        "    config:",
        "      base_url: https://api.invalid",
        "      path: /k",
        "",
    ]
    .join("\n");
    std::fs::write(root.path().join("alpha.yaml"), &capability).expect("VOID: the capability file");
    // A lock whose only entry names `alpha`: `file` is the file it approves,
    // with the digest of `approved`.
    let lock_naming = |file: &str, approved: &str| {
        format!(
            "version: 1\nroots:\n  {}:\n    {}: {{sha256: \"{}\", name: alpha}}\n",
            crate::yaml::double_quoted(&root.path().display().to_string()),
            crate::yaml::double_quoted(file),
            crate::hashing::sha256_hex(approved.as_bytes())
        )
    };
    let lock_path = config_dir.path().join("capabilities.lock");
    std::fs::write(&lock_path, lock_naming("alpha.yaml", &capability)).expect("VOID: the lock");
    let backend = Arc::new(
        crate::capability::CapabilityBackend::new(
            "caps",
            Arc::new(crate::capability::CapabilityExecutor::new()),
        )
        .with_config_path(config),
    );
    backend.begin_initial_scan();
    let dirs = vec![root.path().display().to_string()];

    // The load runs on a thread of its own: the gate holds that thread's first
    // look at a root until the lock has been edited.
    let (gate, arrived, release) = Gate::open(Step::Load);
    let held = {
        let backend = Arc::clone(&backend);
        let dirs = dirs.clone();
        std::thread::spawn(move || {
            op_gate::arm(vec![gate]);
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("VOID: a current-thread runtime")
                .block_on(super::stdio_scan(&backend, &dirs))
        })
    };
    // Every step's result is kept until the worker has been joined, so a
    // failure here never leaves it running over a removed fixture.
    let reached = arrived.recv_timeout(crate::test_wait::HANG_BOUND);
    // The operator now reserves `alpha` for another file: alpha.yaml is held back.
    let edited = std::fs::write(&lock_path, lock_naming("elsewhere.yaml", "elsewhere"));
    let released = release.send(());
    let joined = held.join();
    reached.expect("the attempt reached its first root");
    edited.expect("VOID: the lock edit");
    released.expect("the attempt is waiting");
    let ended = joined
        .expect("the attempt thread ends")
        .expect("a discard is not an error");
    assert!(
        matches!(ended, ScanEnd::Discarded),
        "the lock changed while the root was read"
    );
    assert!(
        backend.list_capabilities().is_empty(),
        "a discarded attempt serves nothing"
    );
    assert!(
        !backend.initial_scan_complete(),
        "a discarded attempt does not complete the scan"
    );

    let again = super::stdio_scan(&backend, &dirs)
        .await
        .expect("the retry, with the lock stable, does not fail");
    assert!(matches!(again, ScanEnd::Published), "the retry publishes");
    assert!(backend.initial_scan_complete(), "and completes the scan");
}
