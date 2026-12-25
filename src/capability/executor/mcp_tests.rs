// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! MIK-7782 MCP.1 (T9): an MCP capability calls its server's tool through the
//! gateway's own backend stack, one child per caller, in a private directory,
//! and every child (and its descendants) stops when it is evicted.

use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::Duration;

use serde_json::{Value, json};

use crate::capability::definition::ProcessConfig;
use crate::capability::executor::CapabilityExecutor;
use crate::capability::{CapabilityDefinition, CapabilityExecutionContext, parse_capability};
use crate::identity_grants::GrantSubject;

pub(super) fn python() -> String {
    let name = if cfg!(windows) { "python" } else { "python3" };
    let path = std::env::var_os("PATH");
    let pathext = std::env::var_os("PATHEXT");
    super::super::cli_run::resolve_command(name, path.as_deref(), pathext.as_deref())
        .expect("python on PATH in CI")
        .display()
        .to_string()
}

pub(super) fn capability_yaml() -> String {
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/cap_exec/fake_mcp.py")
        .display()
        .to_string();
    format!(
        r#"name: mcp_probe
description: MCP probe.
schema:
  input:
    type: object
    properties:
      operation:
        type: string
      text:
        type: string
      binary_path:
        type: string
providers:
  primary:
    service: mcp
    timeout: 20
    config:
      command: '{python}'
      args: ['{script}']
      transport: stdio
      tool_selector:
        param: operation
        tools:
          say: {{ tool: echo, arguments: {{ message: "{{text}}" }} }}
          refuse: {{ tool: fail }}
          flood: {{ tool: flood }}
          spawn: {{ tool: grandchild }}
          get_contract:
            tool: echo
            requires: [text]
            arguments: {{ message: "{{text}}" }}
          import_wait:
            tool: import_binary
            requires: [binary_path]
            arguments: {{ binary_path: "{{binary_path}}" }}
            wait:
              tool: list_project_binaries
              arguments: {{ expect: "{{binary_path}}" }}
              until:
                array: programs
                match: {{ file_path: "{{binary_path}}" }}
                field: analysis_complete
                equals: true
              interval_ms: 200
              max_wait_s: 5
          import_die:
            tool: import_binary
            requires: [binary_path]
            arguments: {{ binary_path: "{{binary_path}}" }}
            wait:
              tool: list_project_binaries
              arguments: {{ expect: "die" }}
              until:
                array: programs
                match: {{ file_path: "x" }}
                field: analysis_complete
                equals: true
              interval_ms: 200
              max_wait_s: 10
          import_slow:
            tool: import_binary
            requires: [binary_path]
            arguments: {{ binary_path: "{{binary_path}}" }}
            wait:
              tool: list_project_binaries
              arguments: {{ expect: "never" }}
              until:
                array: programs
                match: {{ file_path: "never-there" }}
                field: analysis_complete
                equals: true
              interval_ms: 200
              max_wait_s: 1
          analyze:
            tool: echo
            arguments: {{ binary_name: "" }}
            prepare:
              tool: import_binary
              arguments: {{ binary_path: "{{binary_path}}" }}
              bind: {{ binary_name: program_name }}
"#,
        python = python(),
    )
}

pub(super) fn capability() -> CapabilityDefinition {
    parse_capability(&capability_yaml()).expect("probe parses")
}

pub(super) fn caller(subject: &str) -> CapabilityExecutionContext {
    CapabilityExecutionContext {
        caller_identity: Some(GrantSubject::for_test("test", subject, None)),
        ..CapabilityExecutionContext::default()
    }
}

pub(super) async fn call(
    executor: &CapabilityExecutor,
    cap: &CapabilityDefinition,
    params: Value,
    context: &CapabilityExecutionContext,
) -> crate::Result<Value> {
    let Some(ProcessConfig::Mcp(config)) = cap.providers.process.get("primary") else {
        panic!("not an mcp provider");
    };
    executor
        .execute_mcp(
            &crate::gateway::permits::for_test("capabilities", &cap.name),
            cap,
            config,
            &params,
            context,
        )
        .await
}

/// An executor wired as the gateway wires it: its MCP children take the
/// registry's stop deadline, so a stop of that registry concerns them too.
#[cfg(unix)]
pub(super) fn executor_joined_to(registry: &crate::backend::BackendRegistry) -> CapabilityExecutor {
    CapabilityExecutor::new().with_stop_deadline(registry.stop_deadline())
}

/// True once no process answers to `pid` (`kill -0` fails), checked every
/// 100 ms for at most `limit`.
#[cfg(unix)]
pub(super) async fn gone_within(pid: &str, limit: Duration) -> bool {
    let give_up = std::time::Instant::now() + limit;
    loop {
        let probe = std::process::Command::new("kill")
            .args(["-0", pid])
            .status()
            .expect("kill runs");
        if !probe.success() {
            return true;
        }
        if std::time::Instant::now() >= give_up {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn an_operation_calls_its_mapped_tool_with_typed_arguments() {
    let executor = CapabilityExecutor::new();
    let cap = capability();
    let out = call(
        &executor,
        &cap,
        json!({"operation": "say", "text": "hi"}),
        &caller("a"),
    )
    .await
    .unwrap();
    assert_eq!(out["name"], "echo");
    assert_eq!(out["arguments"], json!({"message": "hi"}));
}

#[tokio::test]
async fn an_unknown_operation_is_refused_before_any_child_starts() {
    let executor = CapabilityExecutor::new();
    let err = call(
        &executor,
        &capability(),
        json!({"operation": "rm"}),
        &caller("a"),
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(err.contains("unknown operation"), "{err}");
    assert_eq!(executor.mcp_children.len(), 0);
}

#[tokio::test]
async fn a_tool_error_is_an_error() {
    let executor = CapabilityExecutor::new();
    let err = call(
        &executor,
        &capability(),
        json!({"operation": "refuse"}),
        &caller("a"),
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(err.contains("tool said no"), "{err}");
}

#[tokio::test]
async fn each_caller_has_its_own_child_and_directory() {
    let executor = CapabilityExecutor::new();
    let cap = capability();
    let say = json!({"operation": "say", "text": "x"});
    let a1 = call(&executor, &cap, say.clone(), &caller("alice"))
        .await
        .unwrap();
    let a2 = call(&executor, &cap, say.clone(), &caller("alice"))
        .await
        .unwrap();
    let b = call(&executor, &cap, say, &caller("bob")).await.unwrap();
    assert_eq!(a1["pid"], a2["pid"], "one caller reuses its child");
    assert_ne!(a1["pid"], b["pid"], "another caller gets another child");
    assert_ne!(a1["cwd"], b["cwd"], "and another directory");
    let home = Path::new(a1["home"].as_str().unwrap());
    assert_eq!(
        home.file_name(),
        Path::new(a1["cwd"].as_str().unwrap()).file_name(),
        "HOME is the child's private directory"
    );
}

#[tokio::test]
async fn an_unidentified_caller_is_refused_on_a_multi_user_gateway() {
    let executor = CapabilityExecutor::new();
    executor.multi_user.store(true, Ordering::Release);
    let err = call(
        &executor,
        &capability(),
        json!({"operation": "say", "text": "x"}),
        &CapabilityExecutionContext::default(),
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(err.contains("identified caller"), "{err}");
}

#[tokio::test]
async fn the_prepare_step_binds_its_result_into_the_main_call() {
    let executor = CapabilityExecutor::new();
    let out = call(
        &executor,
        &capability(),
        json!({"operation": "analyze", "binary_path": "/bin/ls"}),
        &caller("a"),
    )
    .await
    .unwrap();
    assert_eq!(out["arguments"]["binary_name"], "prog-ls");
}

#[tokio::test]
async fn a_frame_over_the_limit_fails_the_call() {
    let executor = CapabilityExecutor::new();
    let started = std::time::Instant::now();
    let err = call(
        &executor,
        &capability(),
        json!({"operation": "flood"}),
        &caller("a"),
    )
    .await;
    assert!(err.is_err(), "a 20 MiB frame must not be accepted");
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "a broken stream wakes the waiting call at once, not at its 20 s timeout: {:?}",
        started.elapsed()
    );
}

#[cfg(unix)]
#[tokio::test]
async fn unloading_stops_the_child_and_its_descendants() {
    let executor = CapabilityExecutor::new();
    let cap = capability();
    let out = call(&executor, &cap, json!({"operation": "spawn"}), &caller("a"))
        .await
        .unwrap();
    let pid = out["pid"].as_i64().unwrap().to_string();
    assert_eq!(executor.mcp_children.len(), 1);
    executor.stop_unloaded_mcp(&|_| false);
    assert_eq!(executor.mcp_children.len(), 0, "evicted at once");
    assert!(
        gone_within(&pid, Duration::from_secs(5)).await,
        "grandchild {pid} outlived its MCP child"
    );
}

/// The HTTP stop's backend stage spends the deadline the capability children
/// share, so it has to end a live child the way it ends a registered backend.
/// The executor outlives the stop here: nothing else can end the child.
#[cfg(unix)]
#[tokio::test]
async fn the_gateway_stop_ends_a_live_capability_mcp_child() {
    let registry = crate::backend::BackendRegistry::new();
    let executor = executor_joined_to(&registry);
    let started = call(
        &executor,
        &capability(),
        json!({"operation": "say", "text": "before the stop"}),
        &caller("a"),
    )
    .await
    .unwrap();
    let child = started["pid"]
        .as_i64()
        .expect("echo names its pid")
        .to_string();
    assert_eq!(executor.mcp_children.len(), 1, "premise: one idle child");

    let stage_ends = tokio::time::Instant::now() + Duration::from_secs(5);
    registry
        .stop_all_by(stage_ends, crate::backend::Handover::AtEntry)
        .await;

    assert!(
        gone_within(&child, Duration::from_secs(1)).await,
        "the stop returned with capability child {child} still running"
    );
    drop(executor);
}

#[tokio::test]
async fn a_full_pool_evicts_its_least_recently_used_idle_child() {
    let executor = CapabilityExecutor::new();
    let cap = capability();
    let say = json!({"operation": "say", "text": "x"});
    for n in 0..=super::MAX_CHILDREN_PER_CAPABILITY {
        call(
            &executor,
            &cap,
            say.clone(),
            &caller(&format!("caller-{n}")),
        )
        .await
        .unwrap();
    }
    assert_eq!(
        executor.mcp_children.len(),
        super::MAX_CHILDREN_PER_CAPABILITY,
        "the 17th caller replaced the idlest child instead of growing the pool"
    );
}

#[tokio::test]
async fn unloading_stops_a_child_even_while_a_call_is_in_flight() {
    let executor = CapabilityExecutor::new();
    let cap = capability();
    let say = json!({"operation": "say", "text": "x"});
    call(&executor, &cap, say, &caller("alice")).await.unwrap();
    let lease = executor.mcp_children.hold_for_test("alice");
    executor.stop_unloaded_mcp(&|name| name != cap.name);
    assert_eq!(
        executor.mcp_children.len(),
        0,
        "unload does not wait for a busy child"
    );
    drop(lease);
}

fn ctx_with_generation(generation: u64) -> CapabilityExecutionContext {
    CapabilityExecutionContext {
        mcp_generation: Some(generation),
        ..caller("alice")
    }
}

/// A reload's generation bump never waits for a call that is building its
/// child: the build runs with the map lock released. The call keeps the
/// ordering a reload relies on anyway: it reads the generation again under
/// the lock right before its insert, so having started before the bump, it
/// is refused there and keeps no child.
#[test]
fn a_generation_bump_during_a_start_refuses_that_call() {
    let executor = std::sync::Arc::new(CapabilityExecutor::new());
    let cap = capability();
    let Some(ProcessConfig::Mcp(config)) = cap.providers.process.get("primary") else {
        panic!("not an mcp provider");
    };
    let name = cap.name.clone();
    let refused = executor.mcp_children.acquire(
        &cap,
        config,
        "alice",
        (0, Duration::from_secs(1)),
        // The generation this call read before it reached acquire.
        |current| current == 0,
        || {
            let e = std::sync::Arc::clone(&executor);
            let n = name.clone();
            let bumper = std::thread::spawn(move || e.bump_mcp_generation(&n));
            // With the lock released the bump completes while the build runs.
            let give_up = std::time::Instant::now() + Duration::from_secs(10);
            while !bumper.is_finished() {
                assert!(
                    std::time::Instant::now() < give_up,
                    "the reload's bump waited for a call building its child"
                );
                std::thread::yield_now();
            }
            bumper.join().expect("the bump ends");
            let lookup = |var: &str| std::env::var_os(var);
            CapabilityExecutor::start_mcp(&cap, config, &lookup, &[])
        },
    );
    let stale = |error: &crate::Error| error.to_string().contains("while this call was starting");
    assert!(
        refused.as_ref().err().is_some_and(stale),
        "a call started before the bump was leased a child"
    );
    assert_eq!(executor.mcp_generation(&cap.name), 1);
    let kept = executor.mcp_children.len();
    assert_eq!(kept, 0, "the refused call kept a child");
}

#[tokio::test]
async fn a_call_from_before_an_unload_never_starts_a_child() {
    let executor = CapabilityExecutor::new();
    let cap = capability();
    let say = json!({"operation": "say", "text": "x"});
    // The backend read the generation with the definition, then the unload ran.
    let stale = ctx_with_generation(executor.mcp_generation(&cap.name));
    executor.bump_mcp_generation(&cap.name);
    executor.stop_unloaded_mcp(&|name| name != cap.name);
    let err = call(&executor, &cap, say.clone(), &stale).await;
    assert!(err.is_err(), "a stale call is refused: {err:?}");
    assert_eq!(executor.mcp_children.len(), 0, "and starts no child");
    let fresh = ctx_with_generation(executor.mcp_generation(&cap.name));
    call(&executor, &cap, say, &fresh).await.unwrap();
}

#[tokio::test]
async fn a_late_discard_leaves_a_newer_child_alone() {
    let executor = CapabilityExecutor::new();
    let cap = capability();
    let say = json!({"operation": "say", "text": "x"});
    call(&executor, &cap, say, &caller("alice")).await.unwrap();
    let current = executor.mcp_children.id_for_test(&cap.name);
    executor
        .mcp_children
        .discard_for_test(&cap.name, current + 1000);
    assert_eq!(
        executor.mcp_children.len(),
        1,
        "another child's id removes nothing"
    );
    executor.mcp_children.discard_for_test(&cap.name, current);
    assert_eq!(executor.mcp_children.len(), 0, "its own id removes it");
}

#[tokio::test]
async fn a_changed_provider_timeout_restarts_the_child() {
    let executor = CapabilityExecutor::new();
    let mut cap = capability();
    let say = json!({"operation": "say", "text": "x"});
    let first = call(&executor, &cap, say.clone(), &caller("alice"))
        .await
        .unwrap();
    cap.providers.named.get_mut("primary").unwrap().timeout = 25;
    let second = call(&executor, &cap, say, &caller("alice")).await.unwrap();
    assert_ne!(
        first["pid"], second["pid"],
        "a new timeout starts a new child"
    );
}

#[tokio::test]
async fn a_long_call_does_not_count_as_idle_time() {
    let executor = CapabilityExecutor::new();
    let cap = capability();
    let say = json!({"operation": "say", "text": "x"});
    call(&executor, &cap, say, &caller("alice")).await.unwrap();
    let lease = executor.mcp_children.hold_for_test("alice");
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop(lease);
    executor
        .mcp_children
        .evict(Duration::from_millis(200), &|_| true);
    assert_eq!(
        executor.mcp_children.len(),
        1,
        "idleness counts from when the call ended"
    );
}

#[tokio::test]
async fn an_operation_missing_a_required_parameter_is_refused_before_any_child_starts() {
    let executor = CapabilityExecutor::new();
    let cap = capability();
    let err = call(
        &executor,
        &cap,
        json!({"operation": "get_contract"}),
        &caller("a"),
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(err.contains("needs parameter 'text'"), "{err}");
    assert_eq!(
        executor.mcp_children.len(),
        0,
        "no child was started for it"
    );
    let ok = call(
        &executor,
        &cap,
        json!({"operation": "get_contract", "text": "hi"}),
        &caller("a"),
    )
    .await;
    assert!(ok.is_ok(), "{ok:?}");
}

#[tokio::test]
async fn a_server_that_dies_during_a_wait_ends_it_at_once() {
    let executor = CapabilityExecutor::new();
    let started = std::time::Instant::now();
    let err = call(
        &executor,
        &capability(),
        json!({"operation": "import_die", "binary_path": "/data/x"}),
        &caller("a"),
    )
    .await;
    assert!(err.is_err(), "{err:?}");
    assert!(
        started.elapsed() < Duration::from_secs(6),
        "a dead server is not polled for the whole wait: {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn unloading_one_capability_does_not_refuse_a_call_to_another() {
    let executor = CapabilityExecutor::new();
    let cap = capability();
    let say = json!({"operation": "say", "text": "x"});
    let before = ctx_with_generation(executor.mcp_generation(&cap.name));
    executor.bump_mcp_generation("some_other_capability");
    call(&executor, &cap, say, &before).await.unwrap();
}

/// An env file holding one injected secret, as the executor's overlay.
fn executor_holding(secret: &str) -> (tempfile::TempDir, CapabilityExecutor) {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join(".env");
    crate::gateway::test_helpers::write_owner_only(
        &file,
        format!("CAP_EXEC_TEST_TOKEN={secret}\n"),
    )
    .unwrap();
    let overlay = std::sync::Arc::new(crate::config::EnvOverlay::from_paths(&[file]));
    let env = std::sync::Arc::new(crate::config::LiveEnv::new(
        overlay,
        crate::config::ResolvedEnvFiles::default(),
    ));
    (dir, CapabilityExecutor::new().with_env(env))
}

/// MIK-7870.RELOAD.2 and .3: a call read its definition and generation, then a
/// reload swapped in an EDITED definition of the same capability; the call
/// reaches acquire with the pre-edit generation and is refused, while a call
/// that reads after the reload runs.
#[tokio::test]
async fn a_call_that_read_the_pre_edit_definition_is_refused_after_reload() {
    use crate::capability::CapabilityBackend;

    let dir = tempfile::TempDir::new().unwrap();
    let file = dir.path().join("probe.yaml");
    std::fs::write(&file, capability_yaml()).unwrap();
    let executor = std::sync::Arc::new(CapabilityExecutor::new());
    let backend = CapabilityBackend::new("t", std::sync::Arc::clone(&executor));
    backend
        .load_from_directory(dir.path().to_str().unwrap())
        .await
        .unwrap();

    // The call's read: definition, then generation.
    let stale_def = backend.get("mcp_probe").unwrap();
    let stale = ctx_with_generation(executor.mcp_generation("mcp_probe"));

    // The interleaved reload edits the capability.
    std::fs::write(
        &file,
        capability_yaml().replace("MCP probe.", "MCP probe, edited."),
    )
    .unwrap();
    backend.reload().await.unwrap();

    let say = json!({"operation": "say", "text": "x"});
    let err = call(&executor, &stale_def, say.clone(), &stale)
        .await
        .expect_err("a pre-edit call is refused at acquire");
    assert!(
        err.to_string()
            .contains("changed while this call was starting"),
        "refused by the generation check, not by a failed spawn: {err}"
    );
    assert_eq!(executor.mcp_children.len(), 0, "and starts no child");

    let fresh_def = backend.get("mcp_probe").unwrap();
    let fresh = ctx_with_generation(executor.mcp_generation("mcp_probe"));
    call(&executor, &fresh_def, say, &fresh).await.unwrap();
}

/// MIK-7925: a reload that edits an mcp capability stops its children at once,
/// without another call, as `register_capability` does; a reload that leaves
/// it unchanged keeps them.
#[tokio::test]
async fn reload_stops_an_edited_capabilitys_children_and_keeps_an_unchanged_ones() {
    use crate::capability::CapabilityBackend;

    let dir = tempfile::TempDir::new().unwrap();
    let file = dir.path().join("probe.yaml");
    std::fs::write(&file, capability_yaml()).unwrap();
    let executor = std::sync::Arc::new(CapabilityExecutor::new());
    let backend = CapabilityBackend::new("t", std::sync::Arc::clone(&executor));
    backend
        .load_from_directory(dir.path().to_str().unwrap())
        .await
        .unwrap();
    let def = backend.get("mcp_probe").unwrap();
    let ctx = ctx_with_generation(executor.mcp_generation("mcp_probe"));
    let out = call(
        &executor,
        &def,
        json!({"operation": "say", "text": "x"}),
        &ctx,
    )
    .await
    .unwrap();
    let pid = out["pid"].as_i64().expect("echo reports its pid");

    backend.reload().await.unwrap();
    assert_eq!(
        executor.mcp_children.len(),
        1,
        "an unchanged reload keeps it"
    );

    std::fs::write(
        &file,
        capability_yaml().replace("MCP probe.", "MCP probe, edited."),
    )
    .unwrap();
    backend.reload().await.unwrap();
    assert_eq!(executor.mcp_children.len(), 0, "the edit stops it at once");

    #[cfg(unix)]
    {
        let pid = pid.to_string();
        assert!(
            gone_within(&pid, Duration::from_secs(5)).await,
            "superseded child {pid} still running after 5 s"
        );
    }
    #[cfg(not(unix))]
    let _ = pid;
}

#[path = "mcp_env_tests.rs"]
mod env_tests;

#[path = "mcp_redact_tests.rs"]
mod redact_tests;

#[path = "mcp_wait_tests.rs"]
mod wait_tests;
