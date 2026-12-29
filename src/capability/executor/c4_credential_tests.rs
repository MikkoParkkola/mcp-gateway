// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! C4 / SECRET.1: a capability credential whose variable is set but empty is
//! refused, as `SecretRef::resolve` refuses one, instead of being sent as
//! `Authorization: Bearer ` with nothing after it.

use std::sync::Arc;

use super::super::CapabilityExecutor;
use crate::capability::{AuthConfig, CapabilityExecutionContext};
use crate::config::{EnvOverlay, LiveEnv, ResolvedEnvFiles};

fn executor_with_blank_var() -> (tempfile::TempDir, CapabilityExecutor) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("c4.env");
    crate::gateway::test_helpers::write_owner_only(&path, "MCP_GW_C4_CAP_BLANK=\n")
        .expect("write env file");
    let overlay = EnvOverlay::from_paths(&[path]);
    let env = Arc::new(LiveEnv::new(Arc::new(overlay), ResolvedEnvFiles::default()));
    (dir, CapabilityExecutor::new().with_env(env))
}

#[tokio::test]
async fn empty_capability_credential_refused_in_every_env_form() {
    let (_dir, executor) = executor_with_blank_var();
    for key in [
        "env:MCP_GW_C4_CAP_BLANK",
        "{env.MCP_GW_C4_CAP_BLANK}",
        "MCP_GW_C4_CAP_BLANK",
    ] {
        let auth = AuthConfig {
            key: key.to_string(),
            ..AuthConfig::default()
        };
        let err = executor
            .fetch_credential(&auth, &CapabilityExecutionContext::default())
            .await
            .expect_err("an empty capability credential must be refused");
        assert!(
            err.to_string().contains("MCP_GW_C4_CAP_BLANK"),
            "{key}: the error must name the variable: {err}"
        );
    }
}

/// `keychain:X` decodes an entry the gateway wrote, takes a hand-made one as
/// it is, ends when `security` never answers, and its hint for a missing
/// entry keeps the secret out of the shell's history.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn the_keychain_credential_decodes_ends_and_hints_safely() {
    use base64::Engine as _;
    use std::os::unix::fs::PermissionsExt as _;

    const VALUE: &str = "kc-sentinel-7f3a";
    let dir = tempfile::tempdir().expect("tempdir");
    let coded = base64::engine::general_purpose::STANDARD.encode(VALUE);
    let auth = AuthConfig {
        key: "keychain:mcp-gateway-test-absent".to_owned(),
        ..AuthConfig::default()
    };
    let ask = |case: &str, script: &str| {
        let program = dir.path().join(case);
        std::fs::write(
            &program,
            format!("#!/bin/sh\necho \"$*\" > \"$0.args\"\n{script}\n"),
        )
        .expect("write the script");
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755))
            .expect("make it runnable");
        let started = std::time::Instant::now();
        // Polled to its end on this thread, the one the stand-in is set for.
        let got = crate::config::keychain::security_program::with(&program, || {
            futures::executor::block_on(
                CapabilityExecutor::new()
                    .fetch_credential(&auth, &CapabilityExecutionContext::default()),
            )
        });
        assert!(started.elapsed().as_secs() < 20, "{case}: it waited");
        got
    };
    let ours = ask("ours", &format!("echo 'mcp-gateway:base64:{coded}'"));
    assert_eq!(ours.expect("our entry"), VALUE);
    // By service alone, as ever: users chose their own account names.
    assert_eq!(
        std::fs::read_to_string(dir.path().join("ours.args"))
            .expect("what it was asked")
            .trim_end(),
        "find-generic-password -s mcp-gateway-test-absent -w"
    );
    let typed = ask("typed", "echo typed-by-hand");
    assert_eq!(typed.expect("a hand-made entry"), "typed-by-hand");
    ask("hangs", "exec /bin/sleep 600").expect_err("no answer is no value");
    let hint = ask("missing", "exit 44").expect_err("missing").to_string();
    assert!(!hint.contains("YOUR_SECRET"), "{hint}");
    // A bare `-w` at the very end: anything after it would be the value.
    assert!(
        hint.lines().map(str::trim).any(|line| {
            line.starts_with("security add-generic-password") && line.ends_with(" -w")
        }),
        "no command that ends with -w: {hint}"
    );
    for part in ["127 bytes", "ASCII"] {
        assert!(hint.contains(part), "{part} missing: {hint}");
    }
}

/// An unresolved capability credential names a listed env file that was not
/// found, in every env form, as the config loader's own error does.
#[tokio::test]
async fn unresolved_capability_credential_names_the_absent_env_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let absent = dir.path().join("absent-cap.env");
    let overlay = EnvOverlay::from_paths(std::slice::from_ref(&absent));
    let env = Arc::new(LiveEnv::new(Arc::new(overlay), ResolvedEnvFiles::default()));
    let executor = CapabilityExecutor::new().with_env(env);
    for key in [
        "env:MCP_GW_C4_CAP_MISSING",
        "{env.MCP_GW_C4_CAP_MISSING}",
        "MCP_GW_C4_CAP_MISSING",
    ] {
        let auth = AuthConfig {
            key: key.to_string(),
            ..AuthConfig::default()
        };
        let err = executor
            .fetch_credential(&auth, &CapabilityExecutionContext::default())
            .await
            .expect_err("an unset capability credential must be refused");
        assert!(
            err.to_string().contains(&absent.display().to_string()),
            "{key}: the error must name the absent env file: {err}"
        );
    }
}

/// C9 leaves capability YAMLs out of the `file:` secret grammar: a third-party
/// capability must not read an arbitrary gateway-owned file and send it
/// upstream. The capability `file:` keeps its own `path.json:field` meaning.
#[tokio::test]
async fn capability_file_ref_stays_literal() {
    let (dir, executor) = executor_with_blank_var();
    let json = dir.path().join("cred.json");
    crate::gateway::test_helpers::write_owner_only(&json, r#"{"token":"c9-field"}"#)
        .expect("write json");
    let fetch = |key: String| {
        let auth = AuthConfig {
            key,
            ..AuthConfig::default()
        };
        let executor = &executor;
        async move {
            executor
                .fetch_credential(&auth, &CapabilityExecutionContext::default())
                .await
        }
    };
    assert_eq!(
        fetch(format!("file:{}:token", json.display()))
            .await
            .unwrap(),
        "c9-field",
        "the capability grammar extracts a JSON field"
    );
    let whole = fetch("file:/etc/passwd".to_string())
        .await
        .expect_err("a whole-file secret is not a capability credential");
    assert!(
        whole.to_string().contains("Invalid file credential format"),
        "{whole}"
    );
}

/// F18 R3: a capability `file:` credential other users can read is refused on
/// the call that uses it; an owner-only one resolves.
// Unix-only: asserts POSIX mode bits; Windows has no mode bits (owner-only comes from DACLs).
#[cfg(unix)]
#[tokio::test]
async fn capability_file_credential_world_readable_refused() {
    use std::os::unix::fs::PermissionsExt as _;
    let (dir, executor) = executor_with_blank_var();
    let json = dir.path().join("cred.json");
    std::fs::write(&json, r#"{"token":"f18-field"}"#).expect("write json");
    std::fs::set_permissions(&json, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    let auth = AuthConfig {
        key: format!("file:{}:token", json.display()),
        ..AuthConfig::default()
    };
    let err = executor
        .fetch_credential(&auth, &CapabilityExecutionContext::default())
        .await
        .expect_err("a 0644 credential file is refused");
    let msg = err.to_string();
    assert!(
        msg.contains("credential file") && msg.contains("0644"),
        "{msg}"
    );
    assert!(!msg.contains("f18-field"), "{msg}");

    std::fs::set_permissions(&json, std::fs::Permissions::from_mode(0o640)).expect("chmod");
    let group = executor
        .fetch_credential(&auth, &CapabilityExecutionContext::default())
        .await
        .expect_err("an owned group-readable credential file is refused");
    assert!(group.to_string().contains("lets group"), "{group}");

    std::fs::set_permissions(&json, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let value = executor
        .fetch_credential(&auth, &CapabilityExecutionContext::default())
        .await
        .expect("an owner-only credential file resolves");
    assert_eq!(value, "f18-field");
}
