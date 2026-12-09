// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Rows for how a CLI command writes gateway.yaml, in a test-named file so CodeQL skips them.

/// A lock refusal under `--force` is reported as itself: `--force`
/// overrides only the comment check, never another writer's lock (a
/// directory where the lock file goes makes the lock fail at once).
#[test]
fn a_lock_refusal_under_force_is_not_overridden() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("gateway.yaml");
    mcp_gateway::gateway::test_helpers::write_owner_only(&path, "backends: {}\n")
        .expect("write");
    std::fs::create_dir(dir.path().join(".gateway.yaml.lock")).expect("dir in the way");
    let error = super::write(&path, super::CommentLoss::Rewrite, |_| {
        Ok(super::SecretPlan::none())
    })
    .expect_err("fails");
    assert!(error.starts_with("Not saved: cannot lock"), "{error}");
    assert_eq!(
        std::fs::read_to_string(&path).expect("read"),
        "backends: {}\n"
    );
}

/// A failure under `--force` comes back as that failure, not as a comment
/// warning over a rewrite (a directory where the file goes fails the
/// load under the lock on every platform).
#[test]
fn an_io_failure_under_force_is_reported_as_itself() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("gateway.yaml");
    std::fs::create_dir(&path).expect("dir in the way");
    let error = super::write(&path, super::CommentLoss::Rewrite, |_| {
        Ok(super::SecretPlan::none())
    })
    .expect_err("fails");
    assert!(error.starts_with("Failed to load"), "{error}");
}

/// The CLI writes gateway.yaml only through the locked editors
/// (`plan_config`, `edit_config_text`), never from a snapshot.
#[test]
fn the_cli_writes_only_through_the_locked_editors() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = vec![root.join("src/main.rs")];
    let mut dirs = vec![root.join("src/commands"), root.join("src/cli")];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).expect("dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                dirs.push(path);
            } else {
                files.push(path);
            }
        }
    }
    let mut found = Vec::new();
    for path in files {
        let name = path
            .strip_prefix(root)
            .expect("under root")
            .display()
            .to_string();
        if name.ends_with("_tests.rs") || path.extension().is_none_or(|e| e != "rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path)
            .expect("read")
            .replace("\r\n", "\n");
        for call in direct_write_calls(&text) {
            found.push(format!("{name}:{call}"));
        }
    }
    assert!(found.is_empty(), "{found:?}");
}

/// Each unlocked config write in a file's production code: every
/// `#[cfg(test)]` item is left out by its own extent, wherever it sits.
fn direct_write_calls(text: &str) -> Vec<&'static str> {
    let code = crate::test_source_text::production_text(text);
    let mut found = Vec::new();
    for call in ["write_config(", "write_config_text("] {
        let calls = code
            .match_indices(call)
            .filter(|(at, _)| !code[..*at].ends_with(|c: char| c == '_' || c.is_alphanumeric()))
            .filter(|(at, _)| !code[..*at].ends_with("fn "))
            .count();
        found.extend(std::iter::repeat_n(call, calls));
    }
    found
}

/// An unlocked write after an early test module is production code and
/// is found.
#[test]
fn a_write_after_an_early_test_module_is_found() {
    let source = "#[cfg(test)]\nmod early {\n    fn t() {}\n}\n\npub fn save(c: &Config) {\n    write_config(c);\n}\n";
    assert_eq!(direct_write_calls(source), ["write_config("]);
}

/// `upgrade`'s text rewrite overlapping a gateway's locked
/// mutation reads the file under the lock, so both changes survive.
#[tokio::test]
async fn upgrade_racing_a_gateway_mutation_keeps_both_changes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("gateway.yaml");
    mcp_gateway::gateway::test_helpers::write_owner_only(
        &path,
        "backends:\n  a:\n    http_url: \"https://a.example.test/mcp\"\n",
    )
    .expect("write");
    let at = path.clone();
    let mutated = mcp_gateway::config_reload::mutate_config_and_reload(&path, None, |config| {
        let queued = mcp_gateway::gateway::test_helpers::when_waiting_for_config_lock(&at);
        let upgrade = at.clone();
        let cli = std::thread::spawn(move || {
            super::rewrite_url_aliases_in(&upgrade, super::RewriteMode::Apply).map(drop)
        });
        assert!(
            queued
                .recv_timeout(std::time::Duration::from_secs(10))
                .is_ok(),
            "upgrade never waited for the config lock"
        );
        let x = crate::yaml::from_str("command: x\n").expect("backend");
        config.backends.insert("x".into(), x);
        Ok::<_, String>(cli)
    })
    .await;
    let Ok(mcp_gateway::config_reload::ConfigMutation::Applied(cli, _)) = mutated else {
        panic!("mutation not applied");
    };
    cli.join().expect("upgrade thread").expect("upgrade wrote");
    let text = std::fs::read_to_string(&path).expect("read");
    assert!(
        !text.contains("http_url"),
        "upgrade's rewrite was lost: {text}"
    );
    let config = mcp_gateway::config::Config::load_literal(Some(&path)).expect("loads");
    assert!(
        config.backends.contains_key("x"),
        "the mutation was lost: {text}"
    );
}
