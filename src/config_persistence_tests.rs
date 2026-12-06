// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Unit tests for `config_persistence` (moved from `config_persistence.rs`).

use super::*;

#[test]
fn load_existing_or_default_returns_default_when_missing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("missing.yaml");

    let config = load_existing_or_default(&path).unwrap();

    assert!(config.backends.is_empty());
}

#[test]
// POSIX mode bits: asserts 0600 owner-only; Windows enforces owner-only through DACLs (win_acl).
#[cfg(unix)]
fn a_written_config_is_not_readable_by_other_users() {
    // A config can hold a bearer token and API keys. Loopback isolates
    // machines, not users, so another account on the same host can already
    // reach the port; it must not also be able to read the credential.
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("gateway.yaml");
    crate::gateway::test_helpers::write_config_fixture(&path, &Config::default()).expect("write");

    let mode = std::fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "config wrote mode {mode:o}, expected 600");
}

#[test]
// POSIX mode bits: asserts 0600 owner-only; Windows enforces owner-only through DACLs (win_acl).
#[cfg(unix)]
fn the_scratch_file_is_not_readable_by_other_users_either() {
    // The scratch file exists next to the config for the duration of the
    // write. Creating it at the umask and tightening the final file after
    // the rename leaves exactly the window this is meant to close.
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("gateway.yaml");
    let (file, scratch) = create_scratch_exclusive(&path, 1).expect("scratch");
    let mode = file.metadata().expect("stat").permissions().mode() & 0o777;
    let _ = std::fs::remove_file(&scratch);
    assert_eq!(mode, 0o600, "scratch wrote mode {mode:o}, expected 600");
}

#[test]
fn write_config_persists_yaml() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gateway.yaml");
    let config = Config::default();

    crate::gateway::test_helpers::write_config_fixture(&path, &config).unwrap();

    assert!(path.exists());
    let loaded = Config::load(Some(&path)).unwrap();
    assert_eq!(loaded.backends.len(), config.backends.len());
}

/// The temp file used by an atomic config write must be unique per call.
/// A shared `<config>.tmp` lets two concurrent writers clobber each other:
/// one renames the other's bytes into place and reports its own edit saved.
/// Every platform writes through a scratch file and renames it into place.
///
/// Windows used to write the config in place, so a crash mid-write left a
/// truncated config behind — on the one platform no test covered. This
/// asserts the observable half of the unified path: the scratch file is
/// gone, the config parses, and nothing extra is left in the directory.
#[test]
fn a_config_write_leaves_no_scratch_file_on_any_platform() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gateway.yaml");

    crate::gateway::test_helpers::write_config_fixture(&path, &Config::default()).unwrap();

    assert!(Config::load(Some(&path)).is_ok(), "config is not parseable");
    let leftovers: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|entry| entry.ok().map(|e| e.file_name()))
        // The lock sidecar stays by design (MIK-8042): never deleted.
        .filter(|name| name != "gateway.yaml" && name != ".gateway.yaml.lock")
        .collect();
    assert!(
        leftovers.is_empty(),
        "the write left scratch files next to the config: {leftovers:?}"
    );
}

/// A rename that fails for a reason another process can stop causing is
/// retried; one that cannot succeed is reported immediately.
#[test]
fn only_transient_rename_errors_are_retried() {
    assert!(
        is_transient(&std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
        "a sharing violation would be reported as a permanent failure"
    );
    assert!(
        !is_transient(&std::io::Error::from(std::io::ErrorKind::NotFound)),
        "a missing scratch file would be retried until the attempts ran out"
    );
}

/// The write path runs on an async executor worker while the reload lock is
/// held. Parking that thread stalls unrelated requests and lengthens the
/// hold that the busy bound exists to cap, so no sleep may creep back in.
#[test]
fn the_write_path_never_parks_the_thread_it_runs_on() {
    // Split so this needle does not match the line that defines it.
    let needle = concat!("thread::", "sleep");
    let source = concat!(
        include_str!("config_persistence.rs"),
        include_str!("config_persistence_scratch.rs"),
        include_str!("config_persistence_atomic.rs")
    );
    let sleeps: Vec<&str> = source
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with("//"))
        .filter(|line| line.contains(needle))
        .collect();
    assert!(
        sleeps.is_empty(),
        "the config write path blocks its executor thread: {sleeps:?}"
    );
}

/// DUPC-7.PR7.8 (T16): the shared writer syncs the scratch file and never a
/// directory (a directory fsync that fails after a committed rename would
/// report the save as lost), while the grant journal keeps both of its own
/// directory syncs.
#[test]
fn the_shared_writer_syncs_no_directory_and_the_journal_keeps_its_two() {
    let code = |source: &'static str| -> Vec<&'static str> {
        source
            .lines()
            .map(str::trim)
            // The test modules sit at the file's end; a test-only item above
            // them (a `#[cfg(all(test, ...))]` helper) is still scanned.
            .take_while(|line| !line.starts_with("mod "))
            .filter(|line| !line.starts_with("//"))
            .collect()
    };
    let writer = code(include_str!("config_persistence_atomic.rs"));
    let syncs: Vec<&str> = writer
        .iter()
        .copied()
        .filter(|l| l.contains("sync_all") || l.contains("sync_data") || l.contains("sync_dir"))
        .collect();
    assert_eq!(syncs.len(), 1, "one scratch sync only: {syncs:?}");
    assert!(
        !writer.iter().any(|l| l.contains(".parent()")),
        "the writer opens the parent directory"
    );
    // The ACL probe opens the target without waiting (a FIFO swapped in after
    // the stat must not block a save), so no plain blocking open may return.
    assert!(
        !writer.iter().any(|l| l.contains("File::open(")),
        "the writer opens a file with a blocking open"
    );
    let journal = include_str!("identity_grants/journal.rs");
    let calls = journal
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with("//") && !l.starts_with("fn sync_dir"))
        .filter(|l| l.contains("sync_dir("))
        .count();
    assert_eq!(calls, 2, "the grant journal lost a directory sync");
}

#[test]
fn a_scratch_name_already_in_use_is_never_claimed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gateway.yaml");
    let taken = scratch_candidate(&path, 7);
    std::fs::write(&taken, b"another writer's bytes").unwrap();

    let (_file, chosen) = create_scratch_exclusive(&path, 7).unwrap();

    assert_ne!(
        chosen, taken,
        "the write claimed a scratch file another writer already held"
    );
    assert_eq!(
        std::fs::read(&taken).unwrap(),
        b"another writer's bytes",
        "the write truncated another writer's scratch file"
    );
}

/// Exhausting every candidate must fail rather than reuse a live name.
#[test]
fn a_write_fails_when_every_scratch_name_is_taken() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gateway.yaml");
    for seed in 0..SCRATCH_ATTEMPTS {
        std::fs::write(scratch_candidate(&path, seed), b"held").unwrap();
    }

    let error = create_scratch_exclusive(&path, 0).unwrap_err();

    assert!(
        error.contains("were all in use"),
        "exhaustion is not distinguishable from an I/O failure: {error}"
    );
}

#[test]
fn each_config_write_gets_its_own_temp_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gateway.yaml");

    let (_first_handle, first) = create_scratch_exclusive(&path, next_scratch_seed()).unwrap();
    let (_second_handle, second) = create_scratch_exclusive(&path, next_scratch_seed()).unwrap();

    assert_ne!(
        first, second,
        "two writers shared one temp path, so either can overwrite the other"
    );
    for tmp in [&first, &second] {
        assert_eq!(tmp.parent(), path.parent(), "temp file left its directory");
    }
}

/// Concurrent writers must each either persist their own bytes or fail
/// honestly, and the file left behind must be exactly one writer's config.
/// Against a shared scratch path one writer's rename finds the file already
/// renamed away and fails with "Failed to replace config file", and the
/// bytes that land can belong to a writer that reported success elsewhere.
#[test]
fn concurrent_config_writes_do_not_lose_the_temp_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gateway.yaml");

    // Each writer's config is distinguishable, so the assertion below can
    // tell "one writer won" from "the file is a mix of two writers".
    let config_for = |writer: usize| {
        let mut config = Config::default();
        config.backends.insert(
            format!("writer-{writer}"),
            crate::config::BackendConfig {
                transport: crate::config::TransportConfig::Http {
                    http_url: "http://127.0.0.1:9/mcp".to_string(),
                    streamable_http: Some(false),
                    protocol_version: None,
                },
                ..crate::config::BackendConfig::default()
            },
        );
        config
    };

    for _ in 0..40 {
        let errors: Vec<String> = std::thread::scope(|scope| {
            let path = &path;
            let config_for = &config_for;
            let handles: Vec<_> = (0..8)
                .map(|writer| {
                    scope.spawn(move || {
                        crate::gateway::test_helpers::write_config_fixture(
                            path,
                            &config_for(writer),
                        )
                    })
                })
                .collect();
            handles
                .into_iter()
                .filter_map(|h| h.join().unwrap().err())
                .collect()
        });

        assert!(
            errors.is_empty(),
            "concurrent writers collided on the scratch file: {errors:?}"
        );

        let loaded = Config::load(Some(&path)).expect("config left unparseable");
        let names: Vec<&String> = loaded.backends.keys().collect();
        assert_eq!(
            names.len(),
            1,
            "persisted config is not any single writer's: {names:?}"
        );
        assert!(
            names[0].starts_with("writer-"),
            "persisted config is not any single writer's: {names:?}"
        );
    }

    let leftovers: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.file_name()))
        // The lock sidecar stays by design (MIK-8042): never deleted.
        .filter(|name| name != "gateway.yaml" && name != ".gateway.yaml.lock")
        .collect();
    assert!(
        leftovers.is_empty(),
        "scratch files were left next to the config: {leftovers:?}"
    );
}

#[test]
fn write_config_rejects_invalid_config() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gateway.yaml");
    let mut config = Config::default();
    config.backends.insert(
        "invalid_backend".to_string(),
        crate::config::BackendConfig {
            transport: crate::config::TransportConfig::Http {
                http_url: "not a url".to_string(),
                streamable_http: Some(false),
                protocol_version: None,
            },
            ..crate::config::BackendConfig::default()
        },
    );

    let result = crate::gateway::test_helpers::write_config_fixture(&path, &config);

    assert!(matches!(result, Err(msg) if msg.contains("Failed to validate config")));
    assert!(!path.exists());
}

/// A config edit must not turn secret *references* into secret *values* on
/// disk. The read-modify-write helpers behind `mcp-gateway add` and the
/// admin UI load the file, apply one change, and serialise the whole
/// struct back — so anything the loader resolved in memory is written out
/// in plaintext, into a file an operator keeps in version control.
#[test]
fn a_config_rewrite_keeps_secret_references_unresolved() {
    let dir = tempfile::tempdir().expect("tempdir");
    let env_path = dir.path().join("secrets.env");
    crate::gateway::test_helpers::write_owner_only(
        &env_path,
        "FALSIFIER_TOKEN=tok-must-not-land\nFALSIFIER_HEADER=hdr-must-not-land\n",
    )
    .expect("write env file");
    let path = dir.path().join("config.yaml");
    crate::gateway::test_helpers::write_owner_only(
        &path,
        format!(
            "env_files:\n  - {}\nsecurity:\n  transparency_log:\n    enabled: true\nauth:\n  enabled: true\n  bearer_token: env:FALSIFIER_TOKEN\nbackends:\n  demo:\n    http_url: https://example.invalid/mcp\n    headers:\n      Authorization: \"Bearer ${{FALSIFIER_HEADER}}\"\n",
            env_path.display()
        ),
    )
    .expect("write config");

    let mut config = load_existing_or_default(&path).expect("config loads");
    config.server.port = 9191;
    crate::gateway::test_helpers::write_config_fixture(&path, &config).expect("rewrite the config");

    let written = std::fs::read_to_string(&path).expect("read the config back");
    assert!(
        !written.contains("tok-must-not-land"),
        "the bearer token was written in plaintext:\n{written}"
    );
    assert!(
        !written.contains("hdr-must-not-land"),
        "the expanded header was written in plaintext:\n{written}"
    );
    assert!(
        written.contains("env:FALSIFIER_TOKEN"),
        "the reference must survive the rewrite:\n{written}"
    );
}

#[test]
#[cfg(windows)]
fn a_written_config_is_owner_only_even_in_an_open_directory() {
    // WT-ASSERT 1718-W1: the scratch file is created private, so the rename
    // hands the config an owner-only DACL, not the directory's.
    use crate::private_fs::test_support::{assert_owner_only, everyone_full_dir};

    let dir = everyone_full_dir("1718-W1");
    let path = dir.path().join("gateway.yaml");

    crate::gateway::test_helpers::write_config_text_fixture(&path, "server:\n  port: 1\n")
        .expect("write");

    // Relies on `create_file_private(.., Share::Exclusive)`: owner-only from creation, not repaired after.
    assert_owner_only("1718-W1", &path, false);
}

/// Both CLI writers load the file again under the lock and refuse one that
/// exists but no longer loads (it changed after the command loaded it),
/// with or without `--force`; a missing file is still created.
#[test]
fn a_cli_write_refuses_a_config_that_no_longer_loads() {
    const BROKEN: &str = "backends: 5\n";
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("gateway.yaml");
    crate::gateway::test_helpers::write_owner_only(&path, BROKEN).expect("write");
    let config = Config::default();
    for (name, result) in [
        (
            "preserving",
            plan_config(&path, crate::config_persistence::CommentLoss::Refuse, |c| {
                *c = config.clone();
                Ok(crate::cli_support::SecretPlan::none())
            })
            .and_then(ConfigPlan::apply)
            .map(drop),
        ),
        (
            "--force",
            crate::gateway::test_helpers::write_config_fixture(&path, &config),
        ),
    ] {
        let error = result.expect_err(name);
        assert!(error.starts_with("Failed to load"), "{name}: {error}");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            BROKEN,
            "{name}"
        );
    }
    let missing = dir.path().join("new.yaml");
    plan_config(
        &missing,
        crate::config_persistence::CommentLoss::Refuse,
        |c| {
            *c = config.clone();
            Ok(crate::cli_support::SecretPlan::none())
        },
    )
    .and_then(ConfigPlan::apply)
    .map(drop)
    .expect("a missing file is created");
    assert!(missing.exists());
}

/// MIK-8153: a write through a symlinked config updates its target and keeps
/// the link; replacing the link would detach the config from its target.
#[cfg(unix)]
#[test]
fn a_write_through_a_symlinked_config_keeps_the_link() {
    let dir = tempfile::tempdir().expect("tempdir");
    let target = dir.path().join("real.yaml");
    crate::gateway::test_helpers::write_owner_only(&target, "backends: {}\n").expect("config");
    let link = dir.path().join("gateway.yaml");
    std::os::unix::fs::symlink(&target, &link).expect("link");
    let mut config = load_existing_or_default(&link).expect("load");
    let backend = crate::yaml::from_str("command: echo\n").expect("backend");
    config.backends.insert("b".into(), backend);

    plan_config(&link, crate::config_persistence::CommentLoss::Refuse, |c| {
        *c = config.clone();
        Ok(crate::cli_support::SecretPlan::none())
    })
    .and_then(ConfigPlan::apply)
    .map(drop)
    .expect("write");

    let kind = std::fs::symlink_metadata(&link).expect("stat").file_type();
    assert!(kind.is_symlink(), "the link is kept");
    let written = std::fs::read_to_string(&target).expect("read");
    assert!(
        written.contains("b:"),
        "the target holds the write:\n{written}"
    );
}

/// E-link-follow: the public text writer resolves a symlinked path before it
/// saves, so the new text lands in the file the link names and the link
/// itself stays in place.
#[cfg(unix)]
#[test]
fn the_public_text_writer_saves_through_a_link() {
    let dir = tempfile::tempdir().expect("tempdir");
    let named = dir.path().join("named.json");
    std::fs::write(&named, "old\n").expect("named file");
    let link = dir.path().join("link.json");
    std::os::unix::fs::symlink(&named, &link).expect("link");

    write_text_atomic(&link, "new\n").expect("save through the link");

    let kind = std::fs::symlink_metadata(&link).expect("lstat").file_type();
    assert!(kind.is_symlink(), "E-link-follow: the link is still a link");
    let saved = std::fs::read_to_string(&named).expect("read the named file");
    assert_eq!(
        saved, "new\n",
        "E-link-follow: the named file holds the new text"
    );
}

/// E-link-replace: below the configured path's resolution, the text writer
/// swaps away a link standing at the path it was handed and never writes
/// through it, so a link planted after the resolve cannot redirect the save.
#[cfg(unix)]
#[test]
fn the_text_writer_replaces_a_link_at_its_own_path() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().expect("tempdir");
    let sentinel = dir.path().join("elsewhere.yaml");
    std::fs::write(&sentinel, "untouched\n").expect("sentinel");
    let at = dir.path().join("gateway.yaml");
    std::os::unix::fs::symlink(&sentinel, &at).expect("link");

    write_yaml_at(&at, "replaced\n").expect("write");

    let meta = std::fs::symlink_metadata(&at).expect("stat");
    assert!(
        meta.file_type().is_file(),
        "E-link-replace: a regular file now stands at the path"
    );
    assert_eq!(
        meta.permissions().mode() & 0o777,
        0o600,
        "E-link-replace: owner-only"
    );
    assert_eq!(std::fs::read_to_string(&at).expect("read"), "replaced\n");
    assert_eq!(
        std::fs::read_to_string(&sentinel).expect("read sentinel"),
        "untouched\n",
        "E-link-replace: the link's old target was not written"
    );
}

/// MIK-8029: `text` spliced with `edit`'s change to the config it loads as.
fn spliced(text: &str, edit: impl FnOnce(&mut Config)) -> String {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("gateway.yaml");
    crate::gateway::test_helpers::write_owner_only(&path, text).expect("write");
    let (before, read) = Config::load_literal_with_text(&path).expect("load");
    assert_eq!(
        read.expose_str(),
        text,
        "the loader hands back the file's own bytes"
    );
    let mut config = before.clone();
    edit(&mut config);
    splice::with_backends_edited(read.expose_str(), &before, &config, Splice::One).expect("spliced")
}

/// A file whose first line ends `\n` and whose other lines end `\r\n`.
const MIXED: &str = "backends:\n  a:\n    command: x\r\n  b:\r\n    command: y\r\n";

fn backend(yaml: &str) -> crate::config::BackendConfig {
    crate::yaml::from_str(yaml).expect("backend")
}

/// `MIK-8029.EOL.1`: editing one field leaves every other line's ending as it
/// was, and the edited line keeps its own.
#[test]
fn an_edit_keeps_every_line_ending_of_a_mixed_file() {
    let out = spliced(MIXED, |c| {
        c.backends.insert("b".into(), backend("command: z\n"));
    });
    assert_eq!(out, MIXED.replace("command: y", "command: z"));
}

/// `MIK-8029.EOL.2`: a removal keeps the other lines' endings.
#[test]
fn a_removal_keeps_every_other_line_ending_of_a_mixed_file() {
    let out = spliced(MIXED, |c| {
        c.backends.remove("a");
    });
    assert_eq!(out, "backends:\n  b:\r\n    command: y\r\n");
}

/// `MIK-8029.EOL.2/3`: an addition keeps the file's bytes and its new lines
/// take the ending of the line they follow.
#[test]
fn an_addition_keeps_a_mixed_file_and_follows_its_last_ending() {
    let out = spliced(MIXED, |c| {
        c.backends.insert("c".into(), backend("command: w\n"));
    });
    assert!(out.starts_with(MIXED), "{out:?}");
    let added = &out[MIXED.len()..];
    assert!(
        !added.is_empty() && added.split_inclusive('\n').all(|l| l.ends_with("\r\n")),
        "{added:?}"
    );
}

/// `MIK-8029.EOL.4`: a file with no final line break keeps none.
#[test]
fn a_file_without_a_final_line_break_keeps_none() {
    let out = spliced("backends:\n  a:\n    command: x", |c| {
        c.backends.insert("a".into(), backend("command: z\n"));
    });
    assert_eq!(out, "backends:\n  a:\n    command: z");
}

/// `MIK-8029.EOL.1`: two edits in one entry leave the untouched line between
/// them with its own ending.
#[test]
fn a_line_between_two_edits_keeps_its_ending() {
    let text = "backends:\n  a:\n    description: one\n    enabled: true\r\n    command: x\n";
    let out = spliced(text, |c| {
        c.backends.insert(
            "a".into(),
            backend("description: two\nenabled: true\ncommand: y\n"),
        );
    });
    assert_eq!(
        out,
        text.replace("one", "two")
            .replace("command: x", "command: y")
    );
}

/// `MIK-8029.EOL.4`: an addition to a file with no final line break breaks
/// the old last line and leaves the new last line unbroken.
#[test]
fn an_addition_to_an_unbroken_last_line_breaks_it() {
    let text = "backends:\n  a:\n    command: x";
    let out = spliced(text, |c| {
        c.backends.insert("b".into(), backend("command: y\n"));
    });
    assert!(
        out.starts_with("backends:\n  a:\n    command: x\n"),
        "{out:?}"
    );
    assert!(out.contains("  b:") && !out.ends_with('\n'), "{out:?}");
}

/// A lone `\r` ending the file belongs to its last line, which the edit
/// leaves alone.
#[test]
fn a_lone_carriage_return_at_the_end_is_kept() {
    let text = "backends:\n  a:\n    command: x\n# kept\r";
    let out = spliced(text, |c| {
        c.backends.insert("a".into(), backend("command: z\n"));
    });
    assert_eq!(out, "backends:\n  a:\n    command: z\n# kept\r");
}

/// MIK-8029: the first backend added to a `\r\n` file with no `backends:`
/// key ends its new lines `\r\n`, and no line gains a second `\r`.
#[test]
fn a_first_backend_in_a_crlf_file_follows_its_endings() {
    let text = "# mine\r\n";
    let out = spliced(text, |c| {
        c.backends.insert("b".into(), backend("command: y\n"));
    });
    assert!(out.starts_with(text) && !out.contains("\r\r"), "{out:?}");
    let added = &out[text.len()..];
    assert!(
        added.split_inclusive('\n').all(|l| l.ends_with("\r\n")),
        "{added:?}"
    );
}

/// MIK-8029: an untouched line whose text repeats an edited one (`TOKEN: y`
/// under `headers` after `env`'s `TOKEN` became `y`) keeps its own ending.
#[test]
fn a_repeated_untouched_line_keeps_its_own_ending() {
    let text = "backends:\n  a:\n    http_url: \"http://127.0.0.1:9/mcp\"\n    env:\n      TOKEN: x\n    headers:\n      TOKEN: y\r\n    description: one\n";
    let out = spliced(text, |c| {
        let a = c.backends.get_mut("a").expect("a");
        a.env.insert("TOKEN".into(), "y".into());
        a.description = "two".into();
    });
    assert_eq!(
        out,
        text.replace("TOKEN: x", "TOKEN: y").replace("one", "two")
    );
}

/// MIK-8029: two adjacent edited fields each keep their own ending.
#[test]
fn adjacent_edited_fields_keep_their_own_endings() {
    let text = "backends:\n  a:\n    description: one\n    command: x\r\n";
    let out = spliced(text, |c| {
        c.backends
            .insert("a".into(), backend("description: two\ncommand: y\n"));
    });
    assert_eq!(
        out,
        "backends:\n  a:\n    description: two\n    command: y\r\n"
    );
}

/// `MIK-8029.EOL.4`: removing the entry that ends an unbroken file leaves
/// the new last line unbroken too.
#[test]
fn a_removal_at_an_unbroken_end_keeps_it_unbroken() {
    let out = spliced(
        "backends:\n  a:\n    command: x\n  b:\n    command: y",
        |c| {
            c.backends.remove("b");
        },
    );
    assert_eq!(out, "backends:\n  a:\n    command: x");
}

#[test]
fn a_file_changed_since_it_was_loaded_is_not_spliced() {
    use super::splice::with_backend_edited;
    let config_of = |yaml: &str| crate::yaml::from_str::<Config>(yaml).expect("config");
    let before = config_of("backends: {}\n");
    let config = config_of("backends:\n  new:\n    command: echo\n");
    assert!(
        with_backend_edited("backends: {}\n", &before, &config, "new").is_some(),
        "the unchanged file is spliced"
    );
    // Another writer added `other` after `before` was loaded: the edit
    // would write a config nobody validated.
    let changed = "backends:\n  other:\n    command: x\n";
    assert_eq!(with_backend_edited(changed, &before, &config, "new"), None);
}

/// MIK-8425: the full-rewrite URL writer's exact output, recorded with the
/// current YAML backend, so a backend swap that changes a written byte fails
/// here. One backend only: `backends` is a hash map, and a map with one entry
/// has no order to vary. The fixture was recorded with the default features,
/// and two of them add config sections to the output (`cost_governance`,
/// `security.firewall`), so the comparison runs only when both are on. Each
/// render goes through `render`, the full-rewrite path, which pins each
/// unswitched feature off before it serialises, so the bytes are the ones a
/// rewrite puts on disk.
#[cfg(all(feature = "cost-governance", feature = "firewall"))]
fn url_render_report() -> String {
    let mut config = Config::default();
    let backend =
        crate::yaml::from_str("http_url: https://api.example.test/mcp\n").expect("backend");
    config.backends.insert("svc".to_owned(), backend);
    // Through the writer's own entry point: no file before, so no splice, and
    // Rewrite, so the whole config is serialised as a rewrite does.
    let written = |text: Option<&str>| {
        let path = std::path::Path::new("gateway.yaml");
        render(path, None, text, &config, CommentLoss::Rewrite, Splice::One)
            .expect("the writer renders")
            .expect("a full rewrite writes")
            .0
    };
    let fresh = written(None);
    let aliased = written(Some(
        "backends:\n  svc:\n    http_url: https://api.example.test/mcp\n",
    ));
    format!("== fresh\n{fresh}== keeps-http_url\n{aliased}")
}

#[cfg(all(feature = "cost-governance", feature = "firewall"))]
#[test]
fn the_url_writer_renders_exactly_as_recorded() {
    let golden = include_str!("../tests/fixtures/mik_8425_yaml/url_render.txt");
    assert_eq!(url_render_report(), golden);
}

#[cfg(all(feature = "cost-governance", feature = "firewall"))]
#[test]
#[ignore = "records tests/fixtures/mik_8425_yaml/url_render.txt; run with --ignored --nocapture"]
fn record_url_render_golden() {
    print!(
        "----- BEGIN url_render.txt -----\n{}----- END url_render.txt -----\n",
        url_render_report()
    );
}

/// Under `Refuse` an existing comment-free file the
/// splice cannot edit (flow-style `backends`) is refused, not re-serialised:
/// the message says its layout would change, names `--force`, quotes no file
/// text, and the file is byte-identical.
#[test]
fn refuse_turns_down_a_comment_free_edit_it_cannot_make_in_place() {
    const FLOW: &str = "server: {port: 39401}\nbackends: {alpha: {command: x-cmd}}\n";
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("gateway.yaml");
    crate::gateway::test_helpers::write_owner_only(&path, FLOW).expect("write");
    let error = plan_config(&path, CommentLoss::Refuse, |c| {
        c.backends.get_mut("alpha").expect("alpha").description = "new".into();
        Ok(crate::cli_support::SecretPlan::none())
    })
    .and_then(ConfigPlan::apply)
    .expect_err("refused");
    assert!(error.starts_with("Not saved:"), "{error}");
    assert!(
        error.contains("layout") && error.contains("--force"),
        "{error}"
    );
    assert!(!error.contains("x-cmd"), "quotes the file: {error}");
    assert_eq!(std::fs::read_to_string(&path).expect("read"), FLOW);
}

/// `Rewrite` (`--force`) still rewrites the same file.
#[test]
fn rewrite_still_rewrites_a_file_it_cannot_edit_in_place() {
    const FLOW: &str = "server: {port: 39401}\nbackends: {alpha: {command: x-cmd}}\n";
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("gateway.yaml");
    crate::gateway::test_helpers::write_owner_only(&path, FLOW).expect("write");
    plan_config(&path, CommentLoss::Rewrite, |c| {
        c.backends.get_mut("alpha").expect("alpha").description = "new".into();
        Ok(crate::cli_support::SecretPlan::none())
    })
    .and_then(ConfigPlan::apply)
    .expect("rewritten");
    let config = Config::load_literal(Some(&path)).expect("loads");
    assert_eq!(config.backends["alpha"].description, "new");
}

/// 4.0.0 removed the two snapshot writers: an embedder writes through
/// `plan_config(..)?.apply()` or `edit_config_text` (or, from async code, the
/// reload module's locked mutation API). Neither name may come back as a
/// public function or as a public re-export, however the source spells it.
#[test]
fn the_snapshot_writers_stay_removed_from_the_public_api() {
    use syn::ext::IdentExt;
    use syn::visit::Visit;

    const REMOVED: [&str; 2] = ["write_config", "write_config_text"];

    // `r#write_config` is the same name.
    fn removed(ident: &syn::Ident) -> bool {
        REMOVED.contains(&ident.unraw().to_string().as_str())
    }

    fn names_removed(tree: &syn::UseTree) -> bool {
        match tree {
            syn::UseTree::Path(p) => names_removed(&p.tree),
            syn::UseTree::Name(n) => removed(&n.ident),
            syn::UseTree::Rename(r) => removed(&r.ident) || removed(&r.rename),
            syn::UseTree::Group(g) => g.items.iter().any(names_removed),
            syn::UseTree::Glob(_) => false,
        }
    }

    struct Public(Vec<String>);
    impl<'ast> Visit<'ast> for Public {
        fn visit_item_fn(&mut self, f: &'ast syn::ItemFn) {
            if matches!(f.vis, syn::Visibility::Public(_)) && removed(&f.sig.ident) {
                self.0.push(format!("pub fn {}", f.sig.ident));
            }
            syn::visit::visit_item_fn(self, f);
        }
        fn visit_impl_item_fn(&mut self, f: &'ast syn::ImplItemFn) {
            if matches!(f.vis, syn::Visibility::Public(_)) && removed(&f.sig.ident) {
                self.0.push(format!("pub method {}", f.sig.ident));
            }
            syn::visit::visit_impl_item_fn(self, f);
        }
        fn visit_item_mod(&mut self, m: &'ast syn::ItemMod) {
            // A function in a private inline module is not public API; a
            // `pub use` of it is caught where it is written.
            if matches!(m.vis, syn::Visibility::Public(_)) {
                syn::visit::visit_item_mod(self, m);
            }
        }
        fn visit_item_use(&mut self, u: &'ast syn::ItemUse) {
            if matches!(u.vis, syn::Visibility::Public(_)) && names_removed(&u.tree) {
                self.0.push("pub use of a removed writer".to_owned());
            }
        }
    }

    let mut dirs = vec![std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
    let mut back = Vec::new();
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).expect("dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).expect("read");
                let file = syn::parse_file(&text).expect("a source file parses");
                let mut found = Public(Vec::new());
                found.visit_file(&file);
                for hit in found.0 {
                    back.push(format!("{}: {hit}", path.display()));
                }
            }
        }
    }
    assert!(
        back.is_empty(),
        "removed writers are public again: {back:?}"
    );
}
