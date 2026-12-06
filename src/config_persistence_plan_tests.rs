// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Rows D5, D11, D17 and D20 of the plan-then-apply design: a plan works out a write under the config lock and writes
//! nothing; apply writes exactly what was planned, under the same hold.

use std::path::{Path, PathBuf};
use std::time::Duration;

use super::plan::plan_text;
use super::{CommentLoss, plan_config, when_waiting_for_lock};
use crate::cli_support::SecretPlan;
use crate::config::Config;

const AB: &str = "backends:\n  a:\n    command: echo a\n  b:\n    command: echo b\n";

/// A folder holding a gateway.yaml with `text`.
fn holding(text: &str) -> (tempfile::TempDir, PathBuf) {
    let home = tempfile::tempdir().expect("a folder");
    let config = home.path().join("gateway.yaml");
    crate::gateway::test_helpers::write_owner_only(&config, text).expect("the config");
    (home, config)
}

/// The folder's names, leaving out the lock file a first plan creates.
fn names_in(home: &Path) -> Vec<String> {
    let mut found: Vec<String> = std::fs::read_dir(home)
        .expect("read the folder")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| {
            !Path::new(name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("lock"))
        })
        .collect();
    found.sort();
    found
}

/// Every name in the folder, lock files included, with its bytes and modification time.
fn everything_in(home: &Path) -> Vec<(String, Vec<u8>, std::time::SystemTime)> {
    let mut found: Vec<_> = std::fs::read_dir(home)
        .expect("read the folder")
        .map(|entry| {
            let path = entry.expect("an entry").path();
            let meta = std::fs::metadata(&path).expect("meta");
            let name = path
                .file_name()
                .expect("a name")
                .to_string_lossy()
                .into_owned();
            (
                name,
                std::fs::read(&path).unwrap_or_default(),
                meta.modified().expect("an mtime"),
            )
        })
        .collect();
    found.sort_by(|left, right| left.0.cmp(&right.0));
    found
}

/// Adds backend `c`, a copy of `a`.
fn add_c(config: &mut Config) -> Result<SecretPlan, String> {
    let a = config.backends.get("a").cloned().ok_or("no a")?;
    config.backends.insert("c".into(), a);
    Ok(SecretPlan::none())
}

/// Removes backend `b`.
fn drop_b(config: &mut Config) -> Result<SecretPlan, String> {
    config.backends.remove("b").ok_or("no b")?;
    Ok(SecretPlan::none())
}

fn backends(config: &Path) -> Vec<String> {
    let loaded = Config::load_literal_with_text(config).expect("loads").0;
    let mut found: Vec<String> = loaded.backends.keys().cloned().collect();
    found.sort();
    found
}

/// D5, every view field: a removal that drops a comment inside the removed entry names it, and `apply` reports the
/// same lines; an unchanged plan changes, creates, drops and stores nothing.
#[test]
fn d5_the_view_names_what_the_write_would_do() {
    let commented =
        "backends:\n  a:\n    command: echo a\n  b:\n    # b's own note\n    command: echo b\n";
    let (_home, config) = holding(commented);
    let removal = plan_config(&config, CommentLoss::Refuse, drop_b).expect("a plan");
    let view = removal.view().clone();
    assert_eq!(
        view,
        super::PlanView {
            creates: false,
            changes: true,
            dropped_comments: vec!["line 5".to_owned()],
            stored_fields: Vec::new(),
            decided_at_apply: false,
            removed: vec!["b".to_owned()],
            ..super::PlanView::default()
        },
        "the removal's view"
    );
    let applied = removal.apply().expect("applied");
    // From the fixture, not from the plan: b's comment is the file's line 5 (gpt red review r5 sweep).
    assert_eq!(
        applied.dropped,
        ["line 5"],
        "apply reports the line the fixture's comment is on, as the plan named it"
    );

    let unchanged =
        plan_config(&config, CommentLoss::Refuse, |_| Ok(SecretPlan::none())).expect("a plan");
    assert_eq!(
        unchanged.view(),
        &super::PlanView::default(),
        "an unchanged plan does nothing"
    );
}

/// D5: an added, a removed and an unchanged backend: the plan's view, nothing written by the plan or by dropping it,
/// and `apply` writing it; a missing file in an existing folder (the missing folder has its own row below).
#[test]
fn d5_a_plan_writes_nothing_and_apply_writes_it() {
    let (home, config) = holding(AB);
    let before = std::fs::read(&config).expect("bytes");
    let folder = names_in(home.path());

    let added = plan_config(&config, CommentLoss::Refuse, add_c).expect("a plan");
    assert_eq!(
        std::fs::read(&config).expect("bytes"),
        before,
        "a plan writes nothing"
    );
    assert_eq!(
        names_in(home.path()),
        folder,
        "nor creates a file but the lock"
    );
    assert!(
        added.view().changes && !added.view().creates,
        "{:?}",
        added.view()
    );
    assert!(added.view().dropped_comments.is_empty());
    drop(added);
    assert_eq!(
        std::fs::read(&config).expect("bytes"),
        before,
        "dropping a plan writes nothing"
    );

    plan_config(&config, CommentLoss::Refuse, add_c)
        .expect("a plan")
        .apply()
        .expect("applied");
    assert_eq!(
        backends(&config),
        ["a", "b", "c"],
        "apply writes the added backend"
    );
    plan_config(&config, CommentLoss::Refuse, drop_b)
        .expect("a plan")
        .apply()
        .expect("applied");
    assert_eq!(backends(&config), ["a", "c"], "apply writes the removal");

    // Bytes and inode are taken BEFORE planning (gpt red review r4 MEDIUM): a plan that replaced the file with the
    // same bytes while planning would otherwise be missed.
    let bytes = std::fs::read(&config).expect("bytes");
    #[cfg(unix)]
    let inode = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&config).expect("meta"));
    #[cfg(unix)]
    let same_file = |when: &str| {
        assert_eq!(
            std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&config).expect("meta")),
            inode,
            "the file is not replaced {when}"
        );
    };
    let unchanged =
        plan_config(&config, CommentLoss::Refuse, |_| Ok(SecretPlan::none())).expect("a plan");
    assert!(!unchanged.view().changes, "{:?}", unchanged.view());
    assert_eq!(
        std::fs::read(&config).expect("bytes"),
        bytes,
        "an unchanged plan writes nothing while planning"
    );
    #[cfg(unix)]
    same_file("by planning");
    unchanged.apply().expect("applied");
    assert_eq!(
        std::fs::read(&config).expect("bytes"),
        bytes,
        "an unchanged plan writes nothing"
    );
    #[cfg(unix)]
    same_file("by apply");

    let fresh = home.path().join("fresh.yaml");
    let creating = plan_config(&fresh, CommentLoss::Refuse, add_c).err();
    assert!(
        creating.is_some(),
        "a missing file has no backend a to copy"
    );
    let creates =
        plan_config(&fresh, CommentLoss::Refuse, |_| Ok(SecretPlan::none())).expect("a plan");
    assert!(creates.view().creates, "{:?}", creates.view());
    assert!(!fresh.exists(), "the plan does not create the file");
    creates.apply().expect("applied");
    assert!(fresh.exists(), "apply creates it");
}

/// D5, a missing folder: the plan (or its apply) ends with today's lock refusal for that path, the WHOLE message:
/// "Not saved: " (`not_locked`) then "cannot lock <config> (lock file <lock>): <error>" (`try_once`), both paths taken
/// from the fixture (a missing folder resolves to itself; the lock sits beside it as `.<name>.lock`, `lock_path`) and
/// `<error>` the io error this test gets creating that lock file, computed here and never frozen. It runs on its own
/// so the red run reaches it (grok red review r8 part 3). GUARD ROW: on the red it passes by construction (the stub's
/// `plan_config` is today's writer), which makes CI confirm the template words against today's code; the evidence
/// against the new path is the mutant `m-missing-folder-message`, which must fail it.
#[test]
fn d5_a_missing_folder_refusal_names_paths_and_os_error() {
    let home = tempfile::tempdir().expect("a folder");
    let nowhere = home.path().join("missing").join("gateway.yaml");
    let lock = nowhere.with_file_name(".gateway.yaml.lock");
    let error = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .read(true)
        .open(&lock)
        .expect_err("no lock file can be made in a missing folder");
    let expected = format!(
        "Not saved: cannot lock {} (lock file {}): {error}",
        nowhere.display(),
        lock.display()
    );
    let planned = plan_config(&nowhere, CommentLoss::Refuse, |_| Ok(SecretPlan::none()))
        .and_then(super::plan::ConfigPlan::apply)
        .expect_err("the plan or its apply refuses a missing folder");
    assert_eq!(
        planned, expected,
        "a missing folder ends with today's lock refusal, whole"
    );
}

/// D11: a second plan on the same file waits while the first plan is alive; it proceeds when the first is applied
/// (and sees its change) or dropped (and the bytes are as before).
#[test]
fn d11_a_second_plan_waits_for_the_first() {
    for apply_first in [true, false] {
        let (_home, config) = holding(AB);
        let before = std::fs::read(&config).expect("bytes");
        let first = plan_config(&config, CommentLoss::Refuse, drop_b).expect("the first plan");
        let queued = when_waiting_for_lock(&config);
        let (saw, seen) = std::sync::mpsc::channel();
        let at = config.clone();
        let second = std::thread::spawn(move || {
            plan_config(&at, CommentLoss::Refuse, move |config| {
                let _ = saw.send(config.backends.contains_key("b"));
                Ok(SecretPlan::none())
            })
            .map(drop)
        });
        assert!(
            queued.recv_timeout(Duration::from_secs(10)).is_ok(),
            "the second plan waits for the lock the first plan holds"
        );
        assert!(seen.try_recv().is_err(), "and has not run its edit yet");
        if apply_first {
            first.apply().expect("the first plan applied");
        } else {
            drop(first);
        }
        let b_there = seen
            .recv_timeout(Duration::from_secs(30))
            .expect("the second plan ran");
        second
            .join()
            .expect("the second thread")
            .expect("the second plan");
        assert_eq!(
            b_there, !apply_first,
            "the second plan sees the first one's outcome"
        );
        if !apply_first {
            assert_eq!(
                std::fs::read(&config).expect("bytes"),
                before,
                "a dropped plan writes nothing"
            );
        }
    }
}

/// D17: `plan_text` works out a view from text alone: an added backend changes the file; no text means a create; an
/// edit that does not validate is refused as `plan_config` refuses it; and no file anywhere is touched.
#[test]
fn d17_plan_text_needs_no_file() {
    let home = tempfile::tempdir().expect("a folder");
    let config = home.path().join("gateway.yaml");
    // A sentinel, and the folder's every name with its bytes and mtime, lock files included: plan_text may touch
    // nothing at all.
    std::fs::write(home.path().join("keep.txt"), "sentinel").expect("a sentinel");
    let untouched = everything_in(home.path());
    let (_, view) = plan_text(&config, Some(AB), CommentLoss::Refuse, add_c).expect("a view");
    assert!(view.changes && !view.creates, "{view:?}");
    let (_, view) = plan_text(&config, None, CommentLoss::Refuse, |_| {
        Ok(SecretPlan::none())
    })
    .expect("a view");
    assert!(view.creates, "{view:?}");
    assert_eq!(
        everything_in(home.path()),
        untouched,
        "no file is created or touched"
    );

    // An owner holding a control character: the validator refuses it (`validate_backend_owners`,
    // src/config/backend_config.rs:375-378, "backends.<name>.owner must not contain a control character").
    let invalid = |config: &mut Config| -> Result<SecretPlan, String> {
        let a = config.backends.get_mut("a").ok_or("no a")?;
        a.owner = Some("team\u{7}bell".to_owned());
        Ok(SecretPlan::none())
    };
    let from_text = plan_text(&config, Some(AB), CommentLoss::Refuse, invalid).err();
    let (_held, on_disk) = holding(AB);
    let from_file = plan_config(&on_disk, CommentLoss::Refuse, invalid).err();
    assert!(
        from_text
            .as_deref()
            .is_some_and(|m| m.contains("backends.a.owner must not contain a control character")),
        "an edit that does not validate is refused, in the validator's own words: {from_text:?}"
    );
    assert_eq!(
        from_text.map(|m| m.replace(&config.display().to_string(), "<path>")),
        from_file.map(|m| m.replace(&on_disk.display().to_string(), "<path>")),
        "in the words plan_config uses"
    );
    assert_eq!(
        everything_in(home.path()),
        untouched,
        "still nothing touched"
    );
}

/// D20: an unchanged plan whose config is deleted before `apply` is refused by `may_write`, in its own words, and
/// nothing is written: `may_write` is checked even when the final text is unchanged (the tip's order).
#[test]
fn d20_an_unchanged_plan_on_a_deleted_config_is_refused() {
    let (home, config) = holding(AB);
    let unchanged =
        plan_config(&config, CommentLoss::Refuse, |_| Ok(SecretPlan::none())).expect("a plan");
    std::fs::remove_file(&config).expect("the config deleted under the plan");
    let refused = unchanged.apply().expect_err("apply refuses");
    assert_eq!(
        refused,
        format!(
            "Not saved: {} was deleted during the write; nothing was written",
            config.display()
        ),
        "may_write's own refusal"
    );
    assert!(!config.exists(), "nothing is written in its place");
    assert!(
        names_in(home.path()).is_empty(),
        "the folder holds nothing but the lock"
    );
}

/// D20, the re-pointed case: an unchanged plan on a config that is a link, re-pointed to another file before `apply`,
/// is refused by `may_write` (through `absent`, which asks `still_named_by` first,
/// src/config_persistence_lock.rs:247-248), in its own words, and neither file is written.
#[cfg(unix)]
#[test]
fn d20_an_unchanged_plan_on_a_re_pointed_config_is_refused() {
    let (home, real) = holding(AB);
    let other = home.path().join("other.yaml");
    crate::gateway::test_helpers::write_owner_only(&other, AB).expect("the other file");
    let config = home.path().join("linked.yaml");
    std::os::unix::fs::symlink(&real, &config).expect("a link to the config");
    // Bytes alone cannot show a same-bytes atomic replace: both files' inodes are taken before planning and must not
    // change (grok red review r8 part 3 MEDIUM).
    let inode =
        |path: &Path| std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(path).expect("meta"));
    let (real_inode, other_inode) = (inode(&real), inode(&other));
    let unchanged =
        plan_config(&config, CommentLoss::Refuse, |_| Ok(SecretPlan::none())).expect("a plan");
    std::fs::remove_file(&config).expect("the link removed");
    std::os::unix::fs::symlink(&other, &config).expect("the link re-pointed");
    let refused = unchanged.apply().expect_err("apply refuses");
    let moved = format!(
        "Not saved: {} moved during the write (it no longer names ",
        config.display()
    );
    assert!(
        refused.starts_with(&moved) && refused.ends_with("); nothing was written, retry"),
        "may_write's own refusal: {refused}"
    );
    assert_eq!(
        std::fs::read(&real).expect("bytes"),
        AB.as_bytes(),
        "the planned file is unchanged"
    );
    assert_eq!(
        std::fs::read(&other).expect("bytes"),
        AB.as_bytes(),
        "the other file is unchanged"
    );
    assert_eq!(
        (inode(&real), inode(&other)),
        (real_inode, other_inode),
        "neither file is replaced"
    );
}
