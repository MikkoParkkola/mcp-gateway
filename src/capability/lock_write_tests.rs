// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The lock writer's own rows: the sidecar wait, an unknown file identity, a
//! read-only capability root and a write that fails after the intent.

use super::*;

/// A config directory with a lock listing one approved file, and a root
/// holding that file and one new file `b.yaml` waiting to be approved.
struct Fixture {
    cfg: tempfile::TempDir,
    #[cfg_attr(
        not(unix),
        expect(dead_code, reason = "only the unix rows change the root's mode")
    )]
    root: tempfile::TempDir,
    roots: Vec<String>,
    file_digest: String,
    lock_digest: String,
}

fn capability(name: &str) -> String {
    format!(
        "name: {name}\ndescription: d\nproviders:\n  primary:\n    service: rest\n    config:\n      base_url: https://api.invalid\n      path: /k\n"
    )
}

impl Fixture {
    fn new() -> Self {
        let cfg = tempfile::TempDir::new().expect("cfg dir");
        let root = tempfile::TempDir::new().expect("root dir");
        std::fs::write(cfg.path().join("gateway.yaml"), "server:\n  port: 1\n").expect("config");
        let approved = capability("approved");
        std::fs::write(root.path().join("a.yaml"), &approved).expect("a.yaml");
        let fresh = capability("fresh");
        std::fs::write(root.path().join("b.yaml"), &fresh).expect("b.yaml");
        let root_text = root.path().to_str().expect("utf-8 root").to_owned();
        std::fs::write(
            cfg.path().join(LOCK_NAME),
            format!(
                "version: 1\nroots:\n  {}:\n    \"a.yaml\": {{sha256: \"{}\", name: approved}}\n",
                crate::yaml::double_quoted(&root_text),
                crate::hashing::sha256_hex(approved.as_bytes())
            ),
        )
        .expect("lock");
        let roots = vec![root_text];
        let Observed::Present(lock) = observe(&cfg.path().join("gateway.yaml"), &roots) else {
            panic!("the lock reads");
        };
        let lock_digest = lock.digest().to_owned();
        Self {
            cfg,
            root,
            roots,
            file_digest: crate::hashing::sha256_hex(fresh.as_bytes()),
            lock_digest,
        }
    }

    fn config(&self) -> PathBuf {
        self.cfg.path().join("gateway.yaml")
    }

    fn lock_text(&self) -> String {
        std::fs::read_to_string(self.cfg.path().join(LOCK_NAME)).expect("the lock")
    }

    /// Approve `b.yaml` as the operator saw it, with the given wait and
    /// identity judgement; the audit always takes its records.
    fn approve(&self, wait: Duration, known: Known) -> Result<Written, Refusal> {
        let target = Target {
            root: &self.roots[0],
            relative: "b.yaml",
            file_digest: &self.file_digest,
            lock_digest: &self.lock_digest,
            prior_digest: None,
            confirmed: None,
        };
        approve_with(
            &self.config(),
            &self.roots,
            &target,
            &mut |_, _| true,
            wait,
            known,
        )
    }
}

/// A hand editor (or another approval) holds the sidecar past the wait: the
/// answer is "busy" and nothing is written.
#[test]
fn a_sidecar_held_past_the_wait_is_busy_and_writes_nothing() {
    let fixture = Fixture::new();
    let kept = fixture.lock_text();
    let dir = std::fs::canonicalize(fixture.cfg.path()).expect("dir");
    let _held = ExclusiveFileLock::acquire(&dir.join(SIDECAR_NAME)).expect("the sidecar");
    let result = fixture.approve(Duration::ZERO, identity_known);
    assert!(
        matches!(result, Err(Refusal::Busy)),
        "{:?}",
        result.as_ref().err()
    );
    assert_eq!(fixture.lock_text(), kept);
}

/// Set when an approval has started: the release below waits on it, not on a
/// sleep.
static STARTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The production identity judgement, noting that the approval has started.
fn started(path: &Path) -> bool {
    STARTED.store(true, std::sync::atomic::Ordering::SeqCst);
    identity_known(path)
}

/// The sidecar is released once the approval has started waiting for it: the
/// approval goes through, whichever side gets there first.
#[test]
fn a_sidecar_released_inside_the_wait_lets_the_approval_through() {
    let fixture = Fixture::new();
    STARTED.store(false, std::sync::atomic::Ordering::SeqCst);
    let dir = std::fs::canonicalize(fixture.cfg.path()).expect("dir");
    let held = ExclusiveFileLock::acquire(&dir.join(SIDECAR_NAME)).expect("the sidecar");
    let work = &fixture;
    let result = std::thread::scope(move |scope| {
        let worker = scope.spawn(|| work.approve(Duration::from_secs(30), started));
        while !STARTED.load(std::sync::atomic::Ordering::SeqCst) && !worker.is_finished() {
            std::thread::yield_now();
        }
        drop(held);
        worker.join().expect("the approval ends")
    });
    assert!(result.is_ok(), "{:?}", result.as_ref().err());
    assert!(fixture.lock_text().contains("b.yaml"));
}

/// An unknown file identity (the lock's or the config file's) refuses the
/// write and names the reason; reading the lock is unaffected.
#[test]
fn an_unknown_file_identity_refuses_the_write() {
    let fixture = Fixture::new();
    let kept = fixture.lock_text();
    let result = fixture.approve(Duration::from_secs(30), |_| false);
    let want = format!(
        "\"b.yaml\": {{sha256: \"{}\", name: \"fresh\"}}",
        fixture.file_digest
    );
    assert!(
        matches!(&result, Err(Refusal::NotWritable(Some(line))) if *line == want),
        "{:?}",
        result.as_ref().err()
    );
    assert_eq!(fixture.lock_text(), kept);
    assert!(matches!(
        observe(&fixture.config(), &fixture.roots),
        Observed::Present(_)
    ));
}

/// Where the replacement lock would pass the size limit, the fallback gives
/// no line either: it is the refusal the writer would have given.
#[test]
fn an_oversized_replacement_gives_no_entry_to_add() {
    use std::fmt::Write as _;
    let mut fixture = Fixture::new();
    let mut padded = fixture.lock_text();
    let mut at = 0;
    let limit = usize::try_from(MAX_LOCK_BYTES).expect("the limit fits in memory");
    while padded.len() < limit - 200 {
        at += 1;
        let _ = writeln!(
            padded,
            "    \"p{at}.yaml\": {{sha256: \"{}\", name: pad{at}}}",
            "a".repeat(64)
        );
    }
    std::fs::write(fixture.cfg.path().join(LOCK_NAME), &padded).expect("pad");
    let Observed::Present(lock) = observe(&fixture.config(), &fixture.roots) else {
        panic!("the padded lock reads");
    };
    fixture.lock_digest = lock.digest().to_owned();
    let result = fixture.approve(Duration::from_secs(30), |_| false);
    assert!(
        matches!(result, Err(Refusal::TooLarge)),
        "{:?}",
        result.as_ref().err()
    );
}

/// A lock changed after the digests were taken gives no line: the fallback
/// re-reads, it does not trust what the request carried.
#[test]
fn a_lock_changed_since_the_digests_were_taken_gives_no_entry_to_add() {
    let fixture = Fixture::new();
    let mut text = fixture.lock_text();
    text.push_str("    \"c.yaml\": {sha256: \"");
    text.push_str(&"b".repeat(64));
    text.push_str("\", name: other}\n");
    std::fs::write(fixture.cfg.path().join(LOCK_NAME), text).expect("edit");
    let result = fixture.approve(Duration::from_secs(30), |_| false);
    assert!(
        matches!(result, Err(Refusal::Changed)),
        "{:?}",
        result.as_ref().err()
    );
}
/// is beside the config, and nothing is written under the root.
#[cfg(unix)]
#[test]
fn a_read_only_capability_root_is_approvable() {
    use std::os::unix::fs::PermissionsExt as _;
    let fixture = Fixture::new();
    let root = fixture.root.path();
    std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o555)).expect("chmod");
    let result = fixture.approve(Duration::from_secs(30), identity_known);
    std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755)).expect("chmod back");
    assert!(result.is_ok(), "{:?}", result.as_ref().err());
    assert!(fixture.lock_text().contains("b.yaml"));
}

/// A write that fails after the intent was recorded (the directory turns
/// read-only before the scratch file is made) leaves the old lock byte for
/// byte, asks the audit for a failure record and answers an I/O refusal.
#[cfg(unix)]
#[test]
fn a_write_that_fails_after_the_intent_leaves_the_old_lock() {
    use std::os::unix::fs::PermissionsExt as _;
    let fixture = Fixture::new();
    let kept = fixture.lock_text();
    let dir = fixture.cfg.path().to_path_buf();
    let stages = std::cell::RefCell::new(Vec::new());
    let target = Target {
        root: &fixture.roots[0],
        relative: "b.yaml",
        file_digest: &fixture.file_digest,
        lock_digest: &fixture.lock_digest,
        prior_digest: None,
        confirmed: None,
    };
    let result = approve_with(
        &fixture.config(),
        &fixture.roots,
        &target,
        &mut |_, stage| {
            stages.borrow_mut().push(match stage {
                Stage::Intent => "intent",
                Stage::Committed(_) => "committed",
                Stage::Failed => "failed",
            });
            if matches!(stage, Stage::Intent) {
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555))
                    .expect("chmod");
            }
            true
        },
        Duration::from_secs(30),
        identity_known,
    );
    std::fs::set_permissions(fixture.cfg.path(), std::fs::Permissions::from_mode(0o755))
        .expect("chmod back");
    assert!(
        matches!(result, Err(Refusal::Io(_) | Refusal::NotWritable(_))),
        "{:?}",
        result.as_ref().err()
    );
    assert_eq!(fixture.lock_text(), kept);
    assert_eq!(*stages.borrow(), ["intent", "failed"]);
}

/// The public entry point runs on the production wait and the production
/// identity judgement, not on a row's: it approves on a real identity, and the
/// wait it passes is the documented five seconds.
#[test]
fn the_public_entry_point_uses_the_production_wait_and_identity() {
    assert_eq!(SIDECAR_WAIT, Duration::from_secs(5));
    assert!(SIDECAR_POLL < SIDECAR_WAIT);
    let fixture = Fixture::new();
    let target = Target {
        root: &fixture.roots[0],
        relative: "b.yaml",
        file_digest: &fixture.file_digest,
        lock_digest: &fixture.lock_digest,
        prior_digest: None,
        confirmed: None,
    };
    let result = approve(&fixture.config(), &fixture.roots, &target, &mut |_, _| true);
    assert!(result.is_ok(), "{:?}", result.as_ref().err());
    assert!(fixture.lock_text().contains("b.yaml"));
}

/// The key's state must be the one shown, both ways: a replace of a key the
/// lock no longer lists, and an add of a key it now lists, are both refused
/// and write nothing (the lock digest is fresh in both).
#[test]
fn a_key_not_as_shown_is_refused_for_both_an_add_and_a_replace() {
    let fixture = Fixture::new();
    let before = fixture.lock_text();
    let approved_digest = crate::hashing::sha256_hex(capability("approved").as_bytes());
    let replace_unlisted = Target {
        root: &fixture.roots[0],
        relative: "b.yaml",
        file_digest: &fixture.file_digest,
        lock_digest: &fixture.lock_digest,
        prior_digest: Some(&approved_digest),
        confirmed: None,
    };
    let add_listed = Target {
        root: &fixture.roots[0],
        relative: "a.yaml",
        file_digest: &approved_digest,
        lock_digest: &fixture.lock_digest,
        prior_digest: None,
        confirmed: None,
    };
    for target in [&replace_unlisted, &add_listed] {
        let result = approve(&fixture.config(), &fixture.roots, target, &mut |_, _| true);
        assert!(
            matches!(result, Err(Refusal::Changed)),
            "{:?}",
            result.as_ref().err()
        );
    }
    assert_eq!(fixture.lock_text(), before, "nothing was written");
}

/// A file edited after the writer read it and before the lock is renamed is
/// not approved: the last look under the sidecar compares the file's digest
/// as well as the lock's, so the digest the operator confirmed is the only
/// one the commit can write.
#[test]
fn a_file_edited_after_the_writers_read_is_not_approved() {
    let fixture = Fixture::new();
    let before = fixture.lock_text();
    let target = Target {
        root: &fixture.roots[0],
        relative: "b.yaml",
        file_digest: &fixture.file_digest,
        lock_digest: &fixture.lock_digest,
        prior_digest: None,
        confirmed: None,
    };
    let path = Path::new(&fixture.roots[0]).join("b.yaml");
    let late = std::cell::Cell::new(false);
    let result = approve_with(
        &fixture.config(),
        &fixture.roots,
        &target,
        &mut |_, stage| {
            if matches!(stage, Stage::Intent) {
                std::fs::write(&path, capability("edited later")).expect("a late edit");
                late.set(true);
            }
            true
        },
        SIDECAR_WAIT,
        identity_known,
    );
    assert!(late.get(), "the late edit was made at the intent");
    assert!(
        matches!(result, Err(Refusal::Changed)),
        "{:?}",
        result.as_ref().err()
    );
    assert_eq!(fixture.lock_text(), before, "nothing was written");
}

/// The same for a replace: the key holds the entry shown and the bytes
/// confirmed are a reviewed edit; a further edit before the rename is refused
/// and the lock is untouched.
#[test]
fn a_replace_edited_after_the_writers_read_is_not_written() {
    let fixture = Fixture::new();
    let before = fixture.lock_text();
    let path = Path::new(&fixture.roots[0]).join("a.yaml");
    let reviewed = format!("{}# reviewed\n", capability("approved"));
    std::fs::write(&path, &reviewed).expect("the reviewed edit");
    let shown_entry = crate::hashing::sha256_hex(capability("approved").as_bytes());
    let confirmed = crate::hashing::sha256_hex(reviewed.as_bytes());
    let target = Target {
        root: &fixture.roots[0],
        relative: "a.yaml",
        file_digest: &confirmed,
        lock_digest: &fixture.lock_digest,
        prior_digest: Some(&shown_entry),
        confirmed: None,
    };
    let late = std::cell::Cell::new(false);
    let result = approve_with(
        &fixture.config(),
        &fixture.roots,
        &target,
        &mut |_, stage| {
            if matches!(stage, Stage::Intent) {
                std::fs::write(&path, format!("{reviewed}# and again\n")).expect("a late edit");
                late.set(true);
            }
            true
        },
        SIDECAR_WAIT,
        identity_known,
    );
    assert!(late.get(), "the late edit was made at the intent");
    assert!(
        matches!(result, Err(Refusal::Changed)),
        "{:?}",
        result.as_ref().err()
    );
    assert_eq!(fixture.lock_text(), before, "nothing was written");
}
