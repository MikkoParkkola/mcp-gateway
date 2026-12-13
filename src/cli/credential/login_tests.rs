// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A login stopped at every step, as a crash would stop it: the next run
//! finds the complete profile with exactly the key it names, or the profile
//! from before the login, and nothing it cannot prove its own is deleted.

use std::path::Path;
use std::time::{Duration, Instant};

use super::login::{MAX_PROFILE_NAME, Step, login, recover};
use super::test_vault::{TestVault, private_tempdir};
use super::{Backend, CredentialError, Profile, files, read_profile, read_secret};
use crate::fs_lock::ExclusiveFileLock;

pub(super) const NAME: &str = "p";
pub(super) const ORIGIN: &str = "https://gateway.test";

pub(super) fn soon() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

/// A login of profile `name` through `backend`, saving `secret`.
pub(super) fn login_as(
    root: &Path,
    backend: Backend<'_>,
    name: &str,
    secret: &[u8],
) -> Result<Profile, CredentialError> {
    login(root, backend, name, ORIGIN, secret, soon()).map(|(profile, _)| profile)
}

/// A login of [`NAME`] on the files store under `root`.
pub(super) fn login_files(root: &Path, secret: &[u8]) -> Result<Profile, CredentialError> {
    login_as(root, Backend::Files { root }, NAME, secret)
}

/// The keychain store over `vault`.
pub(super) fn chain(vault: &TestVault) -> Backend<'_> {
    Backend::Keychain {
        store: vault,
        read: vault,
    }
}

/// Recovery of profile `name`, holding its lock as every caller must.
pub(super) fn recover_as(
    root: &Path,
    backend: Backend<'_>,
    name: &str,
) -> Result<(), CredentialError> {
    let (path, _pin) = files::lock_path(root, name)?;
    let held = ExclusiveFileLock::acquire(&path).unwrap();
    recover(root, backend, name, &held)
}

/// What a call stopped by the hook at `step` returns.
pub(super) fn stopped<T>(step: Step) -> Result<T, CredentialError> {
    Err(CredentialError::Failed(format!("stopped at {step:?}")))
}

/// Clears the step hook when dropped, so a failing row leaves none behind.
pub(super) struct Hooked;

impl Drop for Hooked {
    fn drop(&mut self) {
        super::AT_STEP_FOR_TEST.with_borrow_mut(|hook| *hook = None);
    }
}

pub(super) fn at_step(stop: impl Fn(Step) -> bool + 'static) -> Hooked {
    super::AT_STEP_FOR_TEST.with_borrow_mut(|hook| *hook = Some(Box::new(stop)));
    Hooked
}

/// Stops the next login or recovery at `step`, as a crash there would.
pub(super) fn kill_at(step: Step) -> Hooked {
    at_step(move |reached| reached == step)
}

/// The file names in `root/sub`, sorted; none when it does not exist.
pub(super) fn listed(root: &Path, sub: &str) -> Vec<String> {
    let Ok(dir) = std::fs::read_dir(root.join(sub)) else {
        return Vec::new();
    };
    let mut names: Vec<String> = dir
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// The live profile's key bytes through `backend`, if there is a profile;
/// a profile whose key is missing fails the row.
pub(super) fn live_key(root: &Path, backend: Backend<'_>, row: &str) -> Option<Vec<u8>> {
    let profile = read_profile(root, NAME).unwrap()?;
    let value = read_secret(backend, &profile.entry);
    let value = value.unwrap_or_else(|e| panic!("{row}: the profile's key: {e:?}"));
    Some(value.expose_bytes().to_vec())
}

/// The invariant after a run: the live profile holds `expect` (or there is
/// none), the store holds `keys` keys and no scratch, and no intent is left.
pub(super) fn settled(root: &Path, row: &str, expect: Option<&[u8]>, keys: usize) {
    let files = Backend::Files { root };
    assert_eq!(
        live_key(root, files, row).as_deref(),
        expect,
        "{row}: live key"
    );
    let held = listed(root, "credentials");
    assert_eq!(held.len(), keys, "{row}: keys {held:?}");
    assert!(
        held.iter().all(|k| !k.ends_with("~new")),
        "{row}: scratch {held:?}"
    );
    assert!(
        listed(root, "intents").is_empty(),
        "{row}: an intent is left"
    );
}

const FILES_STEPS: [Step; 9] = [
    Step::Locked,
    Step::Intended,
    Step::ScratchWritten,
    Step::SecretWritten,
    Step::Marked,
    Step::Activated,
    Step::PreviousDeleted,
    Step::ScratchRemoved,
    Step::Cleared,
];

/// The step reached activation: recovery keeps the new profile.
fn activated(step: Step) -> bool {
    matches!(
        step,
        Step::Activated | Step::PreviousDeleted | Step::ScratchRemoved | Step::Cleared
    )
}

/// A root with nothing (first login) or with one login of `b"old"`.
fn start(relogin: bool) -> tempfile::TempDir {
    let root = private_tempdir().unwrap();
    if relogin {
        assert!(login_files(root.path(), b"old").is_ok(), "setup");
    }
    root
}

/// K1..K8 on files, first login and re-login: killed at each step, then
/// recovered (explicitly, or by the next login alone), the store is whole and
/// names what the step reached; a re-login removes the previous key once the
/// new profile is live. A first login has no previous key to delete, so it
/// never reaches the `PreviousDeleted` step.
#[test]
fn a_login_killed_at_any_step_is_recovered_whole_on_files() {
    for relogin in [false, true] {
        for explicit in [true, false] {
            for step in FILES_STEPS {
                if step == Step::PreviousDeleted && !relogin {
                    continue;
                }
                let row = format!("{step:?} relogin {relogin} explicit {explicit}");
                let root = start(relogin);
                let files = Backend::Files { root: root.path() };
                {
                    let _kill = kill_at(step);
                    let got = login_files(root.path(), b"new");
                    assert_eq!(got, stopped(step), "{row}: the stop");
                }
                // A kill leaves the crash state: past the intent, it is still there.
                let left = listed(root.path(), "intents");
                let want_left = !matches!(step, Step::Locked | Step::Cleared);
                assert_eq!(!left.is_empty(), want_left, "{row}: intent after the kill");
                let before = usize::from(relogin);
                // A re-login deletes the previous key after activation, so an
                // activated login leaves one key, and so does the next login.
                let (expect, keys) = if activated(step) {
                    (Some(&b"new"[..]), 1)
                } else {
                    (relogin.then_some(&b"old"[..]), before)
                };
                if explicit {
                    assert_eq!(recover_as(root.path(), files, NAME), Ok(()), "{row}");
                    settled(root.path(), &row, expect, keys);
                }
                assert!(login_files(root.path(), b"next").is_ok(), "{row}: next");
                settled(root.path(), &row, Some(b"next"), 1);
            }
        }
    }
}

/// [`settled`] on the keychain: the live key through `vault`, `keys` items
/// in it, and no intent left.
pub(super) fn settled_chain(
    root: &Path,
    vault: &TestVault,
    row: &str,
    expect: Option<&[u8]>,
    keys: usize,
) {
    let live = live_key(root, chain(vault), row);
    assert_eq!(live.as_deref(), expect, "{row}: live key");
    let names = vault.names();
    assert_eq!(names.len(), keys, "{row}: items {names:?}");
    assert!(
        listed(root, "intents").is_empty(),
        "{row}: an intent is left"
    );
}

/// K1..K6 on the keychain. A kill after the create returned but before the
/// `created` mark leaves the new item unproven: kept, never deleted (a
/// stated residual); after the mark, rollback deletes it.
#[test]
fn a_login_killed_at_any_step_is_recovered_whole_on_the_keychain() {
    let steps = [
        Step::Locked,
        Step::Intended,
        Step::SecretWritten,
        Step::Marked,
        Step::Activated,
        Step::PreviousDeleted,
        Step::Cleared,
    ];
    for relogin in [false, true] {
        for step in steps {
            if step == Step::PreviousDeleted && !relogin {
                continue;
            }
            let row = format!("{step:?} relogin {relogin}");
            let root = private_tempdir().unwrap();
            let vault = TestVault::working();
            if relogin {
                assert!(login_as(root.path(), chain(&vault), NAME, b"old").is_ok());
            }
            {
                let _kill = kill_at(step);
                let got = login_as(root.path(), chain(&vault), NAME, b"new");
                assert_eq!(got, stopped(step), "{row}: the stop");
            }
            let before = usize::from(relogin);
            let (expect, keys) = match step {
                Step::Activated | Step::PreviousDeleted | Step::Cleared => (Some(&b"new"[..]), 1),
                Step::SecretWritten => (relogin.then_some(&b"old"[..]), before + 1),
                _ => (relogin.then_some(&b"old"[..]), before),
            };
            let got = recover_as(root.path(), chain(&vault), NAME);
            assert_eq!(got, Ok(()), "{row}");
            settled_chain(root.path(), &vault, &row, expect, keys);
            let log = vault.log();
            let deletes = log.iter().filter(|c| c.starts_with("delete")).count();
            // The unproven create is kept; a marked one is rolled back; an
            // activated re-login's previous key is deleted by the login, or by
            // this recovery. A stop right after the login's own delete leaves
            // the intent, so the recovery repeats that delete: an entry already
            // absent counts as deleted, so the repeat is harmless.
            let want = usize::from(step == Step::Marked)
                + match (relogin, step) {
                    (true, Step::Activated | Step::Cleared) => 1,
                    (true, Step::PreviousDeleted) => 2,
                    _ => 0,
                };
            assert_eq!(deletes, want, "{row}: {log:?}");
        }
    }
}

/// K7 and K8, and the cleanup order: a recovery killed after its delete, or
/// after removing the scratch but before clearing the intent, leaves the store
/// whole, and the next recovery finishes.
#[test]
fn a_recovery_killed_midway_is_finished_by_the_next() {
    let cases = [
        (Step::Marked, Step::RecoveryDeletedEntry, None),
        (Step::Marked, Step::ScratchRemoved, None),
        (Step::Activated, Step::ScratchRemoved, Some(&b"new"[..])),
    ];
    for (died, recovery_died, expect) in cases {
        let row = format!("{died:?} then {recovery_died:?}");
        let root = private_tempdir().unwrap();
        let files = Backend::Files { root: root.path() };
        {
            let _kill = kill_at(died);
            assert_eq!(login_files(root.path(), b"new"), stopped(died), "{row}");
        }
        {
            let _kill = kill_at(recovery_died);
            let got = recover_as(root.path(), files, NAME);
            assert_eq!(got, stopped(recovery_died), "{row}: the stop");
        }
        assert_eq!(listed(root.path(), "intents"), vec!["p.json"], "{row}");
        assert_eq!(recover_as(root.path(), files, NAME), Ok(()), "{row}");
        settled(root.path(), &row, expect, usize::from(expect.is_some()));
    }
}

/// With no intent, recovery changes nothing, and running it twice is the same.
#[test]
fn recovery_without_an_intent_changes_nothing() {
    let root = private_tempdir().unwrap();
    let files = Backend::Files { root: root.path() };
    let recovered = || recover_as(root.path(), files, NAME);
    assert_eq!(recovered(), Ok(()), "empty root");
    settled(root.path(), "empty root", None, 0);
    assert!(login_files(root.path(), b"k").is_ok());
    assert_eq!(recovered(), Ok(()), "after a login");
    assert_eq!(recovered(), Ok(()), "again");
    settled(root.path(), "after a login", Some(b"k"), 1);
}

/// Each login takes a fresh `<name>.<32 hex>` entry, never one used before.
#[test]
fn each_login_takes_a_fresh_random_entry() {
    let root = private_tempdir().unwrap();
    let mut seen = Vec::new();
    for n in 0..3_u8 {
        let entry = login_files(root.path(), &[b'k', n]).unwrap().entry;
        let random = entry.strip_prefix("p.").unwrap();
        assert!(
            random.len() == 32 && !random.contains('.'),
            "{entry}: not a fresh p.<32 hex> entry"
        );
        assert!(!seen.contains(&entry), "{entry} reused");
        seen.push(entry);
    }
}

/// Row 14: a profile name of 135 bytes is refused with its limit and length,
/// before anything is written; 134 bytes works on both stores.
#[test]
fn a_profile_name_over_134_bytes_is_refused_with_the_numbers() {
    let root = private_tempdir().unwrap();
    let files = Backend::Files { root: root.path() };
    assert_eq!(MAX_PROFILE_NAME, 134);
    let long = "a".repeat(135);
    let got = login_as(root.path(), files, &long, b"k");
    let want = CredentialError::NameTooLong {
        limit: 134,
        got: 135,
    };
    assert_eq!(got, Err(want));
    for sub in ["credentials", "profiles", "intents"] {
        assert!(listed(root.path(), sub).is_empty(), "{sub}");
    }
    let fits = "a".repeat(134);
    assert!(login_as(root.path(), files, &fits, b"k").is_ok(), "files");
    let vault = TestVault::working();
    let got = login_as(root.path(), chain(&vault), &"b".repeat(134), b"k");
    assert!(got.is_ok(), "keychain: {got:?}");
}

/// R1 and R2: a second login is a real second process, this lib's test
/// binary rerun on one ignored row, which logs in `p` and stops at a step.
mod two_processes {
    use std::path::{Path, PathBuf};
    use std::process::{Child, Stdio};
    use std::time::{Duration, Instant};

    use super::{NAME, ORIGIN, Step, at_step, listed, login, login_files, settled};
    use crate::cli::credential::test_vault::private_tempdir;
    use crate::cli::credential::{Backend, CredentialError};
    use crate::secret_store::StoreError;

    const CASE: &str = "MCP_GW_TEST_LOGIN_CASE";
    const ROOT: &str = "MCP_GW_TEST_LOGIN_ROOT";
    const SIGNALS: &str = "MCP_GW_TEST_LOGIN_SIGNALS";
    const CHILD: &str = "cli::credential::login_tests::two_processes::login_in_a_child";

    /// `pause`: stops after activation (the lock still held) until the parent
    /// writes `go`. `die`: stops after the key is written and waits to be
    /// killed. Either writes `ready` when it stops.
    #[test]
    #[ignore = "started by the rows below as a second process"]
    fn login_in_a_child() {
        let Ok(case) = std::env::var(CASE) else {
            return;
        };
        let root = PathBuf::from(std::env::var(ROOT).unwrap());
        let signals = PathBuf::from(std::env::var(SIGNALS).unwrap());
        let (step, dies) = match case.as_str() {
            "pause" => (Step::Activated, false),
            "die" => (Step::SecretWritten, true),
            other => panic!("no case {other}"),
        };
        let _hook = at_step(move |reached| {
            if reached == step {
                std::fs::write(signals.join("ready"), b"").unwrap();
                while dies || !signals.join("go").exists() {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            false
        });
        assert!(login_files(&root, b"child").is_ok(), "{case}");
        println!("{case} passed in the child");
    }

    /// The child, killed and reaped however the row ends, so a failing row
    /// never leaves a process waiting behind it.
    struct Reaped(Option<Child>);

    impl Drop for Reaped {
        fn drop(&mut self) {
            if let Some(mut child) = self.0.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    fn spawn(case: &str, root: &Path, signals: &Path) -> Reaped {
        let mut command = crate::test_home::test_binary();
        command.args(["--exact", CHILD, "--ignored", "--nocapture"]);
        command.env(CASE, case).env(ROOT, root);
        command.env(SIGNALS, signals);
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut reaped = Reaped(Some(command.spawn().unwrap()));
        let until = Instant::now() + Duration::from_secs(60);
        while !signals.join("ready").exists() {
            let child = reaped.0.as_mut().unwrap();
            if let Some(status) = child.try_wait().unwrap() {
                panic!("{case}: the child ended first: {status}");
            }
            assert!(Instant::now() < until, "{case}: the child never stopped");
            std::thread::sleep(Duration::from_millis(10));
        }
        reaped
    }

    fn snapshot(root: &Path) -> [Vec<String>; 3] {
        ["credentials", "profiles", "intents"].map(|sub| listed(root, sub))
    }

    /// R1: while another process holds the lock, a login waits out its whole
    /// deadline, then fails busy, writing nothing; once that login ends, it
    /// works.
    #[test]
    fn a_second_login_waits_and_never_interleaves() {
        let root = private_tempdir().unwrap();
        let signals = tempfile::tempdir().unwrap();
        let mut child = spawn("pause", root.path(), signals.path());
        let before = snapshot(root.path());
        let files = Backend::Files { root: root.path() };
        // limit-under-test (fires-only): the login must wait out this deadline while the lock is held
        let wait = Duration::from_millis(300);
        let began = Instant::now();
        let got = login(root.path(), files, NAME, ORIGIN, b"parent", began + wait);
        let waited = began.elapsed();
        assert!(waited >= wait, "R1: waited only {waited:?}");
        let busy = Err(CredentialError::Store(StoreError::Busy));
        assert_eq!(got, busy, "R1: while held");
        assert_eq!(snapshot(root.path()), before, "R1: nothing written");
        std::fs::write(signals.path().join("go"), b"").unwrap();
        let run = child.0.take().unwrap().wait_with_output().unwrap();
        let printed = String::from_utf8_lossy(&run.stdout);
        let passed = printed.contains("pause passed in the child");
        assert!(run.status.success() && passed, "R1: {printed}");
        settled(root.path(), "R1: the child's login", Some(b"child"), 1);
        assert!(
            login_files(root.path(), b"parent").is_ok(),
            "R1: after release"
        );
        // The parent's login replaces the child's key: one key remains.
        settled(root.path(), "R1", Some(b"parent"), 1);
    }

    /// R2: a login whose process is killed inside the lock leaves it to the
    /// next process, which takes it, recovers, and ends with only its own
    /// key: the child's unactivated key is proven the child's and removed.
    #[test]
    fn a_lock_left_by_a_dead_process_is_taken_over() {
        let root = private_tempdir().unwrap();
        let signals = tempfile::tempdir().unwrap();
        let child = spawn("die", root.path(), signals.path());
        let keys = listed(root.path(), "credentials");
        assert_eq!(keys.len(), 2, "R2: the child's key and scratch: {keys:?}");
        drop(child);
        let after_kill = login_files(root.path(), b"parent");
        assert!(after_kill.is_ok(), "R2: after the kill: {after_kill:?}");
        settled(root.path(), "R2", Some(b"parent"), 1);
    }
}
