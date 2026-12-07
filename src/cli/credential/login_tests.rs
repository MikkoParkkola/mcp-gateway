// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A login stopped at every step, as a crash would stop it: the next run
//! finds the complete profile with exactly the key it names, or the state
//! before the login.

use std::path::Path;
use std::time::{Duration, Instant};

use super::login::{Step, login, recover};
use super::test_vault::{TestVault, private_tempdir};
use super::{Backend, CredentialError, Profile, files, read_profile, read_secret, write_secret};
use crate::fs_lock::ExclusiveFileLock;
use crate::secret_store::{StoreError, StoreKind};

const NAME: &str = "p";
const ORIGIN: &str = "https://gateway.test";

/// The key a row saves when it expects the login to land on `entry`, so a
/// key under any other entry reads back wrong.
fn key(entry: &str) -> Vec<u8> {
    format!("key-{entry}").into_bytes()
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

/// A login of profile `name` through `backend`, saving `key(expect)`.
fn login_as(
    root: &Path,
    backend: Backend<'_>,
    name: &str,
    expect: &str,
) -> Result<Profile, CredentialError> {
    login(root, backend, name, ORIGIN, &key(expect), soon())
}

/// A login of [`NAME`] on the files store under `root`, saving `key(expect)`.
fn login_files(root: &Path, expect: &str) -> Result<Profile, CredentialError> {
    login_as(root, Backend::Files { root }, NAME, expect)
}

/// The entry a login of [`NAME`] on the files store landed on.
fn entry_of(root: &Path, expect: &str) -> Result<String, CredentialError> {
    login_files(root, expect).map(|profile| profile.entry)
}

/// Recovery of profile `name`, holding its lock as every caller must.
fn recover_as(root: &Path, backend: Backend<'_>, name: &str) -> Result<(), CredentialError> {
    let (path, _pin) = files::lock_path(root, name)?;
    let held = ExclusiveFileLock::acquire(&path).unwrap();
    recover(root, backend, name, &held)
}

/// What a call stopped by the hook at `step` returns.
fn stopped<T>(step: Step) -> Result<T, CredentialError> {
    Err(CredentialError::Failed(format!("stopped at {step:?}")))
}

/// Clears the step hook when dropped, so a failing row leaves none behind.
struct Hooked;

impl Drop for Hooked {
    fn drop(&mut self) {
        super::AT_STEP_FOR_TEST.with_borrow_mut(|hook| *hook = None);
    }
}

fn at_step(stop: impl Fn(Step) -> bool + 'static) -> Hooked {
    super::AT_STEP_FOR_TEST.with_borrow_mut(|hook| *hook = Some(Box::new(stop)));
    Hooked
}

/// Stops the next login or recovery at `step`, as a crash there would.
fn kill_at(step: Step) -> Hooked {
    at_step(move |reached| reached == step)
}

/// The file names in `root/sub`, sorted; none when it does not exist.
fn listed(root: &Path, sub: &str) -> Vec<String> {
    let Ok(dir) = std::fs::read_dir(root.join(sub)) else {
        return Vec::new();
    };
    let mut names: Vec<String> = dir
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// The invariant on the files store: no profile and no key, or one profile
/// with exactly the key it names, holding that entry's value. The entry, if
/// any. An intent may still be there.
fn whole(root: &Path, row: &str) -> Option<String> {
    let keys = listed(root, "credentials");
    let found = read_profile(root, NAME).unwrap();
    let Some(found) = found else {
        assert!(keys.is_empty(), "{row}: keys {keys:?} with no profile");
        return None;
    };
    let named = vec![found.entry.clone()];
    assert_eq!(keys, named, "{row}: keys beside the profile");
    let value = read_secret(Backend::Files { root }, &found.entry).unwrap();
    let want = key(&found.entry);
    assert_eq!(value.expose_bytes(), &want[..], "{row}: the key's value");
    Some(found.entry)
}

/// [`whole`], naming `expect`, with no intent left.
fn settled(root: &Path, row: &str, expect: Option<&str>) {
    let found = whole(root, row);
    assert_eq!(found.as_deref(), expect, "{row}: the profile's entry");
    let left = listed(root, "intents");
    assert!(left.is_empty(), "{row}: an intent is left");
}

/// The entry the next login lands on after one ending on `last`.
fn next(last: Option<&str>) -> String {
    let number = |entry: &str| entry.rsplit('.').next().unwrap().parse::<u64>().unwrap();
    let n = last.map_or(0, number);
    format!("{NAME}.{}", n + 1)
}

const LOGIN_STEPS: [Step; 6] = [
    Step::Locked,
    Step::Intended,
    Step::SecretWritten,
    Step::Activated,
    Step::PreviousDeleted,
    Step::Cleared,
];

/// The entry recovery must end on after a login stopped at `step`.
fn after(step: Step, previous: Option<&str>) -> Option<String> {
    match step {
        Step::Locked | Step::Intended | Step::SecretWritten => previous.map(str::to_owned),
        _ => Some(next(previous)),
    }
}

/// A root with nothing (first login) or with `p.1` logged in (re-login).
fn start(previous: Option<&str>) -> tempfile::TempDir {
    let root = private_tempdir().unwrap();
    if let Some(entry) = previous {
        let got = entry_of(root.path(), entry);
        assert_eq!(got, Ok(entry.to_owned()), "setup");
    }
    root
}

/// Stops a login at `step` and checks it stopped there.
fn killed_login(root: &Path, step: Step, previous: Option<&str>, row: &str) {
    let _kill = kill_at(step);
    let got = login_files(root, &next(previous));
    assert_eq!(got, stopped(step), "{row}: the stop");
}

/// A fresh login lands on the entry after `last`, and the store settles there.
fn fresh_login(root: &Path, last: Option<&str>, row: &str) {
    let fresh = next(last);
    let got = entry_of(root, &fresh);
    assert_eq!(got, Ok(fresh.clone()), "{row}: fresh login");
    settled(root, row, Some(&fresh));
}

/// K1..K6, for a first login and a re-login: killed, then recovered, the
/// store is whole and names what the step reached; a fresh login then works.
#[test]
fn a_login_killed_at_any_step_is_recovered_whole() {
    for previous in [None, Some("p.1")] {
        for step in LOGIN_STEPS {
            let row = format!("{step:?} after {previous:?}");
            let root = start(previous);
            killed_login(root.path(), step, previous, &row);
            let files = Backend::Files { root: root.path() };
            let got = recover_as(root.path(), files, NAME);
            assert_eq!(got, Ok(()), "{row}");
            let expect = after(step, previous);
            settled(root.path(), &row, expect.as_deref());
            fresh_login(root.path(), expect.as_deref(), &row);
        }
    }
}

/// The same kills with no explicit recovery: the next login cleans up alone.
#[test]
fn the_next_login_recovers_a_killed_one_by_itself() {
    for previous in [None, Some("p.1")] {
        for step in LOGIN_STEPS {
            let row = format!("{step:?} after {previous:?}");
            let root = start(previous);
            killed_login(root.path(), step, previous, &row);
            fresh_login(root.path(), after(step, previous).as_deref(), &row);
        }
    }
}

/// K7 and K8: a recovery killed after its delete, before clearing the
/// intent, leaves the store whole, and the next recovery finishes.
#[test]
fn a_recovery_killed_midway_is_finished_by_the_next() {
    let cases = [
        (Step::SecretWritten, Step::RecoveryDeletedEntry),
        (Step::Activated, Step::RecoveryDeletedPrevious),
    ];
    for previous in [None, Some("p.1")] {
        for (died, recovery_died) in cases {
            let row = format!("{died:?} then {recovery_died:?} after {previous:?}");
            let root = start(previous);
            let files = Backend::Files { root: root.path() };
            killed_login(root.path(), died, previous, &row);
            {
                let _kill = kill_at(recovery_died);
                let got = recover_as(root.path(), files, NAME);
                assert_eq!(got, stopped(recovery_died), "{row}: the stop");
            }
            whole(root.path(), &row);
            let got = recover_as(root.path(), files, NAME);
            assert_eq!(got, Ok(()), "{row}");
            settled(root.path(), &row, after(died, previous).as_deref());
        }
    }
}

/// With no intent, recovery changes nothing, and running it twice is the same.
#[test]
fn recovery_without_an_intent_changes_nothing() {
    let root = private_tempdir().unwrap();
    let files = Backend::Files { root: root.path() };
    let recovered = || recover_as(root.path(), files, NAME);
    assert_eq!(recovered(), Ok(()), "empty root");
    settled(root.path(), "empty root", None);
    assert!(login_files(root.path(), "p.1").is_ok());
    assert_eq!(recovered(), Ok(()), "after a login");
    assert_eq!(recovered(), Ok(()), "again");
    settled(root.path(), "after a login", Some("p.1"));
}

/// Each login saves under the profile's next entry, `<name>.<n>`, and a
/// profile name ending in digits still gets its own: `a.7` saves `a.7.1`.
#[test]
fn each_login_takes_the_profiles_next_entry() {
    let root = private_tempdir().unwrap();
    for n in 1..=3 {
        let entry = format!("p.{n}");
        let got = login_files(root.path(), &entry);
        let want = Profile {
            origin: ORIGIN.to_owned(),
            entry: entry.clone(),
            backend: StoreKind::Files,
        };
        assert_eq!(got, Ok(want), "{entry}");
        settled(root.path(), &entry, Some(&entry));
    }
    let files = Backend::Files { root: root.path() };
    let got = login_as(root.path(), files, "a.7", "a.7.1");
    assert_eq!(got.map(|p| p.entry), Ok("a.7.1".to_owned()));
}

/// The keychain store over `vault`.
fn chain(vault: &TestVault) -> Backend<'_> {
    Backend::Keychain {
        store: vault,
        read: vault,
    }
}

/// A login of [`NAME`] through `vault`, saving `key(expect)`.
fn login_chain(root: &Path, vault: &TestVault, expect: &str) -> Result<Profile, CredentialError> {
    login_as(root, chain(vault), NAME, expect)
}

/// The entry the live profile [`NAME`] names, if any.
fn live(root: &Path) -> Option<String> {
    read_profile(root, NAME)
        .unwrap()
        .map(|profile| profile.entry)
}

/// A recovery whose delete fails keeps the intent and the entry, for an
/// unactivated login (its new entry) and an activated one (the previous);
/// a later login meets the same intent and stops before writing.
#[test]
fn a_failed_delete_keeps_the_intent() {
    for (died, kept) in [(Step::SecretWritten, "p.2"), (Step::Activated, "p.1")] {
        let row = format!("{died:?}");
        let root = private_tempdir().unwrap();
        let vault = TestVault::working();
        assert!(login_chain(root.path(), &vault, "p.1").is_ok(), "{row}");
        {
            let _kill = kill_at(died);
            let got = login_chain(root.path(), &vault, "p.2");
            assert_eq!(got, stopped(died), "{row}");
        }
        vault.fail_deletes();
        let got = recover_as(root.path(), chain(&vault), NAME);
        assert!(got.is_err(), "{row}: {got:?}");
        let intents = listed(root.path(), "intents");
        assert_eq!(intents, vec!["p.json"], "{row}: the intent");
        let names = vault.names();
        assert!(names.contains(&kept.to_owned()), "{row}: {names:?}");
        let again = login_chain(root.path(), &vault, "p.3");
        assert!(again.is_err(), "{row}: {again:?}");
        let names = vault.names();
        assert!(!names.contains(&"p.3".to_owned()), "{row}: p.3 written");
    }
}

/// A re-login whose delete of the previous key fails, after activation,
/// returns the error and keeps the intent; once deletes work, the next run
/// deletes that key and clears the intent.
#[test]
fn a_failed_previous_delete_in_a_login_keeps_the_intent() {
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    assert!(login_chain(root.path(), &vault, "p.1").is_ok());
    vault.fail_deletes();
    let got = login_chain(root.path(), &vault, "p.2");
    assert!(got.is_err(), "{got:?}");
    assert_eq!(live(root.path()), Some("p.2".to_owned()), "activated");
    let intents = listed(root.path(), "intents");
    assert_eq!(intents, vec!["p.json"], "the intent is kept");
    vault.allow_deletes();
    let got = recover_as(root.path(), chain(&vault), NAME);
    assert_eq!(got, Ok(()), "the next run");
    assert_eq!(vault.names(), vec!["p.2"], "the previous key deleted");
    let intents = listed(root.path(), "intents");
    assert!(intents.is_empty(), "the intent cleared");
}

/// A key write that timed out may still land, so its intent is kept and its
/// entry never deleted: recovery and every later login refuse, and the live
/// profile and its key stay.
#[test]
fn a_timed_out_secret_write_keeps_its_intent() {
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    assert!(login_chain(root.path(), &vault, "p.1").is_ok());
    vault.fail_creates_timed_out();
    let got = login_chain(root.path(), &vault, "p.2");
    assert_eq!(got, Err(CredentialError::Store(StoreError::TimedOut)));
    let intents = listed(root.path(), "intents");
    assert_eq!(intents, vec!["p.json"], "the intent");
    let got = recover_as(root.path(), chain(&vault), NAME);
    assert!(got.is_err(), "recovery refuses: {got:?}");
    let again = login_chain(root.path(), &vault, "p.3");
    assert!(again.is_err(), "{again:?}");
    assert_eq!(vault.names(), vec!["p.1", "p.2"], "nothing deleted");
    let log = vault.log();
    let deleted = log.iter().any(|call| call.starts_with("delete"));
    assert!(!deleted, "{log:?}");
    assert_eq!(live(root.path()), Some("p.1".to_owned()), "live");
}

/// A login stopped after its key write timed out, before the intent says
/// so: recovery in the same process, where the abandoned call may still
/// land, refuses and deletes nothing.
#[test]
fn a_timed_out_write_left_unmarked_is_kept_in_this_process() {
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    vault.fail_creates_timed_out();
    {
        let _kill = kill_at(Step::SecretTimedOut);
        let got = login_chain(root.path(), &vault, "p.1");
        assert_eq!(got, stopped(Step::SecretTimedOut));
    }
    let got = recover_as(root.path(), chain(&vault), NAME);
    assert!(got.is_err(), "recovery refuses: {got:?}");
    assert_eq!(vault.names(), vec!["p.1"], "the late key is kept");
    let intents = listed(root.path(), "intents");
    assert_eq!(intents, vec!["p.json"], "the intent");
}

/// The `timed_out` mark is retried until the deadline when its write fails,
/// and recovery in the same process still refuses. Unix: the intents folder
/// is made read-only to fail the write.
#[cfg(unix)]
#[test]
fn a_failed_timed_out_mark_is_retried_and_kept() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    vault.fail_creates_timed_out();
    let intents = root.path().join("intents");
    let shut = intents.clone();
    let _hook = at_step(move |step| {
        if step == Step::SecretTimedOut {
            let read_only = std::fs::Permissions::from_mode(0o500);
            std::fs::set_permissions(&shut, read_only).unwrap();
        }
        false
    });
    let wait = Duration::from_millis(300);
    let began = Instant::now();
    let (secret, deadline) = (key("p.1"), began + wait);
    let got = login(root.path(), chain(&vault), NAME, ORIGIN, &secret, deadline);
    let waited = began.elapsed();
    assert!(waited >= wait, "retried until the deadline: {waited:?}");
    assert!(got.is_err(), "{got:?}");
    let open = std::fs::Permissions::from_mode(0o700);
    std::fs::set_permissions(&intents, open).unwrap();
    let got = recover_as(root.path(), chain(&vault), NAME);
    assert!(got.is_err(), "recovery refuses: {got:?}");
    assert_eq!(vault.names(), vec!["p.1"], "the late key is kept");
}

/// An intent left by one store is never recovered through another: refused,
/// and the intent and its entry stay.
#[test]
fn an_intent_from_another_store_is_refused() {
    let root = private_tempdir().unwrap();
    killed_login(root.path(), Step::SecretWritten, None, "store");
    let vault = TestVault::working();
    let got = recover_as(root.path(), chain(&vault), NAME);
    assert!(matches!(got, Err(CredentialError::Refused(_))), "{got:?}");
    assert_eq!(listed(root.path(), "intents"), vec!["p.json"]);
    assert_eq!(listed(root.path(), "credentials"), vec!["p.1"]);
    assert!(vault.log().is_empty(), "{:?}", vault.log());
}

/// The bytes saved as `entry` on the files store under `root`.
fn stored(root: &Path, entry: &str) -> Vec<u8> {
    let files = Backend::Files { root };
    read_secret(files, entry).unwrap().expose_bytes().to_vec()
}

/// Saves `value` as `entry` on the files store under `root`, as another
/// writer would.
fn plant(root: &Path, entry: &str, value: &[u8]) {
    let files = Backend::Files { root };
    assert_eq!(write_secret(files, entry, value), Ok(()), "plant {entry}");
}

/// C1: a name another item already holds is stepped past and never touched,
/// on both stores; a deleted profile's leftover key `a.3` is stepped past by
/// a fresh `a`; and profiles `a` and `a.b` never share an entry.
#[test]
fn a_taken_entry_is_stepped_past_untouched() {
    let root = private_tempdir().unwrap();
    plant(root.path(), "p.1", b"foreign");
    assert_eq!(entry_of(root.path(), "p.2"), Ok("p.2".to_owned()), "files");
    assert_eq!(stored(root.path(), "p.1"), b"foreign", "files: p.1");

    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    vault.plant("p.1", b"foreign");
    let got = login_chain(root.path(), &vault, "p.2");
    assert_eq!(got.map(|p| p.entry), Ok("p.2".to_owned()), "keychain");
    let kept = read_secret(chain(&vault), "p.1").unwrap();
    assert_eq!(kept.expose_bytes(), b"foreign", "keychain: p.1");

    let root = private_tempdir().unwrap();
    let files = Backend::Files { root: root.path() };
    plant(root.path(), "a.3", b"left by a deleted a");
    for expect in ["a.1", "a.2", "a.4", "a.b.1", "a.b.2"] {
        let name = expect.rsplit_once('.').unwrap().0;
        let got = login_as(root.path(), files, name, expect);
        assert_eq!(got.map(|p| p.entry), Ok(expect.to_owned()), "{expect}");
    }
    assert_eq!(stored(root.path(), "a.3"), b"left by a deleted a", "a.3");
    let keys = listed(root.path(), "credentials");
    assert_eq!(keys, vec!["a.3", "a.4", "a.b.2"], "each profile's own");
}

/// The step past taken names is bounded: 64 taken names refuse the login
/// with nothing written.
#[test]
fn a_login_steps_past_at_most_64_taken_names() {
    let root = private_tempdir().unwrap();
    for n in 1..=64 {
        plant(root.path(), &format!("p.{n}"), b"foreign");
    }
    let got = login_files(root.path(), "p.65");
    assert!(matches!(got, Err(CredentialError::Refused(_))), "{got:?}");
    let keys = listed(root.path(), "credentials");
    assert_eq!(keys.len(), 64, "nothing added");
    assert_eq!(read_profile(root.path(), NAME), Ok(None), "no profile");
    assert!(listed(root.path(), "intents").is_empty(), "no intent");
}

/// An intent over the reader's bound, or a profile name whose entries would
/// be too long, is refused before anything is written.
#[test]
fn an_oversized_intent_or_name_is_refused_before_writing() {
    let root = private_tempdir().unwrap();
    let files = Backend::Files { root: root.path() };
    let origin = "o".repeat(super::MAX_BYTES);
    let got = login(root.path(), files, NAME, &origin, b"k", soon());
    assert!(matches!(got, Err(CredentialError::Refused(_))), "{got:?}");
    let long = "a".repeat(200);
    let got = login_as(root.path(), files, &long, "never");
    assert!(matches!(got, Err(CredentialError::Refused(_))), "{got:?}");
    for sub in ["credentials", "profiles", "intents"] {
        let written = listed(root.path(), sub);
        assert!(written.is_empty(), "{sub}: {written:?}");
    }
}

/// C2: recovery makes the activation durable before it deletes the previous
/// key, so a power cut after recovery never leaves the old profile naming a
/// deleted key. The activation here is a rename not yet synced.
#[test]
fn recovery_syncs_the_activation_before_deleting_the_previous_key() {
    use crate::config_persistence::crash_fs::{self, Mode};
    let root = start(Some("p.1"));
    killed_login(root.path(), Step::SecretWritten, Some("p.1"), "C2");
    let dir = root.path().join("profiles");
    let _armed = crash_fs::arm(&dir);
    let scratch = dir.join("p.json.scratch");
    let activation = br#"{"origin":"https://gateway.test","entry":"p.2","backend":"files"}"#;
    std::fs::write(&scratch, activation).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let private = std::fs::Permissions::from_mode(0o600);
        std::fs::set_permissions(&scratch, private).unwrap();
    }
    std::fs::rename(&scratch, dir.join("p.json")).unwrap();
    let files = Backend::Files { root: root.path() };
    assert_eq!(recover_as(root.path(), files, NAME), Ok(()));
    crash_fs::cut(&dir, Mode::DropAll);
    settled(root.path(), "C2", Some("p.2"));
}

/// C3: a files store at another root than the one holding the lock, intent
/// and profile is refused by a login and by a recovery, which keep the intent.
#[test]
fn a_files_store_at_another_root_is_refused() {
    let root = private_tempdir().unwrap();
    let elsewhere = private_tempdir().unwrap();
    killed_login(root.path(), Step::SecretWritten, None, "C3");
    let other = Backend::Files {
        root: elsewhere.path(),
    };
    let got = recover_as(root.path(), other, NAME);
    assert!(matches!(got, Err(CredentialError::Refused(_))), "{got:?}");
    assert_eq!(listed(root.path(), "intents"), vec!["p.json"]);
    assert_eq!(listed(root.path(), "credentials"), vec!["p.1"]);
    let got = login_as(root.path(), other, "q", "q.1");
    assert!(matches!(got, Err(CredentialError::Refused(_))), "{got:?}");
    let written = listed(elsewhere.path(), "credentials");
    assert!(written.is_empty(), "nothing elsewhere: {written:?}");
}

/// R1 and R2: a second login is a real second process, this lib's test
/// binary rerun on one ignored row, which logs in `p` and stops at a step.
mod two_processes {
    use std::path::{Path, PathBuf};
    use std::process::{Child, Stdio};
    use std::time::{Duration, Instant};

    use super::{NAME, ORIGIN, Step, at_step, key, listed, login, login_files, settled};
    use crate::cli::credential::test_vault::private_tempdir;
    use crate::cli::credential::{Backend, CredentialError};
    use crate::secret_store::StoreError;

    const CASE: &str = "MCP_GW_TEST_LOGIN_CASE";
    const ROOT: &str = "MCP_GW_TEST_LOGIN_ROOT";
    const SIGNALS: &str = "MCP_GW_TEST_LOGIN_SIGNALS";
    const CHILD: &str = "cli::credential::login_tests::two_processes::login_in_a_child";

    /// `pause`: stops after the previous delete (K5, the lock still held)
    /// until the parent writes `go`. `die`: stops after the secret (K3) and
    /// waits to be killed. Either writes `ready` when it stops.
    #[test]
    #[ignore = "started by the rows below as a second process"]
    fn login_in_a_child() {
        let Ok(case) = std::env::var(CASE) else {
            return;
        };
        let root = PathBuf::from(std::env::var(ROOT).unwrap());
        let signals = PathBuf::from(std::env::var(SIGNALS).unwrap());
        let (step, dies) = match case.as_str() {
            "pause" => (Step::PreviousDeleted, false),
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
        assert!(login_files(&root, "p.1").is_ok(), "{case}");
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
        let wait = Duration::from_millis(300);
        let began = Instant::now();
        let (secret, deadline) = (key("p.2"), began + wait);
        let got = login(root.path(), files, NAME, ORIGIN, &secret, deadline);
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
        settled(root.path(), "R1: the child's login", Some("p.1"));
        assert!(login_files(root.path(), "p.2").is_ok(), "R1: after release");
        settled(root.path(), "R1", Some("p.2"));
    }

    /// R2: a login whose process is killed inside the lock leaves it to the
    /// next process, which takes it, recovers, and ends with only its own.
    #[test]
    fn a_lock_left_by_a_dead_process_is_taken_over() {
        let root = private_tempdir().unwrap();
        let signals = tempfile::tempdir().unwrap();
        let child = spawn("die", root.path(), signals.path());
        let keys = listed(root.path(), "credentials");
        assert_eq!(keys, vec!["p.1"], "R2: the child's key");
        drop(child);
        let after_kill = login_files(root.path(), "p.1");
        assert!(after_kill.is_ok(), "R2: after the kill");
        settled(root.path(), "R2", Some("p.1"));
    }
}
