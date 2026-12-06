// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A login stopped at every step, as a crash would stop it: the next run
//! finds the complete profile with exactly the key it names, or nothing new.

use std::path::Path;
use std::time::{Duration, Instant};

use super::login::{Step, login, recover};
use super::test_vault::{TestVault, private_tempdir};
use super::{Backend, CredentialError, Profile, read_profile, read_secret};
use crate::secret_store::StoreKind;

const NAME: &str = "p";

fn profile(entry: &str, backend: StoreKind) -> Profile {
    Profile {
        origin: "https://gateway.test".to_owned(),
        entry: entry.to_owned(),
        backend,
    }
}

fn key(entry: &str) -> Vec<u8> {
    format!("key-{entry}").into_bytes()
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

/// A login of `entry` on the files store under `root`.
fn login_files(root: &Path, entry: &str) -> Result<(), CredentialError> {
    let files = Backend::Files { root };
    login(root, files, NAME, &profile(entry, StoreKind::Files), &key(entry), soon())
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
    match read_profile(root, NAME).unwrap() {
        None => {
            assert!(keys.is_empty(), "{row}: keys {keys:?} with no profile");
            None
        }
        Some(found) => {
            assert_eq!(keys, vec![found.entry.clone()], "{row}: keys beside the profile");
            let value = read_secret(Backend::Files { root }, &found.entry).unwrap();
            assert_eq!(value.expose_bytes(), &key(&found.entry)[..], "{row}: the key's value");
            Some(found.entry)
        }
    }
}

/// [`whole`], naming `expect`, with no intent left.
fn settled(root: &Path, row: &str, expect: Option<&str>) {
    assert_eq!(whole(root, row).as_deref(), expect, "{row}: the profile's entry");
    assert!(listed(root, "intents").is_empty(), "{row}: an intent is left");
}

const LOGIN_STEPS: [Step; 6] = [
    Step::Locked,
    Step::Intended,
    Step::SecretWritten,
    Step::Activated,
    Step::PreviousDeleted,
    Step::Cleared,
];

/// The entry recovery must end on after a login of `e1` stopped at `step`.
fn after(step: Step, previous: Option<&'static str>) -> Option<&'static str> {
    match step {
        Step::Locked | Step::Intended | Step::SecretWritten => previous,
        _ => Some("e1"),
    }
}

/// A root with nothing (first login) or with `e0` logged in (re-login).
fn start(previous: Option<&str>) -> tempfile::TempDir {
    let root = private_tempdir().unwrap();
    if let Some(entry) = previous {
        assert_eq!(login_files(root.path(), entry), Ok(()), "setup");
    }
    root
}

/// K1..K6, for a first login and a re-login: killed, then recovered, the
/// store is whole and names what the step reached; a fresh login then works.
#[test]
fn a_login_killed_at_any_step_is_recovered_whole() {
    for previous in [None, Some("e0")] {
        for step in LOGIN_STEPS {
            let row = format!("{step:?} after {previous:?}");
            let root = start(previous);
            {
                let _kill = kill_at(step);
                let _ = login_files(root.path(), "e1");
            }
            assert_eq!(recover(root.path(), Backend::Files { root: root.path() }, NAME), Ok(()), "{row}");
            settled(root.path(), &row, after(step, previous));
            assert_eq!(login_files(root.path(), "e2"), Ok(()), "{row}: fresh login");
            settled(root.path(), &row, Some("e2"));
        }
    }
}

/// The same kills with no explicit recovery: the next login cleans up alone.
#[test]
fn the_next_login_recovers_a_killed_one_by_itself() {
    for previous in [None, Some("e0")] {
        for step in LOGIN_STEPS {
            let row = format!("{step:?} after {previous:?}");
            let root = start(previous);
            {
                let _kill = kill_at(step);
                let _ = login_files(root.path(), "e1");
            }
            assert_eq!(login_files(root.path(), "e2"), Ok(()), "{row}: next login");
            settled(root.path(), &row, Some("e2"));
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
    for previous in [None, Some("e0")] {
        for (died, recovery_died) in cases {
            let row = format!("{died:?} then {recovery_died:?} after {previous:?}");
            let root = start(previous);
            let files = Backend::Files { root: root.path() };
            {
                let _kill = kill_at(died);
                let _ = login_files(root.path(), "e1");
            }
            {
                let _kill = kill_at(recovery_died);
                let _ = recover(root.path(), files, NAME);
            }
            whole(root.path(), &row);
            assert_eq!(recover(root.path(), files, NAME), Ok(()), "{row}");
            settled(root.path(), &row, after(died, previous));
        }
    }
}

/// With no intent, recovery changes nothing, and running it twice is the same.
#[test]
fn recovery_without_an_intent_changes_nothing() {
    let root = private_tempdir().unwrap();
    let files = Backend::Files { root: root.path() };
    assert_eq!(recover(root.path(), files, NAME), Ok(()), "empty root");
    settled(root.path(), "empty root", None);
    assert_eq!(login_files(root.path(), "e0"), Ok(()));
    assert_eq!(recover(root.path(), files, NAME), Ok(()), "after a login");
    assert_eq!(recover(root.path(), files, NAME), Ok(()), "again");
    settled(root.path(), "after a login", Some("e0"));
}

/// A re-login under the entry the live profile names would overwrite the
/// live key before activation: refused, and nothing changes.
#[test]
fn a_relogin_to_the_live_entry_is_refused_untouched() {
    let root = private_tempdir().unwrap();
    assert_eq!(login_files(root.path(), "e0"), Ok(()));
    let files = Backend::Files { root: root.path() };
    let got = login(root.path(), files, NAME, &profile("e0", StoreKind::Files), b"other", soon());
    assert!(matches!(got, Err(CredentialError::Refused(_))), "{got:?}");
    settled(root.path(), "same entry", Some("e0"));
}

/// A recovery whose delete fails keeps the intent and the entry, for an
/// unactivated login (its new entry) and an activated one (the previous).
#[test]
fn a_failed_delete_keeps_the_intent() {
    for (died, kept) in [(Step::SecretWritten, "e1"), (Step::Activated, "e0")] {
        let row = format!("{died:?}");
        let root = private_tempdir().unwrap();
        let vault = TestVault::working();
        let chain = Backend::Keychain { store: &vault, read: &vault };
        let as_chain = |entry: &str| profile(entry, StoreKind::Keychain);
        assert_eq!(login(root.path(), chain, NAME, &as_chain("e0"), &key("e0"), soon()), Ok(()));
        {
            let _kill = kill_at(died);
            let _ = login(root.path(), chain, NAME, &as_chain("e1"), &key("e1"), soon());
        }
        vault.fail_deletes();
        let got = recover(root.path(), chain, NAME);
        assert!(got.is_err(), "{row}: {got:?}");
        assert_eq!(listed(root.path(), "intents"), vec!["p.json"], "{row}: the intent");
        assert!(vault.names().contains(&kept.to_owned()), "{row}: {:?}", vault.names());
        // A later login meets the same intent and stops before writing.
        let again = login(root.path(), chain, NAME, &as_chain("e2"), &key("e2"), soon());
        assert!(again.is_err(), "{row}: {again:?}");
        assert!(!vault.names().contains(&"e2".to_owned()), "{row}: e2 written");
    }
}

/// A re-login whose delete of the previous key fails, after activation,
/// returns the error and keeps the intent, so the next run deletes that key.
#[test]
fn a_failed_previous_delete_in_a_login_keeps_the_intent() {
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    let chain = Backend::Keychain { store: &vault, read: &vault };
    let as_chain = |entry: &str| profile(entry, StoreKind::Keychain);
    assert_eq!(login(root.path(), chain, NAME, &as_chain("e0"), &key("e0"), soon()), Ok(()));
    vault.fail_deletes();
    let got = login(root.path(), chain, NAME, &as_chain("e1"), &key("e1"), soon());
    assert!(got.is_err(), "{got:?}");
    assert_eq!(read_profile(root.path(), NAME), Ok(Some(as_chain("e1"))), "activated");
    assert_eq!(listed(root.path(), "intents"), vec!["p.json"], "the intent is kept");
    vault.allow_deletes();
    assert_eq!(recover(root.path(), chain, NAME), Ok(()), "the next run");
    assert_eq!(vault.names(), vec!["e1"], "the previous key deleted");
    assert!(listed(root.path(), "intents").is_empty(), "the intent cleared");
}

/// A secret write that timed out may still land, so its intent is kept and
/// its entry never deleted: recovery and every later login refuse, and the
/// live profile and its key stay.
#[test]
fn a_timed_out_secret_write_keeps_its_intent() {
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    let chain = Backend::Keychain { store: &vault, read: &vault };
    let as_chain = |entry: &str| profile(entry, StoreKind::Keychain);
    assert_eq!(login(root.path(), chain, NAME, &as_chain("e0"), &key("e0"), soon()), Ok(()));
    vault.fail_creates_timed_out();
    let got = login(root.path(), chain, NAME, &as_chain("e1"), &key("e1"), soon());
    assert_eq!(got, Err(CredentialError::Store(crate::secret_store::StoreError::TimedOut)));
    assert_eq!(listed(root.path(), "intents"), vec!["p.json"], "the intent");
    assert!(recover(root.path(), chain, NAME).is_err(), "recovery refuses");
    let again = login(root.path(), chain, NAME, &as_chain("e2"), &key("e2"), soon());
    assert!(again.is_err(), "{again:?}");
    assert_eq!(vault.names(), vec!["e0", "e1"], "nothing deleted, e2 never written");
    assert!(!vault.log().iter().any(|call| call.starts_with("delete")), "{:?}", vault.log());
    assert_eq!(read_profile(root.path(), NAME), Ok(Some(as_chain("e0"))), "the live profile");
}

/// An intent left by one store is never recovered through another: refused,
/// and the intent and its entry stay.
#[test]
fn an_intent_from_another_store_is_refused() {
    let root = private_tempdir().unwrap();
    {
        let _kill = kill_at(Step::SecretWritten);
        let _ = login_files(root.path(), "e1");
    }
    let vault = TestVault::working();
    let chain = Backend::Keychain { store: &vault, read: &vault };
    let got = recover(root.path(), chain, NAME);
    assert!(matches!(got, Err(CredentialError::Refused(_))), "{got:?}");
    assert_eq!(listed(root.path(), "intents"), vec!["p.json"]);
    assert_eq!(listed(root.path(), "credentials"), vec!["e1"]);
    assert!(vault.log().is_empty(), "{:?}", vault.log());
}

/// R1 and R2: a second login is a real second process, this lib's test
/// binary rerun on one ignored row, which logs in `ea` and stops at a step.
mod two_processes {
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    use super::{NAME, Step, at_step, listed, login_files, settled};
    use crate::cli::credential::CredentialError;
    use crate::cli::credential::test_vault::private_tempdir;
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
        assert_eq!(login_files(&root, "ea"), Ok(()), "{case}");
        println!("{case} passed in the child");
    }

    fn spawn(case: &str, root: &Path, signals: &Path) -> Child {
        let mut child = Command::new(std::env::current_exe().unwrap());
        child.args(["--exact", CHILD, "--ignored", "--nocapture"]);
        child.envs(crate::test_home::child_env());
        child.env(CASE, case).env(ROOT, root).env(SIGNALS, signals);
        let mut child = child.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let until = Instant::now() + Duration::from_secs(60);
        while !signals.join("ready").exists() {
            if let Some(status) = child.try_wait().unwrap() {
                panic!("{case}: the child ended first: {status}");
            }
            assert!(Instant::now() < until, "{case}: the child never stopped");
            std::thread::sleep(Duration::from_millis(10));
        }
        child
    }

    fn snapshot(root: &Path) -> [Vec<String>; 3] {
        ["credentials", "profiles", "intents"].map(|sub| listed(root, sub))
    }

    /// R1: while another process holds the lock, a login waits to its
    /// deadline and fails busy, writing nothing; once that login ends, it works.
    #[test]
    fn a_second_login_waits_and_never_interleaves() {
        let (root, signals) = (private_tempdir().unwrap(), tempfile::tempdir().unwrap());
        let child = spawn("pause", root.path(), signals.path());
        let before = snapshot(root.path());
        let files = super::Backend::Files { root: root.path() };
        let entry = super::profile("eb", super::StoreKind::Files);
        let short = Instant::now() + Duration::from_millis(300);
        let got = super::login(root.path(), files, NAME, &entry, &super::key("eb"), short);
        assert_eq!(got, Err(CredentialError::Store(StoreError::Busy)), "R1: while held");
        assert_eq!(snapshot(root.path()), before, "R1: nothing written while held");
        std::fs::write(signals.path().join("go"), b"").unwrap();
        let run = child.wait_with_output().unwrap();
        let printed = String::from_utf8_lossy(&run.stdout);
        assert!(run.status.success() && printed.contains("pause passed in the child"), "R1: {printed}");
        settled(root.path(), "R1: the child's login", Some("ea"));
        assert_eq!(login_files(root.path(), "eb"), Ok(()), "R1: after release");
        settled(root.path(), "R1", Some("eb"));
    }

    /// R2: a login whose process is killed inside the lock leaves it to the
    /// next process, which takes it, recovers, and ends with only its own.
    #[test]
    fn a_lock_left_by_a_dead_process_is_taken_over() {
        let (root, signals) = (private_tempdir().unwrap(), tempfile::tempdir().unwrap());
        let mut child = spawn("die", root.path(), signals.path());
        assert_eq!(listed(root.path(), "credentials"), vec!["ea"], "R2: the child's key");
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(login_files(root.path(), "eb"), Ok(()), "R2: after the kill");
        settled(root.path(), "R2", Some("eb"));
    }
}
